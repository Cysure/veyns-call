import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import Hyperswarm from 'hyperswarm';
import { WebSocketServer } from 'ws';
import { Channel } from './channel.js';
import { newIdentityKeys, identityId, fingerprint, sign, verify, sha256, randomId, b64, unb64 } from './pq.js';
import { createPalmVerifier, createPalmRequester, humanOf, HttpError } from './palm.js';
import { createRelayRequester } from './relay.js';
import { enrollAction, makeCard, verifyCard, cardView, checkProfile, HANDLE, normalizeHandle } from './identity.js';
import { inviteAction, callAction, answerAction, presenceAction, connectAction, CALL_SCAN_SECONDS, PRESENCE_SECONDS } from './actions.js';
import { createRecorder, findWhisper } from './recorder.js';

/**
 * One person's Veyns Call node. It holds their keys, talks to peers over Hyperswarm
 * through post-quantum channels, and serves their UI on localhost.
 *
 * The node — not the UI — enforces every gate: no card without a palm, no contact
 * without a verified card, no call without the caller's fresh palm proof, no media
 * until both palms have been verified, and no media after a failed presence check.
 */

const PUBLIC = path.join(path.dirname(fileURLToPath(import.meta.url)), '..', 'public');
const INVITE_SECONDS = 24 * 3600;
const RING_SECONDS = 75;
const now = () => Math.floor(Date.now() / 1000);
const topic = (kind, value) => sha256(Buffer.from(`veyns-call/v1/${kind}/${value}`));
const inviteCode = secret => `vc1.${b64(secret)}`;
const parseInvite = code => {
  const m = /^vc1\.([\w-]{43})$/.exec(String(code || '').trim());
  if (!m) throw new HttpError(400, 'That is not a Veyns Call invite code.');
  return Buffer.from(unb64(m[1]));
};
const inviteIdOf = secret => sha256(Buffer.concat([Buffer.from('invite-id/'), secret])).toString('hex');
const inviteMac = (secret, transcriptHash) => crypto.createHmac('sha256', secret).update(transcriptHash).digest();

export async function startNode(options) {
  const {
    name = 'node', port = 7101, dataDir = `data/${name}`,
    issuer, clientId, tokenAlg = 'ES256', backendSecret, relay, simulated = false, bootstrap, fetchImpl = fetch, log = () => {},
  } = options;

  fs.mkdirSync(dataDir, { recursive: true });
  const file = path.join(dataDir, 'node.json');
  const store = fs.existsSync(file) ? JSON.parse(fs.readFileSync(file, 'utf8'))
    : { human: null, keys: null, card: null, contacts: {}, invites: {}, redeeming: null, events: [], history: [] };
  const save = () => {
    fs.writeFileSync(`${file}.tmp`, JSON.stringify(store, null, 1));
    fs.renameSync(`${file}.tmp`, file);
  };

  const verifier = createPalmVerifier({ trusted: new Map([[issuer, clientId]]), alg: tokenAlg, fetchImpl });
  // With a relay, the Veyns backend secret stays on the relay; the node only verifies.
  const requester = relay
    ? createRelayRequester({ relay: relay.replace(/\/$/, ''), fetchImpl })
    : createPalmRequester({ issuer, clientId, backendSecret, fetchImpl });
  const myId = () => store.keys && identityId(store.keys.sigPub);

  /* ------------------------------------------------------------ events */

  const sockets = new Set();
  let pushTimer = null;
  function push() {
    clearTimeout(pushTimer);
    pushTimer = setTimeout(() => {
      const text = JSON.stringify({ type: 'state', state: view() });
      for (const ws of sockets) if (ws.readyState === 1) ws.send(text);
    }, 20);
  }
  function event(kind, text) {
    store.events.unshift({ at: now(), kind, text });
    store.events.length = Math.min(store.events.length, 100);
    save();
    push();
    log(`[${name}] ${kind}: ${text}`);
  }
  const contactName = id => store.contacts[id]?.card.name || `${id.slice(0, 8)}…`;

  /* -------------------------------------------------------- recordings */

  // Recordings and transcripts live only in this node's data folder. They are never sent to
  // the peer, the relay or Veyns. A call is recorded only after both people have agreed.
  store.recordings ??= [];
  const recorder = createRecorder({ dataDir, list: store.recordings, save: () => save(), onChange: () => push(), log: text => log(`[${name}] ${text}`) });

  /* ------------------------------------------------------------- palm */

  const scans = new Map();

  /**
   * Puts an action in front of this person's palm and resolves with the verified proof.
   * The node checks its own proof exactly as a peer will, so a bad one never leaves.
   */
  function scan(purpose, action, { onApproved, onFailed = () => {}, maxAge = CALL_SCAN_SECONDS, human = store.human } = {}) {
    const id = randomId(9);
    const s = { id, purpose, statement: action.statement, status: 'requesting', createdAt: now(), approvalUrl: null, requestId: null, error: null };
    scans.set(id, s);
    push();
    const fail = message => {
      if (s.status === 'cancelled') return;
      s.status = 'failed';
      s.error = message;
      push();
      onFailed(message);
    };
    (async () => {
      const notBefore = now();
      try {
        const r = await requester.request({ human, statement: action.statement, details: action.details, key: id, expiresIn: 300 });
        Object.assign(s, { requestId: r.requestId, approvalUrl: r.approvalUrl, status: 'pending' });
        push();
      } catch (error) {
        return fail(error.message);
      }
      const deadline = Date.now() + 320_000;
      while (Date.now() < deadline && s.status === 'pending') {
        await new Promise(r => setTimeout(r, 1200));
        if (s.status !== 'pending') return;
        let remote;
        try {
          remote = await requester.poll(s.requestId);
        } catch {
          continue;
        }
        if (['pending', 'verifying'].includes(remote.status)) continue;
        if (remote.status !== 'approved') return fail(`The palm scan was ${remote.status}.`);
        const proof = { decision: remote.decision };
        try {
          await verifier.verifyPalm(proof, { ...action, human, maxAge, notBefore });
        } catch (error) {
          return fail(error.message);
        }
        s.status = 'approved';
        push();
        setTimeout(() => scans.delete(id), 10_000);
        return onApproved(proof);
      }
      if (s.status === 'pending') fail('The palm scan timed out.');
    })().catch(error => fail(error.message));
    return s;
  }

  function cancelScan(id) {
    const s = scans.get(id);
    if (!s || !['pending', 'requesting'].includes(s.status)) return;
    s.status = 'cancelled';
    if (s.requestId) requester.cancel(s.requestId);
    push();
  }

  /* ------------------------------------------------------------ swarm */

  const swarm = new Hyperswarm(bootstrap ? { bootstrap } : {});
  const channels = new Map(); // peer identity id -> Channel
  const joined = new Map();   // topic hex -> discovery
  const join = (t, opts) => {
    const hex = t.toString('hex');
    if (!joined.has(hex)) joined.set(hex, swarm.join(t, opts));
  };
  const leave = t => {
    const hex = t.toString('hex');
    if (joined.delete(hex)) swarm.leave(t).catch(() => {});
  };

  function goOnline() {
    if (!store.card) return;
    join(topic('inbox', myId()), { server: true, client: false });
    // Findable by username: anyone searching @handle meets this node, then sees the palm-bound card.
    join(topic('user', store.card.handle), { server: true, client: false });
    for (const id of Object.keys(store.accepted || {})) join(topic('inbox', id), { server: false, client: true });
    for (const id of Object.keys(store.contacts)) join(topic('inbox', id), { server: false, client: true });
    for (const inv of Object.values(store.invites)) {
      if (!inv.usedBy && inv.expiresAt > now() && inv.secret) join(topic('invite', inv.id), { server: true, client: false });
    }
    if (store.redeeming) join(topic('invite', store.redeeming.inviteId), { server: false, client: true });
  }

  swarm.on('connection', (socket, info) => {
    if (!store.card) return socket.destroy();
    const ch = new Channel(socket, { keys: store.keys, card: store.card });
    const topics = (info.topics || []).map(t => Buffer.from(t).toString('hex'));
    // Messages that arrive while the peer's card is still being verified wait for its role.
    const queued = [];
    const handle = msg => onMessage(ch, msg).catch(error => log(`[${name}] message error: ${error.message}`));
    ch.on('ready', () => onReady(ch, topics)
      .then(() => { for (const msg of queued.splice(0)) handle(msg); })
      .catch(error => ch.close(error.message)));
    ch.on('message', msg => (ch.role ? handle(msg) : queued.push(msg)));
    ch.on('media', chunk => onMedia(ch, chunk));
    ch.on('close', reason => onClosed(ch, reason));
  });

  async function onReady(ch, topics) {
    const r = store.redeeming;
    if (r && topics.includes(topic('invite', r.inviteId).toString('hex'))) {
      ch.role = 'redeemer';
      ch.send({ t: 'redeem', mac: b64(inviteMac(Buffer.from(unb64(r.secret)), ch.transcriptHash)) });
      return;
    }
    if (store.contacts[ch.peerId]) {
      attach(ch);
      // An acceptance they may not have received yet (they were offline when I accepted).
      if (store.accepted?.[ch.peerId]) ch.send(store.accepted[ch.peerId].message);
      return;
    }
    // Everyone else must at least hold a valid palm-bound card, or the connection ends here.
    try {
      await verifyCard(ch.peerCard, verifier);
    } catch (error) {
      return ch.close(`unverified card: ${error.message}`);
    }
    ch.role = 'stranger';
    strangers.set(ch.peerId, ch);
    ch.strangerTimer = setTimeout(() => ch.close('idle stranger'), 180_000);
    // Found while searching for a username.
    for (const [handle, s] of searches) {
      if (topics.includes(topic('user', handle).toString('hex')) && ch.peerCard.handle === handle && s.until > now()) {
        s.results.set(ch.peerId, ch.peerCard);
        push();
      }
    }
    // An accept I owe this person, waiting for them to be reachable.
  }

  const strangers = new Map(); // verified, non-contact peers: peer id -> Channel
  const searches = new Map();  // handle -> { until, results: Map(peer id -> card) }

  function search(raw) {
    const handle = normalizeHandle(raw);
    if (!HANDLE.test(handle)) throw new HttpError(400, 'Usernames are 3 to 20 letters, digits or _.');
    if (handle === store.card.handle) throw new HttpError(400, 'That is you.');
    const old = searches.get(handle);
    const s = { until: now() + 45, results: old?.results ?? new Map() };
    searches.set(handle, s);
    // Anyone already connected under that name counts too.
    for (const [id, ch] of strangers) if (ch.peerCard.handle === handle) s.results.set(id, ch.peerCard);
    for (const [id, c] of Object.entries(store.contacts)) if (c.card.handle === handle) s.results.set(id, c.card);
    const t = topic('user', handle);
    leave(t);
    join(t, { server: false, client: true });
    setTimeout(() => { if (searches.get(handle) === s) leave(t); push(); }, 45_000);
    push();
    return handle;
  }

  /** I ask someone I found to connect. My palm signs the request. */
  function requestConnect(peerId) {
    const ch = strangers.get(peerId);
    if (store.contacts[peerId]) throw new HttpError(409, 'Already a contact.');
    if (!ch) throw new HttpError(409, 'They are no longer reachable. Search again.');
    checkOnePalmOneIdentity(ch.peerCard);
    const nonce = randomId(12);
    store.outgoing ??= {};
    store.outgoing[peerId] = { card: ch.peerCard, nonce, at: now(), status: 'scanning' };
    save();
    scan('connect', connectAction('request', { from: myId(), to: peerId, nonce }), {
      onApproved: palm => {
        store.outgoing[peerId].status = 'sent';
        save();
        const live = strangers.get(peerId);
        if (!live) return event('info', `${ch.peerCard.name} went offline before your request reached them.`);
        live.send({ t: 'request', nonce, palm });
        event('info', `Asked ${ch.peerCard.name} (@${ch.peerCard.handle}) to connect. Your palm signed the request.`);
      },
      onFailed: () => { delete store.outgoing[peerId]; save(); push(); },
    });
    push();
  }

  async function onRequest(ch, { nonce, palm }) {
    try {
      checkOnePalmOneIdentity(ch.peerCard);
      if (typeof nonce !== 'string') throw new Error('malformed request');
      await verifier.verifyPalm(palm, { ...connectAction('request', { from: ch.peerId, to: myId(), nonce }), human: ch.peerCard.human, maxAge: CALL_SCAN_SECONDS });
    } catch (error) {
      return event('blocked', `Refused a connection request from @${ch.peerCard.handle}: ${error.message}`);
    }
    store.requests ??= {};
    store.requests[ch.peerId] = { card: ch.peerCard, nonce, at: now() };
    save();
    event('info', `${ch.peerCard.name} (@${ch.peerCard.handle}) wants to connect. Their palm signed the request.`);
  }

  /** I accept a request. My palm signs the acceptance; then we are contacts. */
  function acceptConnect(peerId) {
    const req = store.requests?.[peerId];
    if (!req) throw new HttpError(404, 'No such request.');
    checkOnePalmOneIdentity(req.card);
    scan('connect', connectAction('accept', { from: peerId, to: myId(), nonce: req.nonce }), {
      onApproved: palm => {
        const message = { t: 'accept', nonce: req.nonce, palm };
        delete store.requests[peerId];
        store.contacts[peerId] = { card: req.card, addedAt: now(), via: 'username' };
        // Keep the signed acceptance until they have it, in case they are offline right now.
        store.accepted ??= {};
        store.accepted[peerId] = { message, at: now() };
        save();
        join(topic('inbox', peerId), { server: false, client: true });
        const ch = strangers.get(peerId);
        if (ch) { ch.send(message); strangers.delete(peerId); clearTimeout(ch.strangerTimer); attach(ch); }
        event('ok', `You and ${req.card.name} are connected. Both palms signed.`);
      },
    });
    push();
  }

  async function onAccept(ch, { nonce, palm }) {
    const out = store.outgoing?.[ch.peerId];
    if (!out || out.nonce !== nonce) return;
    try {
      await verifier.verifyPalm(palm, { ...connectAction('accept', { from: myId(), to: ch.peerId, nonce }), human: ch.peerCard.human, maxAge: 7 * 24 * 3600 });
    } catch (error) {
      return event('blocked', `Refused an acceptance from @${ch.peerCard.handle}: ${error.message}`);
    }
    delete store.outgoing[ch.peerId];
    store.contacts[ch.peerId] = { card: ch.peerCard, addedAt: now(), via: 'username' };
    save();
    strangers.delete(ch.peerId);
    clearTimeout(ch.strangerTimer);
    ch.send({ t: 'accepted', nonce });
    attach(ch);
    join(topic('inbox', ch.peerId), { server: false, client: true });
    event('ok', `${ch.peerCard.name} accepted. You are connected; both palms signed.`);
  }

  function attach(ch) {
    ch.role = 'contact';
    const old = channels.get(ch.peerId);
    if (old && old !== ch) old.close('replaced');
    channels.set(ch.peerId, ch);
    push();
  }

  function onClosed(ch, reason) {
    clearTimeout(ch.strangerTimer);
    if (strangers.get(ch.peerId) === ch) { strangers.delete(ch.peerId); push(); }
    if (channels.get(ch.peerId) !== ch) return;
    channels.delete(ch.peerId);
    if (call && call.peerId === ch.peerId && call.state !== 'ended') endCall('the connection dropped');
    push();
  }

  /* ---------------------------------------------------------- invites */

  async function onMessage(ch, msg) {
    if (ch.role === 'stranger') {
      if (msg.t === 'redeem') return acceptRedeem(ch, msg);
      if (msg.t === 'request') return onRequest(ch, msg);
      if (msg.t === 'accept') return onAccept(ch, msg);
      return;
    }
    if (ch.role === 'redeemer') return msg.t === 'welcome' ? acceptWelcome(ch, msg) : ch.close('expected welcome');
    if (ch.role !== 'contact') return;
    if (msg.t === 'accepted') {
      // They have my signed acceptance; stop holding it.
      if (store.accepted?.[ch.peerId]) { delete store.accepted[ch.peerId]; save(); }
      return;
    }
    if (msg.t === 'accept') return; // a resend after we were already connected
    const handler = callHandlers[msg.t];
    if (handler) await handler(ch, msg);
  }

  /**
   * One palm, one identity: a person cannot add a second key bound to a palm already in
   * the contact list, or to my own palm. Stops one human (or one stolen palm session)
   * from fanning out into many "different" people.
   */
  function checkOnePalmOneIdentity(card) {
    if (card.human === store.human) throw new Error('that identity is bound to your own palm');
    const clash = Object.entries(store.contacts).find(([id, c]) => c.card.human === card.human && id !== identityId(card.sigPub));
    if (clash) throw new Error(`that palm already belongs to your contact ${clash[1].card.name}`);
  }

  async function acceptRedeem(ch, msg) {
    clearTimeout(ch.strangerTimer);
    const mac = Buffer.from(unb64(msg.mac || ''));
    const inv = Object.values(store.invites).find(i => {
      if (!i.secret || i.usedBy || i.expiresAt <= now()) return false;
      const want = inviteMac(Buffer.from(unb64(i.secret)), ch.transcriptHash);
      return want.length === mac.length && crypto.timingSafeEqual(want, mac);
    });
    if (!inv) {
      event('blocked', 'Refused a connection that did not hold a valid invite.');
      return ch.close('bad invite');
    }
    try {
      await verifyCard(ch.peerCard, verifier);
      checkOnePalmOneIdentity(ch.peerCard);
    } catch (error) {
      event('blocked', `Refused an invite redemption: ${error.message}`);
      return ch.close('bad card');
    }
    inv.usedBy = ch.peerId;
    inv.usedAt = now();
    delete inv.secret; // single use: the secret is gone once someone has used it
    store.contacts[ch.peerId] = { card: ch.peerCard, addedAt: now(), via: 'my invite' };
    save();
    leave(topic('invite', inv.id));
    ch.send({ t: 'welcome', invite: { inviteId: inv.id, inviter: myId(), expiresAt: inv.expiresAt, palm: inv.palm } });
    attach(ch);
    join(topic('inbox', ch.peerId), { server: false, client: true });
    event('ok', `${ch.peerCard.name} joined with your invite. Their palm-bound identity verified.`);
  }

  async function acceptWelcome(ch, msg) {
    const r = store.redeeming;
    try {
      const card = await verifyCard(ch.peerCard, verifier);
      checkOnePalmOneIdentity(ch.peerCard);
      const inv = msg.invite || {};
      if (inv.inviteId !== r.inviteId || inv.inviter !== ch.peerId) throw new Error('the invite does not match');
      // The inviter's own palm proof: a human, the one on this card, issued this invite.
      await verifier.verifyPalm(inv.palm, { ...inviteAction(inv), human: ch.peerCard.human });
      store.contacts[ch.peerId] = { card: ch.peerCard, addedAt: now(), via: 'their invite' };
      store.redeeming = null;
      save();
      leave(topic('invite', inv.inviteId));
      attach(ch);
      join(topic('inbox', ch.peerId), { server: false, client: true });
      event('ok', `You joined ${ch.peerCard.name} (${card.fingerprint}). Their palm-signed invite verified.`);
    } catch (error) {
      event('blocked', `Refused the inviter: ${error.message}`);
      ch.close('bad welcome');
    }
  }

  /* ------------------------------------------------------------ calls */

  let call = null;
  const seenCalls = new Set();
  const liveCall = () => (call && call.state === 'live' ? call : null);

  function endCall(reason, { notify = false } = {}) {
    if (!call || call.state === 'ended') return;
    const c = call;
    if (notify) channels.get(c.peerId)?.send({ t: 'hangup', callId: c.id, reason });
    if (c.scanId) cancelScan(c.scanId);
    clearTimeout(c.ringTimer);
    clearTimeout(c.presence?.timer);
    clearTimeout(c.recording?.timer);
    if (c.recording?.state === 'on') recorder.stop();
    c.recording = null;
    c.state = 'ended';
    c.endedAt = now();
    c.endReason = reason;
    store.history.unshift({
      id: c.id, peerId: c.peerId, direction: c.direction, startedAt: c.createdAt, liveAt: c.liveAt ?? null,
      endedAt: c.endedAt, reason, proofs: c.proofs,
    });
    store.history.length = Math.min(store.history.length, 50);
    save();
    for (const ws of sockets) if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'media-reset' }));
    setTimeout(() => { if (call === c) { call = null; push(); } }, 4000);
    push();
  }

  function goLive() {
    call.state = 'live';
    call.liveAt = now();
    for (const ws of sockets) if (ws.readyState === 1) ws.send(JSON.stringify({ type: 'media-reset' }));
    event('ok', `Call with ${contactName(call.peerId)} is live. Both palms verified; media is ML-KEM-768 + X25519 encrypted.`);
  }

  function startCall(peerId, video) {
    if (!store.card) throw new HttpError(400, 'Create your identity first.');
    if (!store.contacts[peerId]) throw new HttpError(404, 'Not one of your contacts.');
    if (!channels.has(peerId)) throw new HttpError(409, `${contactName(peerId)} is offline.`);
    if (call && call.state !== 'ended') throw new HttpError(409, 'You are already in a call.');
    const offer = { callId: randomId(12), from: myId(), to: peerId, video: Boolean(video), nonce: randomId(12), createdAt: now() };
    const c = call = { id: offer.callId, peerId, direction: 'out', state: 'scanning', offer, createdAt: now(), proofs: {} };
    const s = scan('call', callAction(offer), {
      onApproved: proof => {
        if (call !== c || c.state !== 'scanning') return;
        const ch = channels.get(peerId);
        if (!ch) return endCall(`${contactName(peerId)} went offline`);
        c.proofs.caller = true;
        ch.send({ t: 'call', offer, palm: proof, sig: sign(store.keys.sigSec, 'call', { offer, decision: proof.decision }) });
        c.state = 'ringing';
        c.ringTimer = setTimeout(() => endCall('no answer', { notify: true }), RING_SECONDS * 1000);
        push();
      },
      onFailed: reason => { if (call === c) endCall(`your palm scan did not complete (${reason})`); },
    });
    c.scanId = s.id;
    push();
    return c;
  }

  async function verifyPeerProof(ch, kind, action, proof) {
    try {
      const out = await verifier.verifyPalm(proof, { ...action, human: store.contacts[ch.peerId].card.human, maxAge: CALL_SCAN_SECONDS });
      if (seenCalls.has(`${kind}:${out.jti}`)) throw new Error('This palm proof was already used.');
      if (out.jti) seenCalls.add(`${kind}:${out.jti}`);
      return out;
    } catch (error) {
      return { error: error.message };
    }
  }

  const callHandlers = {
    async call(ch, { offer, palm, sig }) {
      const who = contactName(ch.peerId);
      const refuse = reason => {
        event('blocked', `Blocked a call from ${who}: ${reason}`);
        ch.send({ t: 'refused', callId: offer?.callId, reason });
      };
      if (!offer || offer.from !== ch.peerId || offer.to !== myId()) return refuse('the call is not addressed between you two');
      if (!verify(ch.peerCard.sigPub, 'call', { offer, decision: palm?.decision }, sig)) return refuse('the call is not signed by their key');
      if (typeof offer.createdAt !== 'number' || Math.abs(now() - offer.createdAt) > CALL_SCAN_SECONDS) return refuse('the call is stale');
      if (seenCalls.has(`call:${offer.callId}`)) return refuse('the call was replayed');
      const proof = await verifyPeerProof(ch, 'call', callAction(offer), palm);
      if (proof.error) return refuse(`no valid palm proof (${proof.error})`);
      seenCalls.add(`call:${offer.callId}`);
      if (call && call.state !== 'ended') return ch.send({ t: 'busy', callId: offer.callId });
      call = { id: offer.callId, peerId: ch.peerId, direction: 'in', state: 'incoming', offer, createdAt: now(), proofs: { caller: proof.authTime } };
      call.ringTimer = setTimeout(() => endCall('missed', { notify: true }), RING_SECONDS * 1000);
      event('ok', `${who} is calling. Their palm scan verified (${new Date(proof.authTime * 1000).toLocaleTimeString()}).`);
    },

    async answer(ch, { callId, palm }) {
      if (!call || call.id !== callId || call.peerId !== ch.peerId || call.state !== 'ringing') return;
      const proof = await verifyPeerProof(ch, 'answer', answerAction(call.offer), palm);
      if (proof.error) {
        event('blocked', `${contactName(ch.peerId)} answered without a valid palm proof: ${proof.error}`);
        return endCall('the answer had no valid palm proof', { notify: true });
      }
      clearTimeout(call.ringTimer);
      call.proofs.callee = proof.authTime;
      goLive();
    },

    async refused(ch, { callId, reason }) {
      if (call?.id === callId) endCall(`refused: ${reason}`);
    },
    async busy(ch, { callId }) {
      if (call?.id === callId) endCall(`${contactName(ch.peerId)} is busy`);
    },
    async decline(ch, { callId }) {
      if (call?.id === callId) endCall(`${contactName(ch.peerId)} declined`);
    },
    async hangup(ch, { callId, reason }) {
      if (call?.id === callId && call.peerId === ch.peerId) endCall(reason ? `they ended it: ${reason}` : 'they hung up');
    },

    /** The other person asks me to prove, again, that my palm is behind this call. */
    async 'presence?'(ch, { callId, nonce }) {
      const c = liveCall();
      if (!c || c.id !== callId || c.peerId !== ch.peerId || typeof nonce !== 'string') return;
      c.askedMe = { nonce, status: 'scanning' };
      event('info', `${contactName(ch.peerId)} asked you to confirm with your palm that it is still you.`);
      const s = scan('presence', presenceAction({ callId, nonce, from: ch.peerId, to: myId() }), {
        onApproved: proof => {
          if (call !== c || c.state !== 'live') return;
          channels.get(c.peerId)?.send({ t: 'presence', callId, nonce, palm: proof });
          // Sent; it counts once their side has checked the proof and says so.
          if (c.askedMe?.nonce === nonce) c.askedMe.status = 'sent';
          push();
        },
        onFailed: () => { if (c.askedMe?.nonce === nonce) { c.askedMe = null; push(); } },
      });
      c.presenceScan = s.id;
      push();
    },

    /** The other person asks to record. Nothing is recorded until this person says yes. */
    async 'rec?'(ch, { callId, nonce, transcribe }) {
      const c = liveCall();
      if (!c || c.id !== callId || c.peerId !== ch.peerId || typeof nonce !== 'string') return;
      if (c.recording?.state === 'on') return;
      c.recording = { state: 'asked', by: 'them', nonce, transcribe: transcribe === true, at: now() };
      event('info', `${contactName(ch.peerId)} asked to record${transcribe === true ? ' and transcribe' : ''} this call.`);
    },
    async 'rec-ok'(ch, { callId, nonce, transcribe }) {
      const c = liveCall();
      if (!c || c.id !== callId || c.peerId !== ch.peerId || c.recording?.state !== 'asking' || c.recording.nonce !== nonce) return;
      clearTimeout(c.recording.timer);
      // A transcript needs both: it was asked for, and the other person agreed to it.
      recordingOn(c, c.recording.transcribe && transcribe === true);
    },
    async 'rec-no'(ch, { callId, nonce }) {
      const c = liveCall();
      if (!c || c.id !== callId || c.peerId !== ch.peerId || c.recording?.nonce !== nonce) return;
      clearTimeout(c.recording.timer);
      c.recording = null;
      event('info', `${contactName(ch.peerId)} said no to recording. Nothing was recorded.`);
    },
    async 'rec-stop'(ch, { callId }) {
      const c = liveCall();
      if (!c || c.id !== callId || c.peerId !== ch.peerId || !c.recording) return;
      clearTimeout(c.recording.timer);
      const was = c.recording.state;
      c.recording = null;
      if (was === 'on') { recorder.stop(); event('info', `${contactName(ch.peerId)} stopped the recording. Your copy is saved on this computer.`); }
      else push();
    },

    async presence(ch, { callId, nonce, palm }) {
      const c = liveCall();
      if (!c || c.id !== callId || !c.presence || c.presence.nonce !== nonce) return;
      const proof = await verifyPeerProof(ch, 'presence', presenceAction({ callId, nonce, from: myId(), to: ch.peerId }), palm);
      if (proof.error) {
        event('blocked', `Presence check failed: ${proof.error}`);
        return endCall('presence check failed', { notify: true });
      }
      clearTimeout(c.presence.timer);
      c.presence = null;
      c.checkedThem = now();
      // Tell them their proof was accepted, so both screens show the same result.
      ch.send({ t: 'presence-ok', callId, nonce, at: c.checkedThem });
      event('ok', `${contactName(ch.peerId)} re-confirmed with their palm.`);
    },

    /** The other side checked my palm proof and accepted it. */
    async 'presence-ok'(ch, { callId, nonce }) {
      const c = liveCall();
      if (!c || c.id !== callId || c.peerId !== ch.peerId || c.askedMe?.nonce !== nonce) return;
      c.askedMe = null;
      c.checkedMe = now();
      event('ok', `${contactName(ch.peerId)} confirmed your palm. They can see you are verified.`);
    },
  };

  function answerCall(id) {
    if (!call || call.id !== id || call.direction !== 'in' || call.state !== 'incoming') throw new HttpError(409, 'No call to answer.');
    const c = call;
    c.state = 'scanning';
    const s = scan('answer', answerAction(c.offer), {
      onApproved: proof => {
        if (call !== c || c.state !== 'scanning') return;
        clearTimeout(c.ringTimer);
        channels.get(c.peerId)?.send({ t: 'answer', callId: c.id, palm: proof });
        c.proofs.callee = true;
        goLive();
      },
      onFailed: reason => { if (call === c && c.state === 'scanning') { c.state = 'incoming'; push(); event('info', `Answer scan did not complete: ${reason}`); } },
    });
    c.scanId = s.id;
    push();
  }

  function checkPresence(id) {
    const c = liveCall();
    if (!c || c.id !== id) throw new HttpError(409, 'No live call.');
    if (c.presence) throw new HttpError(409, 'A presence check is already running.');
    const nonce = randomId(12);
    c.presence = { nonce, deadline: now() + PRESENCE_SECONDS };
    c.presence.timer = setTimeout(() => {
      event('blocked', `${contactName(c.peerId)} did not confirm with their palm in time. Call ended.`);
      endCall('presence check timed out', { notify: true });
    }, PRESENCE_SECONDS * 1000);
    channels.get(c.peerId)?.send({ t: 'presence?', callId: id, nonce });
    event('info', `Asked ${contactName(c.peerId)} to re-confirm with their palm.`);
  }

  function recordingOn(c, transcribe) {
    c.recording = { state: 'on', since: now(), transcribe, id: recorder.start({ callId: c.id, me: store.card?.name, peer: contactName(c.peerId), transcribe }).id };
    event('ok', transcribe
      ? `Recording and transcribing this call with ${contactName(c.peerId)}. You both agreed to both. Each of you keeps your own copy, only on your own computer.`
      : `Recording this call with ${contactName(c.peerId)}, without a transcript. You both agreed. Each of you keeps your own copy, only on your own computer.`);
  }

  function askToRecord(id, transcribe) {
    const c = liveCall();
    if (!c || c.id !== id) throw new HttpError(409, 'No live call.');
    if (c.recording) throw new HttpError(409, c.recording.state === 'on' ? 'Already recording.' : 'A recording request is already open.');
    const nonce = randomId(12);
    c.recording = { state: 'asking', by: 'me', nonce, transcribe, at: now() };
    c.recording.timer = setTimeout(() => {
      if (call === c && c.recording?.nonce === nonce && c.recording.state === 'asking') {
        c.recording = null;
        event('info', `${contactName(c.peerId)} did not answer the recording request. Nothing was recorded.`);
      }
    }, 60_000);
    channels.get(c.peerId)?.send({ t: 'rec?', callId: id, nonce, transcribe });
    event('info', `Asked ${contactName(c.peerId)} if you can record${transcribe ? ' and transcribe' : ''} this call.`);
  }

  function answerRecording(id, allow, transcribe) {
    const c = liveCall();
    if (!c || c.id !== id || c.recording?.state !== 'asked') throw new HttpError(409, 'No recording request to answer.');
    const { nonce } = c.recording;
    // Agreeing to a recording is not agreeing to a transcript: that is its own yes.
    const text = allow && c.recording.transcribe && transcribe === true;
    channels.get(c.peerId)?.send({ t: allow ? 'rec-ok' : 'rec-no', callId: id, nonce, transcribe: text });
    if (allow) recordingOn(c, text);
    else { c.recording = null; event('info', 'You said no to recording. Nothing was recorded.'); }
  }

  function stopRecording(id) {
    const c = liveCall();
    if (!c || c.id !== id || !c.recording) return;
    clearTimeout(c.recording.timer);
    const was = c.recording.state;
    c.recording = null;
    channels.get(c.peerId)?.send({ t: 'rec-stop', callId: id });
    if (was === 'on') { recorder.stop(); event('info', 'Recording stopped and saved on this computer.'); }
    else push();
  }

  function onMedia(ch, chunk) {
    const c = liveCall();
    // Media from anyone but the verified peer of a live call is dropped on the floor.
    if (!c || ch.peerId !== c.peerId) return;
    for (const ws of sockets) if (ws.readyState === 1) ws.send(chunk);
  }

  /* --------------------------------------------------------- HTTP API */

  let loginNonce = null;

  function view() {
    const me = store.card ? cardView(store.card) : null;
    return {
      name,
      config: { issuer, clientId, simulated, palmReady: requester.enabled, signinUrl: relay ? `${relay.replace(/\/$/, '')}/signin.html` : null },
      stage: !store.human ? 'signin' : !store.card ? 'create' : 'ready',
      human: store.human,
      // Served only to this node's own localhost page (origin-checked); never sent to a peer.
      secretAvatar: store.secretAvatar ?? null,
      device: simulated && store.human ? `${issuer}/device/${store.human}` : null,
      me,
      contacts: Object.entries(store.contacts).map(([id, c]) => ({ ...cardView(c.card), via: c.via, addedAt: c.addedAt, online: channels.has(id) })),
      invites: Object.values(store.invites).map(i => ({
        id: i.id, createdAt: i.createdAt, expiresAt: i.expiresAt, status: i.usedBy ? 'used' : i.expiresAt <= now() ? 'expired' : i.palm ? 'open' : 'scanning',
        code: !i.usedBy && i.palm && i.secret ? inviteCode(Buffer.from(unb64(i.secret))) : null,
        usedBy: i.usedBy ? contactName(i.usedBy) : null,
      })),
      redeeming: store.redeeming ? { since: store.redeeming.since } : null,
      searches: [...searches].map(([handle, s]) => ({
        handle, active: s.until > now(),
        results: [...s.results].map(([id, card]) => ({
          ...cardView(card), reachable: strangers.has(id), contact: Boolean(store.contacts[id]),
          requested: store.outgoing?.[id]?.status ?? null,
        })),
      })).reverse(),
      requests: Object.entries(store.requests || {}).map(([id, r]) => ({ ...cardView(r.card), at: r.at, reachable: strangers.has(id) })),
      outgoing: Object.entries(store.outgoing || {}).map(([id, o]) => ({ ...cardView(o.card), at: o.at, status: o.status })),
      scans: [...scans.values()].map(s => ({ id: s.id, purpose: s.purpose, statement: s.statement, status: s.status, approvalUrl: s.approvalUrl, requestId: s.requestId, error: s.error })),
      call: call && {
        id: call.id, peer: cardView(store.contacts[call.peerId]?.card), direction: call.direction, state: call.state,
        video: call.offer.video, createdAt: call.createdAt, liveAt: call.liveAt ?? null, endReason: call.endReason ?? null,
        presence: call.presence ? { deadline: call.presence.deadline } : null, proofs: call.proofs,
        checkedThem: call.checkedThem ?? null, checkedMe: call.checkedMe ?? null,
        askedMe: call.askedMe ? { status: call.askedMe.status } : null,
        recording: call.recording ? { state: call.recording.state, since: call.recording.since ?? null, id: call.recording.id ?? null, transcribe: Boolean(call.recording.transcribe) } : null,
      },
      recordings: store.recordings.slice(0, 50).map(r => ({ ...r })),
      transcriber: findWhisper().ready,
      history: store.history.slice(0, 20).map(h => ({ ...h, peer: contactName(h.peerId) })),
      events: store.events.slice(0, 40),
    };
  }

  const routes = {
    'GET /api/state': () => view(),

    'POST /api/onboard/start': () => {
      loginNonce = { value: randomId(18), expires: now() + 300 };
      return { nonce: loginNonce.value };
    },
    'POST /api/onboard/signin': async ({ body }) => {
      const pending = loginNonce;
      loginNonce = null;
      if (!pending || pending.expires < now()) throw new HttpError(401, 'Sign-in expired. Try again.');
      const claims = await verifier.verifyToken(body.token);
      if (claims.nonce !== pending.value) throw new HttpError(401, 'That sign-in did not start here.');
      if (claims.veyns_intent !== 'login') throw new HttpError(401, 'That token is not a sign-in.');
      // Sign-in happens in the browser (Veyns passkey) or with a palm scan. Every call, invite and
      // connection after this still needs a fresh palm approval on the person's phone.
      if (!(claims.amr || []).some(m => m === 'veyns:palm' || m === 'veyns:browser')) throw new HttpError(401, 'Sign in with Veyns to continue.');
      if (typeof claims.auth_time !== 'number' || claims.auth_time < now() - 300) throw new HttpError(401, 'That sign-in is too old.');
      if (store.card && humanOf(claims.sub, clientId) !== store.human) throw new HttpError(409, 'This node already belongs to a different palm.');
      store.human = humanOf(claims.sub, clientId);
      save();
      push();
      return view();
    },
    'POST /api/onboard/create': ({ body }) => {
      if (!store.human) throw new HttpError(400, 'Sign in with your palm first.');
      if (store.card) throw new HttpError(409, 'Your identity already exists.');
      const profile = { name: String(body.name || '').trim(), handle: normalizeHandle(body.handle), avatar: body.avatar };
      const problem = checkProfile(profile);
      if (problem) throw new HttpError(400, problem);
      // The secret avatar: 32 bytes the person generated by drawing. It seeds their private
      // avatar picture and is mixed into their key. It never leaves this device.
      const secret = /^[\w-]{43}$/.test(body.secretAvatar || '') ? Buffer.from(unb64(body.secretAvatar)) : null;
      if (!secret || secret.length !== 32) throw new HttpError(400, 'Draw your secret avatar first.');
      const keys = newIdentityKeys(secret);
      const createdAt = now();
      const action = enrollAction({ ...profile, sigPub: keys.sigPub, createdAt });
      const s = scan('enroll', action, {
        maxAge: 600,
        onApproved: async palm => {
          if (store.card) return;
          const card = makeCard({ keys, ...profile, human: store.human, issuer, createdAt, palm });
          try {
            await verifyCard(card, verifier);
          } catch (error) {
            return event('blocked', `Could not create your identity: ${error.message}`);
          }
          store.keys = keys;
          store.secretAvatar = b64(secret);
          store.card = card;
          save();
          goOnline();
          event('ok', `Identity ${fingerprint(keys.sigPub)} created and bound to your palm.`);
        },
      });
      return { scan: s.id };
    },

    'POST /api/people/search': ({ body }) => { search(body.handle); return view(); },
    'POST /api/people/request': ({ body }) => { requestConnect(body.id); return view(); },
    'POST /api/people/accept': ({ body }) => { acceptConnect(body.id); return view(); },
    'POST /api/people/ignore': ({ body }) => { if (store.requests?.[body.id]) { delete store.requests[body.id]; save(); } return view(); },

    'POST /api/invites': () => {
      if (!store.card) throw new HttpError(400, 'Create your identity first.');
      const secret = crypto.randomBytes(32);
      const inv = { id: inviteIdOf(secret), secret: b64(secret), createdAt: now(), expiresAt: now() + INVITE_SECONDS, palm: null };
      store.invites[inv.id] = inv;
      save();
      const s = scan('invite', inviteAction({ inviteId: inv.id, inviter: myId(), expiresAt: inv.expiresAt }), {
        maxAge: 600,
        onApproved: palm => {
          inv.palm = palm;
          save();
          join(topic('invite', inv.id), { server: true, client: false });
          event('ok', 'Invite created and signed by your palm. Share the code; it works once, for 24 hours, while you are online.');
        },
        onFailed: () => { delete store.invites[inv.id]; save(); push(); },
      });
      return { scan: s.id };
    },
    'POST /api/invites/revoke': ({ body }) => {
      const inv = store.invites[body.id];
      if (inv) { leave(topic('invite', inv.id)); delete store.invites[inv.id]; save(); push(); }
      return view();
    },
    'POST /api/invites/redeem': ({ body }) => {
      if (!store.card) throw new HttpError(400, 'Create your identity first.');
      const secret = parseInvite(body.code);
      if (store.redeeming) leave(topic('invite', store.redeeming.inviteId));
      store.redeeming = { inviteId: inviteIdOf(secret), secret: b64(secret), since: now() };
      save();
      join(topic('invite', store.redeeming.inviteId), { server: false, client: true });
      event('info', 'Looking for the person who invited you. They need to be online.');
      return view();
    },
    'POST /api/invites/cancel-redeem': () => {
      if (store.redeeming) leave(topic('invite', store.redeeming.inviteId));
      store.redeeming = null;
      save();
      push();
      return view();
    },

    'POST /api/calls': ({ body }) => { startCall(body.to, body.video); return view(); },
    'POST /api/calls/answer': ({ body }) => { answerCall(body.id); return view(); },
    'POST /api/calls/decline': ({ body }) => {
      if (call?.id === body.id && call.state !== 'ended') {
        channels.get(call.peerId)?.send({ t: 'decline', callId: call.id });
        endCall('you declined');
      }
      return view();
    },
    'POST /api/calls/hangup': ({ body }) => { if (call?.id === body.id) endCall('you hung up', { notify: true }); return view(); },
    'POST /api/calls/presence': ({ body }) => { checkPresence(body.id); return view(); },
    'POST /api/scans/cancel': ({ body }) => { cancelScan(body.id); return view(); },

    'POST /api/calls/record': ({ body }) => { askToRecord(body.id, body.transcribe === true); return view(); },
    'POST /api/calls/record/answer': ({ body }) => { answerRecording(body.id, body.allow === true, body.transcribe === true); return view(); },
    'POST /api/calls/record/stop': ({ body }) => { stopRecording(body.id); return view(); },
    'POST /api/recordings/transcript': ({ body }) => recorder.transcript(String(body.id)) ?? { lines: [] },
    'POST /api/recordings/retry': ({ body }) => { recorder.retry(String(body.id)); return view(); },
    'POST /api/recordings/delete': ({ body }) => { recorder.remove(String(body.id)); return view(); },
    'POST /api/recordings/reveal': ({ body }) => {
      const dir = recorder.folder(String(body.id || ''));
      const opener = process.platform === 'win32' ? 'explorer.exe' : process.platform === 'darwin' ? 'open' : 'xdg-open';
      // Phones have no file browser to open: ignore a missing opener instead of crashing.
      spawn(opener, [dir], { detached: true, stdio: 'ignore' }).on('error', () => {}).unref();
      return { ok: true };
    },
  };

  const types = { '.html': 'text/html; charset=utf-8', '.js': 'text/javascript', '.css': 'text/css', '.svg': 'image/svg+xml', '.png': 'image/png' };
  const csp = [
    "default-src 'self'", `script-src 'self' ${issuer}`, `connect-src 'self' ws://localhost:${port} ws://127.0.0.1:${port}`,
    "img-src 'self' data: blob:", "media-src 'self' blob:", `frame-src ${issuer}`, "style-src 'self' 'unsafe-inline'", "object-src 'none'", "base-uri 'none'",
  ].join('; ');
  const localOrigin = origin => !origin || origin === `http://localhost:${port}` || origin === `http://127.0.0.1:${port}`;

  const server = http.createServer(async (req, res) => {
    // DNS rebinding guard: a hostile site that points its own name at 127.0.0.1 gets nothing.
    if (![`localhost:${port}`, `127.0.0.1:${port}`].includes(req.headers.host)) { res.writeHead(421); return res.end(); }
    const url = new URL(req.url, `http://localhost:${port}`);
    // Recording audio from this node's own page: raw PCM, written straight to this computer's disk.
    if (req.method === 'POST' && url.pathname === '/api/rec/pcm') {
      if (!localOrigin(req.headers.origin)) { res.writeHead(403); return res.end(); }
      const c = liveCall();
      const ok = c?.recording?.state === 'on' && url.searchParams.get('id') === c.recording.id;
      const parts = [];
      let size = 0;
      for await (const chunk of req) { size += chunk.length; if (size > 2 * 1024 * 1024) break; parts.push(chunk); }
      const wrote = ok && size <= 2 * 1024 * 1024 && recorder.write(Buffer.concat(parts));
      res.writeHead(wrote ? 204 : 409);
      return res.end();
    }
    const fileMatch = /^\/api\/recordings\/([\w-]+)\/(audio\.wav|transcript\.txt)$/.exec(url.pathname);
    if (req.method === 'GET' && fileMatch) {
      // Only this node's own page: another site could otherwise embed a recording in an <audio> tag.
      const site = req.headers['sec-fetch-site'];
      if (!localOrigin(req.headers.origin) || (site && !['same-origin', 'none'].includes(site))) { res.writeHead(403); return res.end(); }
      const filePath = recorder.file(fileMatch[1], fileMatch[2]);
      if (!filePath || !fs.existsSync(filePath)) { res.writeHead(404); return res.end(); }
      const download = url.searchParams.has('download');
      res.writeHead(200, {
        'content-type': fileMatch[2].endsWith('.wav') ? 'audio/wav' : 'text/plain; charset=utf-8',
        'content-length': fs.statSync(filePath).size, 'cache-control': 'no-store',
        ...(download ? { 'content-disposition': `attachment; filename="palmwire-${fileMatch[1]}-${fileMatch[2]}"` } : {}),
      });
      return fs.createReadStream(filePath).pipe(res);
    }
    const route = routes[`${req.method} ${url.pathname}`];
    if (route) {
      // Only this node's own page may drive it.
      if (!localOrigin(req.headers.origin)) { res.writeHead(403); return res.end(); }
      let body = {};
      if (req.method === 'POST') {
        let raw = '';
        for await (const chunk of req) { raw += chunk; if (raw.length > 512 * 1024) break; }
        try { body = JSON.parse(raw || '{}'); } catch { body = {}; }
      }
      try {
        const out = await route({ body });
        res.writeHead(200, { 'content-type': 'application/json', 'cache-control': 'no-store' });
        return res.end(JSON.stringify(out));
      } catch (error) {
        res.writeHead(error.status || 500, { 'content-type': 'application/json' });
        return res.end(JSON.stringify({ error: error.status ? error.message : 'Something went wrong.' }));
      }
    }
    const rel = url.pathname === '/' ? 'index.html' : url.pathname.slice(1);
    const filePath = path.join(PUBLIC, path.normalize(rel));
    if (!filePath.startsWith(PUBLIC) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) { res.writeHead(404); return res.end('Not found'); }
    res.writeHead(200, { 'content-type': types[path.extname(filePath)] || 'application/octet-stream', 'content-security-policy': csp, 'cache-control': 'no-store' });
    fs.createReadStream(filePath).pipe(res);
  });

  const wss = new WebSocketServer({ server, path: '/ws', maxPayload: 2 * 1024 * 1024, verifyClient: ({ origin }) => localOrigin(origin) });
  wss.on('connection', ws => {
    sockets.add(ws);
    ws.send(JSON.stringify({ type: 'state', state: view() }));
    ws.on('message', (data, isBinary) => {
      // Outgoing media leaves only while a call is live, and only to the verified peer.
      const c = liveCall();
      if (isBinary && c) channels.get(c.peerId)?.sendMedia(Buffer.from(data));
    });
    ws.on('close', () => sockets.delete(ws));
  });

  await new Promise(resolve => server.listen(port, '127.0.0.1', resolve));
  goOnline();
  log(`[${name}] http://localhost:${port}`);

  return {
    url: `http://localhost:${port}`,
    view,
    store,
    /** Test hook: send a raw message to a contact, bypassing the node's own gates. */
    sendRaw: (peerId, msg) => (channels.get(peerId) ?? strangers.get(peerId))?.send(msg),
    async close() {
      for (const ws of sockets) ws.terminate();
      wss.close();
      server.close();
      await swarm.destroy();
    },
  };
}
