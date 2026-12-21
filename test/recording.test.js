import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import createTestnet from 'hyperdht/testnet.js';
import WebSocket from 'ws';
import { startSimIssuer } from '../src/sim-issuer.js';
import { startNode } from '../src/node.js';

/**
 * Recording and transcription on the real stack. A call is recorded only after both
 * people agree, the audio is written to each node's own disk, and whisper.cpp turns it
 * into a transcript on this machine. Nothing is sent to any server.
 */

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'veyns-call-rec-'));
let testnet, sim, alice, bob, mallory;
const wavPath = path.join(import.meta.dirname, 'fixtures', 'two-voices.wav');
const ports = { sim: 17290, alice: 17201, bob: 17202, mallory: 17203 };

const until = async (fn, what, ms = 20_000) => {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    const v = await fn();
    if (v) return v;
    await new Promise(r => setTimeout(r, 100));
  }
  throw new Error(`timed out waiting for ${what}`);
};

async function api(node, route, body) {
  const res = await fetch(node.url + route, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const out = await res.json();
  if (!res.ok) throw Object.assign(new Error(out.error), { status: res.status });
  return out;
}

/** Presses "Scan palm" on the simulated scanner for this node's waiting request. */
async function palm(node, purpose, { deny = false } = {}) {
  const s = await until(() => node.view().scans.find(x => x.purpose === purpose && x.status === 'pending'), `${purpose} scan`);
  await fetch(`${sim.issuer}/approve/${s.requestId}${deny ? '?deny=1' : ''}`, { method: 'POST', redirect: 'manual' });
  return s;
}

async function onboard(node, label) {
  const { nonce } = await api(node, '/api/onboard/start', {});
  const { token } = await (await fetch(`${sim.issuer}/signin`, { method: 'POST', body: JSON.stringify({ client: sim.clientId, nonce, label }) })).json();
  await api(node, '/api/onboard/signin', { token });
  const avatar = 'data:image/svg+xml;base64,' + Buffer.from(`<svg xmlns="http://www.w3.org/2000/svg"><text>${label}</text></svg>`).toString('base64');
  await api(node, '/api/onboard/create', { name: label, handle: label.toLowerCase(), avatar, secretAvatar: secret() });
  await palm(node, 'enroll');
  await until(() => node.view().stage === 'ready', `${label} identity`);
}

async function befriend(a, b) {
  await api(a, '/api/invites', {});
  await palm(a, 'invite');
  const code = await until(() => a.view().invites.find(i => i.status === 'open')?.code, 'invite code');
  await api(b, '/api/invites/redeem', { code });
  const bId = b.view().me.id;
  const aId = a.view().me.id;
  await until(() => a.view().contacts.find(c => c.id === bId && c.online), 'a sees b');
  await until(() => b.view().contacts.find(c => c.id === aId && c.online), 'b sees a');
  return { aId, bId };
}

function wsOf(node) {
  const ws = new WebSocket(node.url.replace('http', 'ws') + '/ws', { origin: node.url });
  ws.media = [];
  ws.on('message', (data, binary) => { if (binary) ws.media.push(Buffer.from(data)); });
  return new Promise(resolve => ws.on('open', () => resolve(ws)));
}

const secret = () => crypto.randomBytes(32).toString('base64url');
const common = () => ({ issuer: sim.issuer, clientId: sim.clientId, backendSecret: sim.secret, simulated: true, bootstrap: testnet.bootstrap });

before(async () => {
  testnet = await createTestnet(3);
  sim = await startSimIssuer({ port: ports.sim, dataDir: path.join(tmp, 'sim') });
  alice = await startNode({ ...common(), name: 'alice', port: ports.alice, dataDir: path.join(tmp, 'alice') });
  bob = await startNode({ ...common(), name: 'bob', port: ports.bob, dataDir: path.join(tmp, 'bob') });
  await onboard(alice, 'Alice');
  await onboard(bob, 'Bob');
  await befriend(alice, bob);
});

after(async () => {
  await Promise.all([alice, bob].map(n => n?.close()));
  sim?.close();
  await testnet?.destroy();
});


async function liveCall() {
  await until(() => !alice.view().call && !bob.view().call, 'idle');
  await api(alice, '/api/calls', { to: bob.view().me.id, video: false });
  await palm(alice, 'call');
  const incoming = await until(() => bob.view().call?.state === 'incoming' && bob.view().call, 'ringing');
  await api(bob, '/api/calls/answer', { id: incoming.id });
  await palm(bob, 'answer');
  await until(() => alice.view().call?.state === 'live' && bob.view().call?.state === 'live', 'live');
  return incoming.id;
}

const pcm = (node, id, data) => fetch(`${node.url}/api/rec/pcm?id=${encodeURIComponent(id)}`, { method: 'POST', headers: { origin: node.url }, body: data });

test('nothing is recorded until the other person agrees', async () => {
  const id = await liveCall();
  await api(alice, '/api/calls/record', { id });
  await until(() => bob.view().call?.recording?.state === 'asked', 'bob is asked');
  assert.equal(alice.view().call.recording.state, 'asking');
  assert.equal(alice.view().recordings.length, 0);

  // While asking, audio is refused.
  const early = await pcm(alice, 'anything', Buffer.alloc(6400));
  assert.equal(early.status, 409);

  await api(bob, '/api/calls/record/answer', { id, allow: false });
  await until(() => alice.view().call?.recording === null, 'alice hears no');
  assert.equal(bob.view().call.recording, null);
  assert.equal(alice.view().recordings.length + bob.view().recordings.length, 0);
  assert.ok(alice.view().events.some(e => e.text.includes('said no to recording')));

  // Bob cannot accept a request that was never made.
  await assert.rejects(api(bob, '/api/calls/record/answer', { id, allow: true }), /No recording request/);
  await api(alice, '/api/calls/hangup', { id });
});

test('another page cannot push audio into a recording', async () => {
  const res = await fetch(`${alice.url}/api/rec/pcm?id=x`, { method: 'POST', headers: { origin: 'https://evil.example' }, body: Buffer.alloc(64) });
  assert.equal(res.status, 403);
});

test('with consent both sides record, and the transcript is made on this computer', async () => {
  const id = await liveCall();
  await api(bob, '/api/calls/record', { id, transcribe: true });
  await until(() => alice.view().call?.recording?.state === 'asked', 'alice is asked');
  assert.equal(alice.view().call.recording.transcribe, true);
  await api(alice, '/api/calls/record/answer', { id, allow: true, transcribe: true });
  const aRec = await until(() => alice.view().call?.recording?.state === 'on' && alice.view().call.recording, 'alice recording');
  const bRec = await until(() => bob.view().call?.recording?.state === 'on' && bob.view().call.recording, 'bob recording');

  // Each page sends its own stereo PCM (left me, right them) in one-second pieces.
  const audio = fs.readFileSync(wavPath).subarray(44);
  for (let o = 0; o < audio.length; o += 64000 + 2) {
    // Odd-sized pieces on purpose: the node must keep frames whole.
    assert.equal((await pcm(alice, aRec.id, audio.subarray(o, o + 64000 + 2))).status, 204);
  }
  assert.equal((await pcm(bob, bRec.id, audio.subarray(0, 32000 * 4))).status, 204);
  // The wrong recording id is refused.
  assert.equal((await pcm(alice, 'not-this-recording', Buffer.alloc(64))).status, 409);

  await api(bob, '/api/calls/record/stop', { id });
  await until(() => alice.view().call?.recording === null, 'stop reaches alice');

  const saved = alice.view().recordings[0];
  assert.equal(saved.peer, 'Bob');
  assert.ok(Math.abs(saved.seconds - 14) <= 1, `about 14 seconds, got ${saved.seconds}`);
  const wav = fs.readFileSync(path.join(tmp, 'alice', 'recordings', saved.id, 'audio.wav'));
  assert.equal(wav.toString('latin1', 0, 4), 'RIFF');
  assert.equal(wav.readUInt16LE(22), 2);
  assert.equal(wav.readUInt32LE(24), 16000);
  assert.equal(wav.readUInt32LE(40), wav.length - 44);
  assert.equal((wav.length - 44) % 4, 0);
  assert.equal(bob.view().recordings[0].peer, 'Alice', 'bob keeps his own copy');

  if (!alice.view().transcriber) return; // no whisper.cpp next to the app: the audio is still kept
  const done = await until(() => ['done', 'failed'].includes(alice.view().recordings[0].status) && alice.view().recordings[0], 'transcript', 120_000);
  assert.equal(done.status, 'done', done.error);
  const t = await api(alice, '/api/recordings/transcript', { id: saved.id });
  const me = t.lines.filter(l => l.who === 'me').map(l => l.text).join(' ');
  const them = t.lines.filter(l => l.who === 'them').map(l => l.text).join(' ');
  assert.match(me, /wire transfer/i);
  assert.match(them, /confirm/i);
  const txt = await (await fetch(`${alice.url}/api/recordings/${saved.id}/transcript.txt`)).text();
  assert.match(txt, /\] Alice: Hello/);
  assert.match(txt, /\] Bob: Yes/);

  await api(alice, '/api/calls/hangup', { id });
  assert.ok((await api(alice, '/api/recordings/delete', { id: saved.id })).recordings.every(r => r.id !== saved.id));
  assert.ok(!fs.existsSync(path.join(tmp, 'alice', 'recordings', saved.id)));
});

test('hanging up while recording saves the file', async () => {
  const id = await liveCall();
  await api(alice, '/api/calls/record', { id });
  await until(() => bob.view().call?.recording?.state === 'asked', 'bob is asked');
  await api(bob, '/api/calls/record/answer', { id, allow: true });
  const rec = await until(() => alice.view().call?.recording?.state === 'on' && alice.view().call.recording, 'recording');
  await pcm(alice, rec.id, Buffer.alloc(64000 * 2));
  await api(bob, '/api/calls/hangup', { id });
  await until(() => alice.view().recordings.find(r => r.id === rec.id && r.status !== 'recording'), 'saved on hangup');
  assert.equal(alice.view().recordings.find(r => r.id === rec.id).seconds, 2);
});

test('another site cannot embed or fetch a recording', async () => {
  const id = await liveCall();
  await api(alice, '/api/calls/record', { id });
  await until(() => bob.view().call?.recording?.state === 'asked', 'bob is asked');
  await api(bob, '/api/calls/record/answer', { id, allow: true });
  const rec = await until(() => alice.view().call?.recording?.state === 'on' && alice.view().call.recording, 'recording');
  await pcm(alice, rec.id, Buffer.alloc(64000 * 2));
  await api(alice, '/api/calls/hangup', { id });
  const url = `${alice.url}/api/recordings/${rec.id}/audio.wav`;
  assert.equal((await fetch(url, { headers: { 'sec-fetch-site': 'cross-site' } })).status, 403);
  assert.equal((await fetch(url, { headers: { origin: 'https://evil.example' } })).status, 403);
  assert.equal((await fetch(url, { headers: { 'sec-fetch-site': 'same-origin' } })).status, 200);
  assert.equal((await fetch(`${alice.url}/api/recordings/..%2F..%2Fnode.json/audio.wav`)).status, 404);
});

test('a transcript needs its own yes: recording only means no transcript on either side', async () => {
  const id = await liveCall();
  await api(alice, '/api/calls/record', { id, transcribe: true });
  await until(() => bob.view().call?.recording?.state === 'asked', 'bob is asked');
  await api(bob, '/api/calls/record/answer', { id, allow: true, transcribe: false });
  const rec = await until(() => alice.view().call?.recording?.state === 'on' && alice.view().call.recording, 'recording');
  assert.equal(rec.transcribe, false);
  assert.equal(bob.view().call.recording.transcribe, false);
  const audio = fs.readFileSync(wavPath).subarray(44);
  await pcm(alice, rec.id, audio);
  await pcm(bob, rec.id, audio);
  await api(alice, '/api/calls/hangup', { id });
  for (const node of [alice, bob]) {
    const saved = await until(() => node.view().recordings.find(r => r.id === rec.id && r.status !== 'recording'), 'saved');
    assert.equal(saved.status, 'saved');
    assert.equal(saved.transcribe, false);
    await api(node, '/api/recordings/retry', { id: rec.id });
    await new Promise(r => setTimeout(r, 1500));
    assert.equal(node.view().recordings.find(r => r.id === rec.id).status, 'saved', 'retry cannot start a transcript');
    assert.equal((await api(node, '/api/recordings/transcript', { id: rec.id })).lines.length, 0);
    assert.equal((await fetch(`${node.url}/api/recordings/${rec.id}/transcript.txt`)).status, 404);
  }
  assert.ok(!fs.existsSync(path.join(tmp, 'alice', 'recordings', rec.id, 'transcript.json')));
});

test('a transcript that was never asked for cannot be agreed to', async () => {
  const id = await liveCall();
  await api(alice, '/api/calls/record', { id, transcribe: false });
  await until(() => bob.view().call?.recording?.state === 'asked', 'bob is asked');
  assert.equal(bob.view().call.recording.transcribe, false);
  await api(bob, '/api/calls/record/answer', { id, allow: true, transcribe: true });
  const rec = await until(() => alice.view().call?.recording?.state === 'on' && alice.view().call.recording, 'recording');
  assert.equal(rec.transcribe, false);
  assert.equal(bob.view().call.recording.transcribe, false);
  await api(alice, '/api/calls/hangup', { id });
});
