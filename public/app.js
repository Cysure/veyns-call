// Veyns Call UI. It only shows state and carries media; the local node enforces every gate.
import { secretAvatarSvg, entropyPad, b64urlToBytes, bytesToB64url } from './secret-avatar.js';

const $ = id => document.getElementById(id);
let state = null;
let ws = null;
let avatar = null;
let secretSeed = null;   // during setup: the seed being drawn
let secretSvg = null;    // after setup: the person's secret avatar, rendered once

async function api(path, body) {
  const res = await fetch(path, body === undefined ? {} : { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(body) });
  const out = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(out.error || `Request failed (${res.status})`);
  return out;
}

const esc = s => String(s ?? '').replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
const time = t => new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

/* ------------------------------------------------------------ socket */

function connect() {
  ws = new WebSocket(`ws://${location.host}/ws`);
  ws.binaryType = 'arraybuffer';
  ws.onmessage = e => {
    if (typeof e.data !== 'string') return media.receive(e.data);
    const msg = JSON.parse(e.data);
    if (msg.type === 'state') render(msg.state);
    if (msg.type === 'media-reset') media.resetRemote();
  };
  ws.onclose = () => setTimeout(connect, 1000);
}

/* ------------------------------------------------------------ render */

function render(next) {
  const prevCall = state?.call;
  state = next;
  document.title = state.me ? `Palmwire · ${state.me.name}` : 'Palmwire';
  $('sim-banner').hidden = !state.config.simulated;
  if (state.device) $('device-link').href = state.device;
  $('view-signin').hidden = state.stage !== 'signin';
  $('view-create').hidden = state.stage !== 'create';
  $('view-home').hidden = state.stage !== 'ready';
  if (state.stage === 'create' && !avatar) shuffleAvatar();
  if (state.stage === 'create') startPad();
  if (state.secretAvatar && !secretSvg) secretSvg = secretAvatarSvg(b64urlToBytes(state.secretAvatar));
  if (state.stage === 'ready') renderHome();
  renderScan();
  renderCall(prevCall);
}

function renderHome() {
  const { me, contacts, invites, events, redeeming } = state;
  $('me-avatar').src = me.avatar;
  $('me-name').textContent = me.name;
  $('me-fp').textContent = me.fingerprint;

  $('contacts-count').textContent = contacts.length ? `${contacts.filter(c => c.online).length} online` : '';
  $('contacts-empty').hidden = contacts.length > 0;
  $('contacts').innerHTML = contacts.map(c => `
    <li class="contact ${c.online ? 'online' : ''}">
      <img class="avatar sm" src="${esc(c.avatar)}" alt="">
      <div class="who"><b>${esc(c.name)} <span class="mute">@${esc(c.handle || '')}</span></b><span class="mono"><span class="dot"></span>${c.online ? 'online' : 'offline'} · ✓ palm · ${esc(c.fingerprint.slice(0, 9))}</span>${!c.online && c.reach ? `<span class="small mute reach">${esc(c.reach)}</span>` : ''}</div>
      <button class="btn ghost icon" data-call="${esc(c.id)}" data-video="0" ${c.online ? '' : 'disabled'} title="Voice call" aria-label="Voice call ${esc(c.name)}"><svg class="ic" viewBox="0 0 24 24"><path d="M5 4h3l2 5-2.5 1.5a11 11 0 0 0 6 6L15 14l5 2v3a2 2 0 0 1-2 2A16 16 0 0 1 3 6a2 2 0 0 1 2-2z"/></svg></button>
      <button class="btn primary icon" data-call="${esc(c.id)}" data-video="1" ${c.online ? '' : 'disabled'} title="Video call" aria-label="Video call ${esc(c.name)}"><svg class="ic" viewBox="0 0 24 24"><rect x="3" y="6" width="13" height="12" rx="2"/><path d="M16 10.5l5-3v9l-5-3z"/></svg></button>
    </li>`).join('');

  const person = (p, actions) => `
    <li class="contact ${p.reachable ? 'online' : ''}">
      <img class="avatar sm" src="${esc(p.avatar)}" alt="">
      <div class="who"><b>${esc(p.name)} <span class="mute">@${esc(p.handle)}</span></b><span class="mono">${esc(p.fingerprint)}</span></div>
      ${actions}
    </li>`;
  const search = state.searches[0];
  $('results').innerHTML = !search ? '' : search.results.length
    ? search.results.map(r => person(r, r.contact ? '<span class="badge ok">Contact</span>'
      : r.requested === 'sent' ? '<span class="mute small">Request sent</span>'
      : r.requested === 'scanning' ? '<span class="mute small">Waiting for your palm…</span>'
      : `<button class="btn small primary" data-connect="${esc(r.id)}" ${r.reachable ? '' : 'disabled'}>Connect with palm</button>`)).join('')
    : `<li class="mute small">${search.active ? `Looking for @${esc(search.handle)} on the network…${search.reach ? ` ${esc(search.reach)}` : ''}` : `Nobody called @${esc(search.handle)} is online right now.${search.reach ? ` ${esc(search.reach)}` : ''}`}</li>`;
  $('requests-wrap').hidden = !state.requests.length;
  $('requests').innerHTML = state.requests.map(r => person(r,
    `<button class="btn small primary" data-accept="${esc(r.id)}">Accept with palm</button><button class="btn small ghost" data-ignore="${esc(r.id)}">Ignore</button>`)).join('');

  $('invites').innerHTML = invites.filter(i => i.status !== 'expired').map(i => `
    <li class="invite-item">
      ${i.status === 'open' ? `<code>${esc(i.code)}</code><div class="row"><button class="btn small primary" data-copy="${esc(i.code)}">Copy code</button><button class="btn small ghost" data-revoke="${esc(i.id)}">Revoke</button><span class="mute small">expires ${time(i.expiresAt)}</span></div>`
      : i.status === 'used' ? `<span class="small">✓ Used by <b>${esc(i.usedBy)}</b></span>`
      : '<span class="mute small">Waiting for your palm…</span>'}
    </li>`).join('');
  $('redeeming').hidden = !redeeming;

  renderRecordings();
  $('events').innerHTML = events.map(e => `<li class="${e.kind === 'blocked' ? 'blocked' : ''}"><time>${time(e.at)}</time><span class="k-${e.kind}"></span><span>${esc(e.text)}</span></li>`).join('');
}

const PURPOSE = { enroll: 'Bind your palm', invite: 'Sign the invite', call: 'Place the call', answer: 'Answer the call', presence: 'Prove it is still you', connect: 'Connect with someone' };

function renderScan() {
  const s = state.scans.find(x => ['requesting', 'pending'].includes(x.status));
  const failed = !s && state.scans.find(x => x.status === 'failed' && x.purpose === 'enroll');
  $('scan-sheet').hidden = !s;
  if (failed) $('create-error').textContent = failed.error;
  if (!s) return;
  // During setup the secret avatar exists only in this page; afterwards the node holds it.
  const secret = secretSvg || (secretSeed && secretAvatarSvg(secretSeed));
  $('scan-secret').hidden = $('scan-secret-note').hidden = !secret;
  if (secret && $('scan-secret').dataset.svg !== secret) { $('scan-secret').innerHTML = secret; $('scan-secret').dataset.svg = secret; }
  $('scan-purpose').textContent = PURPOSE[s.purpose] || 'Palm scan';
  $('scan-statement').textContent = s.statement;
  $('scan-status').textContent = s.status === 'requesting' ? 'Sending the request to your scanner…' : 'Put your palm on your Veyns scanner.';
  $('scan-open').hidden = !s.approvalUrl;
  if (s.approvalUrl) $('scan-open').href = s.approvalUrl;
  $('scan-cancel').dataset.id = s.id;
}

const CALL_TEXT = {
  out: { scanning: 'Scan your palm to place the call', ringing: 'Ringing… they must scan their palm to answer', live: '', ended: 'Call ended' },
  in: { incoming: 'is calling you · their palm verified', scanning: 'Scan your palm to answer', live: '', ended: 'Call ended' },
};

function renderCall(prev) {
  const c = state.call;
  $('call').hidden = !c;
  if (!c) { media.stop(); tap.stop(); return; }
  $('call-avatar').src = c.peer?.avatar || '';
  if (secretSvg && !$('call-secret').innerHTML) $('call-secret').innerHTML = secretSvg;
  $('call-name').textContent = c.peer?.name || 'Unknown';
  $('call-fp').textContent = c.peer?.fingerprint || '';
  const live = c.state === 'live';
  $('call').className = `call ${live ? 'live' : ''} ${live && c.video ? 'has-video' : ''}`;
  $('local').hidden = !(live && c.video);
  $('av-bar').hidden = !live;
  if (!live) $('av-menu').hidden = true;
  $('call-state').textContent = live ? `Live · ${c.video ? 'video' : 'voice'}` : c.state === 'ended' ? `Call ended · ${c.endReason}` : CALL_TEXT[c.direction][c.state];
  $('call-answer').hidden = !(c.direction === 'in' && c.state === 'incoming');
  $('call-presence').hidden = !live;
  $('call-presence').disabled = Boolean(c.presence);
  $('call-presence').textContent = c.presence ? 'Waiting for their palm…' : "Verify it's them";
  renderVerified(c, prev, live);
  $('call-end').textContent = c.direction === 'in' && c.state === 'incoming' ? 'Decline' : c.state === 'ended' ? 'Close' : 'End';
  const callerOk = c.proofs?.caller, calleeOk = c.proofs?.callee;
  $('call-proofs').innerHTML = [
    `<span class="proof ${callerOk ? 'ok' : ''}">${callerOk ? '✓' : '…'} Caller palm</span>`,
    `<span class="proof ${calleeOk ? 'ok' : ''}">${calleeOk ? '✓' : '…'} Answer palm</span>`,
    live ? '<span class="proof ok">🔒 ML-KEM-768 + X25519</span>' : '',
  ].join('');
  $('call-note').textContent = live ? 'Media goes peer to peer. No server can see or record this call.' : '';

  // Recording: asked for by one side, agreed by the other, written only to each person's own disk.
  const rec = live ? c.recording : null;
  $('call-rec').hidden = !live;
  $('call-rec').disabled = rec?.state === 'asking' || rec?.state === 'asked';
  $('call-rec').classList.toggle('on', rec?.state === 'on');
  $('call-rec').textContent = rec?.state === 'on' ? 'Stop recording' : 'Record';
  $('rec-ask').hidden = rec?.state !== 'asked';
  $('rec-ask-who').textContent = c.peer?.name || 'They';
  $('rec-ask-what').textContent = rec?.transcribe ? 'wants to record this call and make a transcript of it. You can allow the recording and still refuse the transcript.' : 'wants to record this call (no transcript).';
  $('rec-allow-both').hidden = !rec?.transcribe;
  $('rec-allow').textContent = rec?.transcribe ? 'Recording only' : 'Allow recording';
  $('rec-allow').className = `btn small ${rec?.transcribe ? 'ghost' : 'primary'}`;
  if (!live || rec) $('rec-menu').hidden = true;
  $('rec-pill').hidden = !rec || rec.state === 'asked';
  $('rec-pill').classList.toggle('wait', rec?.state === 'asking');
  if (rec?.state === 'asking') $('rec-text').textContent = rec.transcribe ? 'Waiting for them to agree to recording and a transcript…' : 'Waiting for them to agree to recording…';
  if (rec?.state === 'on') $('rec-pill').dataset.transcribe = rec.transcribe ? '1' : '0';
  if (rec?.state === 'on') tap.start(rec.id); else tap.stop();

  if (live && !(prev && prev.id === c.id && prev.state === 'live')) media.start(c);
  if (!live) media.stop();
}

/* ------------------------------------------- palm verified, both sides */

const clock = t => new Date(t * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
let bannerTimer = null;

function showBanner(kind, text, hold) {
  const b = $('vbanner');
  clearTimeout(bannerTimer);
  b.className = `vbanner ${kind}`;
  $('vbanner-ic').textContent = kind === 'ok' ? '✓' : '';
  $('vbanner-text').textContent = text;
  b.hidden = false;
  if (!hold) bannerTimer = setTimeout(() => { b.hidden = true; }, 7000);
}

/**
 * A live call means both palms were verified to start it, so the green badge is always on.
 * A re-check shows on both screens: the asker sees the result, and the person who scanned
 * sees that the other side accepted it.
 */
function renderVerified(c, prev, live) {
  const who = c.peer?.name || 'They';
  const peerOk = live || (c.direction === 'in' && c.proofs?.caller);
  $('vb-them').hidden = !peerOk;
  $('vb-them-text').textContent = c.checkedThem ? `Palm verified · re-checked ${clock(c.checkedThem)}` : 'Palm verified';
  $('vb-me').hidden = !live;
  $('vb-me-text').textContent = c.checkedMe ? `You: re-verified ${clock(c.checkedMe)}` : 'You: palm verified';
  $('call-avatar').classList.toggle('verified', Boolean(peerOk));
  if (!live) { $('vbanner').hidden = true; return; }
  const same = prev && prev.id === c.id;
  if (c.checkedThem && (!same || prev.checkedThem !== c.checkedThem)) showBanner('ok', `${who} verified their palm. It's really them.`);
  else if (c.checkedMe && (!same || prev.checkedMe !== c.checkedMe)) showBanner('ok', `You verified your palm. ${who} sees you are verified.`);
  else if (c.askedMe?.status === 'scanning') showBanner('wait', `${who} asked you to verify it's you. Scan your palm.`, true);
  else if (c.askedMe?.status === 'sent') showBanner('wait', `Palm scanned. Waiting for ${who} to confirm…`, true);
  else if (c.presence) showBanner('wait', `Waiting for ${who} to scan their palm…`, true);
  else if (same && (prev.presence || prev.askedMe) && !$('vbanner').classList.contains('ok')) $('vbanner').hidden = true;
}

/* ------------------------------------------- my microphone and camera */

// One capture for the whole page, shared by the call and the check on the home screen. The
// stream that goes out never changes its tracks (MediaRecorder stops if it does): sound runs
// through WebAudio, so mute and a new microphone only change what feeds it, and the picture
// is drawn onto a canvas, so camera off and a new camera only change what is drawn. Mic and
// camera are asked for one at a time, so one failing never takes the other down, and the
// reason a device failed is shown in words instead of being covered up.
const av = (() => {
  const users = new Set();
  let ac = null, gain = null, analyser = null, dest = null, micSrc = null, micStream = null;
  let camStream = null, camVideo = null, canvas = null, g = null, drawTimer = null, meterTimer = null;
  let out = null, wantVideo = false;
  const st = { muted: false, camOff: localStorage.getItem('pw-cam-off') === '1', micErr: '', camErr: '', level: 0, micName: '', camName: '' };
  const pref = kind => localStorage.getItem(`pw-dev-${kind}`) || '';

  const why = (e, what) => {
    const n = e?.name || '';
    if (n === 'NotAllowedError' || n === 'SecurityError') return `${what} blocked. Allow Palmwire to use it in your system's privacy settings, then try again.`;
    if (n === 'NotFoundError' || n === 'OverconstrainedError') return `No ${what.toLowerCase()} found.`;
    if (n === 'NotReadableError' || n === 'AbortError') return `${what} is in use by another app, or did not start. Close other apps that use it and try again.`;
    return `${what} did not start: ${e?.message || n || 'unknown error'}`;
  };

  async function grab(kind, constraints) {
    const id = pref(kind);
    const ask = id ? { ...constraints, deviceId: { exact: id } } : constraints;
    const key = kind === 'audioinput' ? 'audio' : 'video';
    try {
      return await navigator.mediaDevices.getUserMedia({ [key]: ask });
    } catch (e) {
      // The saved device may be unplugged: try the default before giving up.
      if (id && (e.name === 'OverconstrainedError' || e.name === 'NotFoundError')) {
        return navigator.mediaDevices.getUserMedia({ [key]: constraints });
      }
      throw e;
    }
  }

  async function openMic() {
    micStream?.getTracks().forEach(t => t.stop());
    micSrc?.disconnect();
    micStream = micSrc = null;
    try {
      micStream = await grab('audioinput', { echoCancellation: true, noiseSuppression: true, autoGainControl: true });
      const track = micStream.getAudioTracks()[0];
      st.micName = track?.label || '';
      st.micErr = '';
      track?.addEventListener('ended', () => { st.micErr = 'Microphone stopped (unplugged?). Pick another one.'; render(); });
      micSrc = ac.createMediaStreamSource(micStream);
      micSrc.connect(gain);
      micSrc.connect(analyser);
    } catch (e) {
      st.micErr = why(e, 'Microphone');
      st.micName = '';
    }
  }

  async function openCam() {
    camStream?.getTracks().forEach(t => t.stop());
    camStream = null;
    if (camVideo) camVideo.srcObject = null;
    if (st.camOff) { st.camErr = ''; return; }
    try {
      camStream = await grab('videoinput', { width: { ideal: 640 }, height: { ideal: 480 }, frameRate: { ideal: 24 } });
      const track = camStream.getVideoTracks()[0];
      st.camName = track?.label || '';
      st.camErr = '';
      track?.addEventListener('ended', () => { st.camErr = 'Camera stopped (unplugged?). Pick another one.'; render(); });
      camVideo.srcObject = camStream;
      camVideo.play().catch(() => {});
      render();
    } catch (e) {
      st.camErr = why(e, 'Camera');
      st.camName = '';
    }
  }

  function draw() {
    const W = canvas.width, H = canvas.height;
    if (camStream && !st.camOff && camVideo.readyState >= 2 && camVideo.videoWidth) {
      // Cover the frame, cropping what does not fit.
      const vw = camVideo.videoWidth, vh = camVideo.videoHeight, k = Math.max(W / vw, H / vh);
      const dw = vw * k, dh = vh * k;
      g.drawImage(camVideo, (W - dw) / 2, (H - dh) / 2, dw, dh);
      return;
    }
    const grad = g.createLinearGradient(0, 0, W, H);
    grad.addColorStop(0, '#1d1840'); grad.addColorStop(1, '#0b2f3d');
    g.fillStyle = grad; g.fillRect(0, 0, W, H);
    g.fillStyle = '#fff'; g.textAlign = 'center';
    g.font = '600 30px system-ui, sans-serif';
    g.fillText(state?.me?.name || 'Palmwire', W / 2, H / 2 - 10);
    g.font = '18px system-ui, sans-serif'; g.fillStyle = '#ffffffb0';
    g.fillText(st.camOff ? 'Camera off' : st.camErr ? 'Camera not working' : 'Starting camera…', W / 2, H / 2 + 26);
  }

  async function open(who, video) {
    users.add(who);
    if (out && (!video || wantVideo)) return out;
    if (out) closeAll();
    wantVideo = video;
    ac = new AudioContext();
    gain = ac.createGain();
    gain.gain.value = st.muted ? 0 : 1;
    analyser = ac.createAnalyser();
    analyser.fftSize = 512;
    dest = ac.createMediaStreamDestination();
    gain.connect(dest);
    await ac.resume().catch(() => {});
    await openMic();
    out = new MediaStream(dest.stream.getAudioTracks());
    if (video) {
      camVideo = Object.assign(document.createElement('video'), { muted: true, playsInline: true });
      canvas = Object.assign(document.createElement('canvas'), { width: 640, height: 480 });
      g = canvas.getContext('2d');
      draw();
      await openCam();
      // A timer, not animation frames: those stop when the window is in the background.
      drawTimer = setInterval(draw, 1000 / 24);
      for (const t of canvas.captureStream(24).getVideoTracks()) out.addTrack(t);
    }
    const buf = new Uint8Array(analyser.fftSize);
    meterTimer = setInterval(() => {
      if (ac.state === 'suspended') ac.resume().catch(() => {});
      analyser.getByteTimeDomainData(buf);
      let peak = 0;
      for (const v of buf) peak = Math.max(peak, Math.abs(v - 128));
      st.level = Math.max(peak / 128, st.level * 0.8);
      meter();
    }, 60);
    listDevices();
    render();
    return out;
  }

  function closeAll() {
    clearInterval(drawTimer); clearInterval(meterTimer);
    drawTimer = meterTimer = null;
    micStream?.getTracks().forEach(t => t.stop());
    camStream?.getTracks().forEach(t => t.stop());
    out?.getTracks().forEach(t => t.stop());
    ac?.close().catch(() => {});
    ac = gain = analyser = dest = micSrc = micStream = camStream = camVideo = canvas = g = out = null;
    st.level = 0;
  }

  function close(who) {
    users.delete(who);
    if (!users.size) closeAll();
    render();
  }

  async function listDevices() {
    let list = [];
    try { list = await navigator.mediaDevices.enumerateDevices(); } catch {}
    for (const sel of document.querySelectorAll('select[data-dev]')) {
      const kind = sel.dataset.dev;
      const mine = list.filter(d => d.kind === kind);
      const chosen = pref(kind);
      sel.innerHTML = `<option value="">Default</option>` + mine.map((d, i) =>
        `<option value="${esc(d.deviceId)}">${esc(d.label || `${kind === 'audioinput' ? 'Microphone' : 'Camera'} ${i + 1}`)}</option>`).join('');
      sel.value = mine.some(d => d.deviceId === chosen) ? chosen : '';
    }
  }
  navigator.mediaDevices?.addEventListener?.('devicechange', listDevices);

  async function pick(kind, id) {
    localStorage.setItem(`pw-dev-${kind}`, id);
    for (const sel of document.querySelectorAll(`select[data-dev="${kind}"]`)) sel.value = id;
    if (!out) return;
    if (kind === 'audioinput') await openMic(); else if (wantVideo) await openCam();
    render();
  }

  function setMuted(m) {
    st.muted = m;
    if (gain) gain.gain.value = m ? 0 : 1;
    render();
  }

  async function setCamOff(off) {
    st.camOff = off;
    localStorage.setItem('pw-cam-off', off ? '1' : '0');
    if (out && wantVideo) await openCam();
    render();
  }

  function meter() {
    for (const el of document.querySelectorAll('.mic-meter')) {
      el.style.setProperty('--level', st.muted || st.micErr ? 0 : Math.min(1, st.level * 1.6).toFixed(3));
      el.classList.toggle('muted', st.muted);
      el.classList.toggle('dead', Boolean(st.micErr));
    }
  }

  function render() {
    meter();
    const live = Boolean(out);
    for (const b of document.querySelectorAll('[data-av="mute"]')) {
      b.classList.toggle('off', st.muted);
      b.textContent = st.muted ? 'Unmute' : 'Mute';
      b.disabled = !live || Boolean(st.micErr);
    }
    for (const b of document.querySelectorAll('[data-av="cam"]')) {
      b.classList.toggle('off', st.camOff);
      b.textContent = st.camOff ? 'Camera on' : 'Camera off';
      b.hidden = live && !wantVideo;
    }
    const problems = [st.micErr, wantVideo && !st.camOff ? st.camErr : ''].filter(Boolean);
    for (const el of document.querySelectorAll('.av-problem')) {
      el.textContent = problems.join(' ');
      el.hidden = !problems.length;
    }
    for (const el of document.querySelectorAll('.av-using')) {
      const parts = [];
      if (live) parts.push(st.micErr ? 'No microphone' : `Mic: ${st.micName || 'default'}${st.muted ? ' (muted)' : ''}`);
      if (live && wantVideo) parts.push(st.camOff ? 'Camera off' : st.camErr ? 'No camera' : `Camera: ${st.camName || 'default'}`);
      el.textContent = parts.join(' · ');
    }
    const camShown = Boolean(camStream) && !st.camOff;
    for (const v of [$('local'), $('av-check-video')]) v?.classList.toggle('mirror', camShown);
    const check = $('av-check-video');
    if (check) {
      check.srcObject = users.has('check') && wantVideo ? out : null;
      check.hidden = !(users.has('check') && wantVideo);
    }
    if ($('av-check')) $('av-check').textContent = users.has('check') ? 'Stop the check' : 'Check mic and camera';
  }

  document.addEventListener('click', e => {
    const b = e.target.closest('[data-av]');
    if (!b) return;
    if (b.dataset.av === 'mute') setMuted(!st.muted);
    if (b.dataset.av === 'cam') setCamOff(!st.camOff);
    if (b.dataset.av === 'devices') { const m = $('av-menu'); m.hidden = !m.hidden; if (!m.hidden) listDevices(); }
  });
  document.addEventListener('change', e => {
    const sel = e.target.closest('select[data-dev]');
    if (sel) pick(sel.dataset.dev, sel.value);
  });

  return { open, close, render, listDevices, get busy() { return users.has('call'); }, get checking() { return users.has('check'); } };
})();

$('av-check').addEventListener('click', async () => {
  if (av.checking) return av.close('check');
  await av.open('check', true);
  av.render();
});
av.listDevices();
av.render();

/* ------------------------------------------------------------- media */

const media = (() => {
  let stream = null, recorder = null, ms = null, sb = null, queue = [], current = null;

  const mimeFor = video => {
    const options = video ? ['video/webm;codecs=vp8,opus', 'video/webm'] : ['audio/webm;codecs=opus', 'audio/webm'];
    return options.find(m => window.MediaRecorder?.isTypeSupported(m) && window.MediaSource?.isTypeSupported(m)) || options[0];
  };

  async function start(c) {
    // The node can go live and pass on the other side's first chunks before the state
    // message reaches this page. The first chunk carries the WebM header, and without it
    // nothing after it plays, so keep what arrived early.
    const early = queue;
    stop();
    current = c;
    queue = early;
    resetRemote(true);
    const all = await av.open('call', c.video);
    if (current !== c) return stop();
    // A voice call sends sound only, even when the check on the home screen has the camera open.
    stream = c.video ? all : new MediaStream(all.getAudioTracks());
    $('local').srcObject = c.video ? stream : null;
    recorder = new MediaRecorder(stream, { mimeType: mimeFor(c.video), videoBitsPerSecond: 900_000, audioBitsPerSecond: 48_000 });
    recorder.ondataavailable = async e => {
      if (e.data.size && ws?.readyState === 1) ws.send(await e.data.arrayBuffer());
    };
    recorder.start(120);
  }

  function stop() {
    current = null;
    try { recorder?.stop(); } catch {}
    recorder = null;
    av.close('call');
    stream = null;
    $('local').srcObject = null;
    $('remote').removeAttribute('src');
    $('remote').load();
    $('hear').hidden = true;
    ms = sb = null;
    queue = [];
  }

  function resetRemote(keep = false) {
    if (!keep) queue = [];
    sb = null;
    const c = state?.call;
    if (!c || c.state !== 'live') return;
    ms = new MediaSource();
    const video = $('remote');
    video.src = URL.createObjectURL(ms);
    ms.addEventListener('sourceopen', () => {
      sb = ms.addSourceBuffer(mimeFor(c.video));
      sb.mode = 'sequence';
      sb.addEventListener('updateend', pump);
      pump();
    }, { once: true });
    video.muted = false;
    $('hear').hidden = true;
    video.play().catch(() => {
      // The browser refused sound without a fresh click (the palm scan took
      // the focus away). Play muted so the picture runs, and ask for a tap.
      video.muted = true;
      video.play().catch(() => {});
      $('hear').hidden = false;
    });
  }

  function unmuteRemote() {
    const video = $('remote');
    if (!video.muted) return;
    video.muted = false;
    video.play().then(() => { $('hear').hidden = true; }).catch(() => { video.muted = true; });
  }
  $('hear').addEventListener('click', unmuteRemote);
  // Any click on the page counts as permission to play sound.
  document.addEventListener('pointerdown', unmuteRemote, true);
  document.addEventListener('keydown', unmuteRemote, true);

  function pump() {
    if (!sb || sb.updating || !queue.length) return;
    try {
      sb.appendBuffer(queue.shift());
    } catch {
      queue = [];
    }
    // Stay close to real time: if the buffer runs ahead, skip forward.
    const v = $('remote');
    if (sb.buffered.length) {
      const end = sb.buffered.end(sb.buffered.length - 1);
      if (end - v.currentTime > 1.2) v.currentTime = end - 0.25;
    }
  }

  function receive(buf) {
    // The node only passes media on for a live call with the verified peer, so a chunk
    // is kept even if this page has not yet heard that the call went live.
    if (!state?.call || state.call.state === 'ended') return;
    queue.push(buf);
    if (queue.length > 200) queue.splice(0, queue.length - 200);
    pump();
  }

  return { start, stop, receive, resetRemote, get stream() { return stream; } };
})();

/* --------------------------------------------------------- recording */

// Mixes my microphone (left) and the other person (right) into 16 kHz stereo PCM and posts it
// to this computer's own node, which writes it to disk. Nothing here talks to anyone else.
const tap = (() => {
  let ac = null, node = null, id = null, pending = [], timer = null, clockTimer = null, startedAt = 0;

  let pos = 0; // read position carried between flushes, in input samples

  /** Joins the blocks and resamples them to 16 kHz (the audio card may run at 44.1 or 48 kHz). */
  function flush() {
    if (!pending.length || !id) return;
    let n = 0;
    for (const [l] of pending) n += l.length;
    const L = new Float32Array(n), R = new Float32Array(n);
    let k = 0;
    for (const [l, r] of pending) { L.set(l, k); R.set(r, k); k += l.length; }
    pending = [];
    const step = (ac?.sampleRate || 16000) / 16000;
    const out = [];
    for (; pos < n - 1; pos += step) {
      const i = Math.floor(pos), f = pos - i;
      out.push(L[i] + (L[i + 1] - L[i]) * f, R[i] + (R[i + 1] - R[i]) * f);
    }
    pos -= n;
    if (pos < 0) pos = 0;
    const pcm = new Int16Array(out.length);
    for (let i = 0; i < out.length; i++) pcm[i] = Math.max(-1, Math.min(1, out[i])) * 0x7fff;
    fetch(`/api/rec/pcm?id=${encodeURIComponent(id)}`, { method: 'POST', headers: { 'content-type': 'application/octet-stream' }, body: pcm.buffer }).catch(() => {});
  }

  async function start(recId) {
    if (id === recId) return;
    stop();
    id = recId;
    startedAt = Date.now();
    try {
      ac = new AudioContext();
      pos = 0;
      await ac.audioWorklet.addModule('rec-worklet.js');
      if (id !== recId) return;
      const merger = ac.createChannelMerger(2);
      const mine = media.stream?.getAudioTracks().length ? media.stream : null;
      if (mine) ac.createMediaStreamSource(new MediaStream(mine.getAudioTracks())).connect(merger, 0, 0);
      const remoteEl = $('remote');
      const theirs = (remoteEl.captureStream || remoteEl.mozCaptureStream)?.call(remoteEl);
      const wire = () => {
        if (theirs?.getAudioTracks().length) ac.createMediaStreamSource(new MediaStream(theirs.getAudioTracks())).connect(merger, 0, 1);
      };
      if (theirs?.getAudioTracks().length) wire(); else theirs?.addEventListener('addtrack', wire, { once: true });
      node = new AudioWorkletNode(ac, 'call-tap', { numberOfInputs: 1, numberOfOutputs: 1, outputChannelCount: [2] });
      node.port.onmessage = e => pending.push(e.data);
      const silent = ac.createGain();
      silent.gain.value = 0;
      merger.connect(node).connect(silent).connect(ac.destination);
      await ac.resume();
      timer = setInterval(flush, 1000);
    } catch (error) {
      console.warn('recording could not start', error);
    }
    const tick = () => {
      const s = Math.floor((Date.now() - startedAt) / 1000);
      const text = $('rec-pill').dataset.transcribe === '1' ? ' · transcript agreed' : ' · no transcript';
      $('rec-text').textContent = `REC ${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}${text} · saved only on this computer`;
    };
    tick();
    clockTimer = setInterval(tick, 1000);
  }

  function stop() {
    if (!id) return;
    flush();
    clearInterval(timer); clearInterval(clockTimer);
    timer = clockTimer = null;
    try { node?.disconnect(); } catch {}
    ac?.close().catch(() => {});
    ac = node = id = null;
    pending = [];
  }

  return { start, stop };
})();

/* -------------------------------------------------------- recordings */

const REC_STATUS = {
  recording: ['Recording…', ''], saved: ['Recording only', ''], queued: ['Waiting to transcribe', ''], transcribing: ['Transcribing on this computer…', ''],
  done: ['Transcribed', 'done'], failed: ['Transcription failed', 'bad'], 'no-engine': ['No transcription engine', 'bad'], empty: ['Too short to keep', 'bad'],
};
const openTranscripts = new Map();

function renderRecordings() {
  const list = state.recordings || [];
  $('recs-empty').hidden = list.length > 0;
  const clock = sec => `${Math.floor(sec / 60)}:${String(sec % 60).padStart(2, '0')}`;
  const html = list.map(r => {
    const [label, tone] = REC_STATUS[r.status] || [r.status, ''];
    const shown = openTranscripts.get(r.id);
    return `
    <li class="rec-item" data-rec="${esc(r.id)}">
      <div class="rec-top">
        <div class="grow"><b>${esc(r.peer || 'Call')}</b><span class="mute small">${new Date(r.startedAt).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' })} · ${clock(r.seconds || 0)}${r.language ? ` · ${esc(r.language)}` : ''}${r.transcribe ? '' : ' · transcript not agreed'}</span></div>
        <span class="rec-status ${tone}" title="${esc(r.error || '')}">${label}</span>
        ${r.status === 'done' ? `<button class="btn small ghost" data-rec-text="${esc(r.id)}">${shown ? 'Hide transcript' : 'Transcript'}</button><a class="btn small ghost" href="/api/recordings/${esc(r.id)}/transcript.txt?download">Save .txt</a>` : ''}
        ${r.transcribe && ['failed', 'no-engine'].includes(r.status) ? `<button class="btn small ghost" data-rec-retry="${esc(r.id)}">Transcribe</button>` : ''}
        ${!['recording', 'transcribing'].includes(r.status) ? `<button class="btn small ghost" data-rec-del="${esc(r.id)}" title="Delete the audio and transcript from this computer">Delete</button>` : ''}
      </div>
      ${r.error ? `<p class="mute small">${esc(r.error)}</p>` : ''}
      ${r.status !== 'recording' && r.status !== 'empty' ? `<audio controls preload="none" src="/api/recordings/${esc(r.id)}/audio.wav"></audio>` : ''}
      ${shown ? `<div class="transcript">${shown.lines.length ? shown.lines.map(l => `<p><time>${clock(Math.floor(l.at / 1000))}</time><span class="who-${l.who}">${l.who === 'me' ? 'You' : l.who === 'them' ? esc(r.peer || 'Them') : 'Both'}</span><span>${esc(l.text)}</span></p>`).join('') : '<div class="mute">Nothing was said.</div>'}</div>` : ''}
    </li>`;
  }).join('');
  // Re-rendering would restart any audio that is playing, so only touch the list when it changed.
  if ($('recs').dataset.html !== html) { $('recs').innerHTML = html; $('recs').dataset.html = html; }
}

document.addEventListener('click', async e => {
  const t = e.target.closest('[data-rec-text],[data-rec-retry],[data-rec-del],#recs-folder');
  if (!t) return;
  if (t.id === 'recs-folder') return api('/api/recordings/reveal', {});
  if (t.dataset.recText) {
    const id = t.dataset.recText;
    if (openTranscripts.has(id)) openTranscripts.delete(id);
    else openTranscripts.set(id, await api('/api/recordings/transcript', { id }));
    return renderRecordings();
  }
  if (t.dataset.recRetry) return render(await api('/api/recordings/retry', { id: t.dataset.recRetry }));
  if (t.dataset.recDel && confirm('Delete this recording and its transcript from this computer? This cannot be undone.')) {
    openTranscripts.delete(t.dataset.recDel);
    render(await api('/api/recordings/delete', { id: t.dataset.recDel }));
  }
});

/* ----------------------------------------------------- secret avatar */

const NEED = 128; // pointer events; credited at 2 bits each, conservatively, for 256 bits
let pad = null;

function startPad() {
  if (pad) return;
  pad = entropyPad($('pad'), {
    need: NEED,
    onProgress(fraction, seed) {
      secretSeed = fraction >= 1 ? seed : null;
      $('pad-hint').hidden = fraction > 0;
      $('entropy-bar').style.width = `${Math.round(fraction * 100)}%`;
      $('entropy-text').textContent = fraction >= 1 ? '256 bits · ready' : `${Math.round(fraction * 256)} of 256 bits`;
      // The picture keeps changing while you draw; it settles when the seed is complete.
      $('secret-preview').innerHTML = seed ? secretAvatarSvg(seed) : '';
      $('create-submit').disabled = !secretSeed;
      $('create-submit').textContent = secretSeed ? 'Create key and scan palm' : 'Draw your secret avatar first';
    },
  });
}
$('pad-reset').addEventListener('click', () => pad?.reset());

$('theme-btn').addEventListener('click', () => {
  const next = document.documentElement.getAttribute('data-theme') === 'light' ? 'dark' : 'light';
  document.documentElement.setAttribute('data-theme', next);
  try { localStorage.setItem('palmwire-theme', next); } catch {}
});

$('secret-toggle').addEventListener('click', () => {
  const shown = $('secret-toggle').classList.toggle('shown');
  // Only put the picture in the page while it is meant to be visible.
  $('me-secret').innerHTML = shown && secretSvg ? secretSvg : '';
  $('secret-toggle-text').textContent = shown ? 'Hide' : 'Show secret avatar';
});

/* ------------------------------------------------------------ avatar */

/** A generated public avatar: a cartoon person from a fresh random seed on every shuffle. */
function shuffleAvatar() {
  const svg = secretAvatarSvg(crypto.getRandomValues(new Uint8Array(32))).replace('Your secret avatar', 'Your avatar');
  avatar = `data:image/svg+xml;base64,${btoa(svg)}`;
  $('avatar-preview').src = avatar;
}

$('avatar-shuffle').addEventListener('click', shuffleAvatar);
$('avatar-file').addEventListener('change', async e => {
  const file = e.target.files[0];
  if (!file) return;
  const img = await createImageBitmap(file);
  const size = 192, canvas = Object.assign(document.createElement('canvas'), { width: size, height: size });
  const s = Math.min(img.width, img.height);
  canvas.getContext('2d').drawImage(img, (img.width - s) / 2, (img.height - s) / 2, s, s, 0, 0, size, size);
  avatar = canvas.toDataURL('image/jpeg', 0.82);
  $('avatar-preview').src = avatar;
});

/* ----------------------------------------------------------- actions */

function loadSdk() {
  if (window.veyns) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const s = Object.assign(document.createElement('script'), { src: `${state.config.issuer}/veyns.js` });
    s.onload = resolve;
    s.onerror = () => reject(new Error('Could not reach Veyns.'));
    document.head.appendChild(s);
  });
}

$('signin').addEventListener('click', async () => {
  $('signin-error').textContent = '';
  try {
    if (state.config.signinUrl) {
      // Real Veyns: the ceremony runs on the relay's registered origin and comes back here with the token.
      const { nonce } = await api('/api/onboard/start', {});
      location.href = `${state.config.signinUrl}?nonce=${encodeURIComponent(nonce)}&return=${encodeURIComponent(location.origin + '/')}`;
      return;
    }
    const [{ nonce }] = await Promise.all([api('/api/onboard/start', {}), loadSdk()]);
    const { token } = await window.veyns.signin({ clientId: state.config.clientId, nonce, method: 'palm' });
    render(await api('/api/onboard/signin', { token }));
  } catch (error) {
    if (error.code !== 'cancelled') $('signin-error').textContent = error.message;
  }
});

$('create-form').addEventListener('submit', async e => {
  e.preventDefault();
  $('create-error').textContent = '';
  try {
    if (!secretSeed) throw new Error('Draw your secret avatar first.');
    $('pad').style.pointerEvents = 'none'; // the seed is fixed from here on
    const form = new FormData(e.target);
    await api('/api/onboard/create', { name: form.get('name'), handle: form.get('handle'), avatar, secretAvatar: bytesToB64url(secretSeed) });
  } catch (error) {
    $('create-error').textContent = error.message;
  }
});

const guard = (el, fn) => async (...args) => {
  $(el).textContent = '';
  try { await fn(...args); } catch (error) { $(el).textContent = error.message; }
};

$('invite-new').addEventListener('click', guard('invite-error', () => api('/api/invites', {})));
$('redeem-form').addEventListener('submit', guard('invite-error', async e => {
  e.preventDefault();
  await api('/api/invites/redeem', { code: new FormData(e.target).get('code') });
  e.target.reset();
}));
$('search-form').addEventListener('submit', guard('find-error', async e => {
  e.preventDefault();
  render(await api('/api/people/search', { handle: new FormData(e.target).get('handle') }));
}));
document.addEventListener('click', guard('find-error', async e => {
  const t = e.target.closest('[data-connect],[data-accept],[data-ignore]');
  if (!t) return;
  if (t.dataset.connect) await api('/api/people/request', { id: t.dataset.connect });
  if (t.dataset.accept) await api('/api/people/accept', { id: t.dataset.accept });
  if (t.dataset.ignore) await api('/api/people/ignore', { id: t.dataset.ignore });
}));
$('redeem-cancel').addEventListener('click', () => api('/api/invites/cancel-redeem', {}));

document.addEventListener('click', guard('invite-error', async e => {
  const t = e.target.closest('[data-call],[data-copy],[data-revoke]');
  if (!t) return;
  if (t.dataset.call) await api('/api/calls', { to: t.dataset.call, video: t.dataset.video === '1' });
  if (t.dataset.copy) { await navigator.clipboard.writeText(t.dataset.copy).catch(() => {}); t.textContent = 'Copied'; }
  if (t.dataset.revoke) await api('/api/invites/revoke', { id: t.dataset.revoke });
}));

$('scan-cancel').addEventListener('click', e => api('/api/scans/cancel', { id: e.target.dataset.id }));
$('call-answer').addEventListener('click', () => api('/api/calls/answer', { id: state.call.id }).catch(alert));
$('call-rec').addEventListener('click', () => {
  const c = state.call;
  if (c.recording?.state === 'on') return api('/api/calls/record/stop', { id: c.id }).catch(e => alert(e.message));
  $('rec-menu').hidden = !$('rec-menu').hidden;
});
document.addEventListener('click', e => {
  const t = e.target.closest('[data-rec-ask]');
  if (!t) return;
  $('rec-menu').hidden = true;
  api('/api/calls/record', { id: state.call.id, transcribe: t.dataset.recAsk === '1' }).catch(err => alert(err.message));
});
$('rec-allow-both').addEventListener('click', () => api('/api/calls/record/answer', { id: state.call.id, allow: true, transcribe: true }).catch(e => alert(e.message)));
$('rec-allow').addEventListener('click', () => api('/api/calls/record/answer', { id: state.call.id, allow: true, transcribe: false }).catch(e => alert(e.message)));
$('rec-deny').addEventListener('click', () => api('/api/calls/record/answer', { id: state.call.id, allow: false }).catch(e => alert(e.message)));
$('call-presence').addEventListener('click', () => api('/api/calls/presence', { id: state.call.id }).catch(alert));
$('call-end').addEventListener('click', () => {
  const c = state.call;
  if (!c) return;
  if (c.state === 'ended') return render({ ...state, call: null });
  api(c.direction === 'in' && c.state === 'incoming' ? '/api/calls/decline' : '/api/calls/hangup', { id: c.id });
});

async function boot() {
  // Back from the relay's Veyns sign-in page: the token is in the fragment, which no server saw.
  const token = new URLSearchParams(location.hash.slice(1)).get('veyns_token');
  if (token) {
    history.replaceState(null, '', location.pathname);
    try {
      await api('/api/onboard/signin', { token });
    } catch (error) {
      render(await api('/api/state'));
      $('signin-error').textContent = error.message;
      return connect();
    }
  }
  render(await api('/api/state'));
  connect();
}
boot();
