// Call recordings and transcripts. Everything here stays on this computer: the audio is
// written to the node's data folder and whisper.cpp turns it into text on this machine.
// Nothing is uploaded, not to the relay, not to Veyns, not to anyone.
//
// The page sends 16 kHz, 16-bit stereo PCM: the left channel is this person's microphone,
// the right channel is the other person. whisper.cpp's stereo diarization (-di) uses that
// split to label who said what.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const APP = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
export const RATE = 16000;
const CHANNELS = 2;
const BYTES_PER_SECOND = RATE * CHANNELS * 2;
export const MAX_SECONDS = 3 * 3600;

/** Finds whisper-cli and a model. Bundled copies win; on a Mac, Homebrew's whisper-cpp also works. */
export function findWhisper(dir = process.env.VEYNS_CALL_WHISPER) {
  const roots = [dir, path.join(APP, 'whisper'), path.join(APP, 'vendor', 'whisper')].filter(Boolean);
  const exe = process.platform === 'win32' ? 'whisper-cli.exe' : 'whisper-cli';
  let bin = null, model = null, vad = null;
  for (const root of roots) {
    for (const candidate of [path.join(root, exe), path.join(root, 'win-x64', 'Release', exe), path.join(root, 'bin', exe)]) {
      if (!bin && fs.existsSync(candidate)) bin = candidate;
    }
    for (const name of ['ggml-base.bin', 'ggml-base-q5_1.bin', 'ggml-small.bin', 'ggml-base.en.bin', 'ggml-tiny.bin']) {
      if (!model && fs.existsSync(path.join(root, name))) model = path.join(root, name);
    }
    // Voice detection: only stretches where someone speaks are transcribed. Without it
    // Whisper tends to invent sentences during silence and background noise.
    if (!vad && fs.existsSync(path.join(root, 'ggml-silero-v5.1.2.bin'))) vad = path.join(root, 'ggml-silero-v5.1.2.bin');
  }
  if (!bin && process.platform !== 'win32') {
    for (const p of ['/opt/homebrew/bin', '/usr/local/bin', ...(process.env.PATH || '').split(':')]) {
      if (p && fs.existsSync(path.join(p, exe))) { bin = path.join(p, exe); break; }
    }
  }
  return { bin, model, vad, ready: Boolean(bin && model) };
}

function wavHeader(dataBytes) {
  const h = Buffer.alloc(44);
  h.write('RIFF', 0); h.writeUInt32LE(36 + dataBytes, 4); h.write('WAVE', 8);
  h.write('fmt ', 12); h.writeUInt32LE(16, 16); h.writeUInt16LE(1, 20); h.writeUInt16LE(CHANNELS, 22);
  h.writeUInt32LE(RATE, 24); h.writeUInt32LE(BYTES_PER_SECOND, 28); h.writeUInt16LE(CHANNELS * 2, 32); h.writeUInt16LE(16, 34);
  h.write('data', 36); h.writeUInt32LE(dataBytes, 40);
  return h;
}

const clock = ms => {
  const s = Math.floor(ms / 1000);
  return `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(s % 60).padStart(2, '0')}`;
};

export function createRecorder({ dataDir, list, save, onChange = () => {}, log = () => {} }) {
  // Absolute, because whisper runs from its own folder.
  const root = path.resolve(dataDir, 'recordings');
  fs.mkdirSync(root, { recursive: true });
  let open = null;            // the recording being written right now
  const queue = [];           // ids waiting for whisper, one at a time
  let busy = false;

  const dirOf = id => path.join(root, id);
  const find = id => list.find(r => r.id === id);

  /** transcribe: true only when both people agreed to a transcript, not just to the recording. */
  function start({ callId, me, peer, transcribe = false }) {
    if (open) return open.entry;
    const startedAt = Date.now();
    const id = `${new Date(startedAt).toISOString().slice(0, 19).replace(/[-:]/g, '').replace('T', '-')}-${callId.slice(0, 6)}`;
    fs.mkdirSync(dirOf(id), { recursive: true });
    const fd = fs.openSync(path.join(dirOf(id), 'audio.wav'), 'w');
    fs.writeSync(fd, wavHeader(0));
    const entry = { id, callId, me, peer, startedAt, seconds: 0, status: 'recording', transcribe: transcribe === true, language: null, error: null };
    list.unshift(entry);
    save();
    open = { id, fd, bytes: 0, entry, carry: Buffer.alloc(0) };
    log(`recording ${id} started`);
    onChange();
    return entry;
  }

  /** Appends PCM from the page. Partial frames are carried over so channels never swap. */
  function write(chunk) {
    if (!open || !chunk?.length) return false;
    if (open.bytes >= MAX_SECONDS * BYTES_PER_SECOND) return false;
    let buf = open.carry.length ? Buffer.concat([open.carry, chunk]) : chunk;
    const whole = buf.length - (buf.length % 4);
    open.carry = Buffer.from(buf.subarray(whole));
    if (whole) {
      fs.writeSync(open.fd, buf, 0, whole);
      open.bytes += whole;
      open.entry.seconds = Math.round(open.bytes / BYTES_PER_SECOND);
    }
    return true;
  }

  function stop() {
    if (!open) return null;
    const { fd, bytes, entry } = open;
    open = null;
    fs.writeSync(fd, wavHeader(bytes), 0, 44, 0);
    fs.closeSync(fd);
    entry.seconds = Math.round(bytes / BYTES_PER_SECOND);
    if (bytes < BYTES_PER_SECOND) {
      entry.status = 'empty';
    } else if (entry.transcribe !== true) {
      entry.status = 'saved';
    } else {
      entry.status = 'queued';
      queue.push(entry.id);
    }
    save();
    log(`recording ${entry.id} saved, ${entry.seconds}s`);
    onChange();
    next();
    return entry;
  }

  async function next() {
    if (busy || !queue.length) return;
    const entry = find(queue.shift());
    if (!entry) return next();
    if (entry.transcribe !== true) { entry.status = 'saved'; save(); onChange(); return next(); }
    const engine = findWhisper();
    if (!engine.ready) {
      entry.status = 'no-engine';
      entry.error = process.platform === 'darwin'
        ? 'Transcription needs whisper.cpp. In Terminal run: brew install whisper-cpp, then press Transcribe.'
        : 'Transcription engine not found next to the app.';
      save(); onChange();
      return next();
    }
    busy = true;
    entry.status = 'transcribing';
    save(); onChange();
    try {
      const out = await runWhisper(engine, path.join(dirOf(entry.id), 'audio.wav'), path.join(dirOf(entry.id), 'whisper'));
      const lines = (out.transcription || []).map(seg => ({
        at: seg.offsets?.from ?? 0,
        who: seg.speaker === '0' ? 'me' : seg.speaker === '1' ? 'them' : 'both',
        text: String(seg.text || '').trim(),
      })).filter(l => l.text && !/^\[(BLANK_AUDIO|MUSIC|SILENCE)\]$/i.test(l.text));
      const name = { me: entry.me || 'Me', them: entry.peer || 'Them', both: 'Both' };
      const text = [
        `Call with ${entry.peer || 'contact'} · ${new Date(entry.startedAt).toLocaleString()} · ${clock(entry.seconds * 1000)}`,
        'Transcribed on this computer with whisper.cpp. Not uploaded anywhere.',
        '',
        ...lines.map(l => `[${clock(l.at)}] ${name[l.who]}: ${l.text}`),
        '',
      ].join(os.EOL);
      fs.writeFileSync(path.join(dirOf(entry.id), 'transcript.txt'), text);
      fs.writeFileSync(path.join(dirOf(entry.id), 'transcript.json'), JSON.stringify({ language: out.result?.language ?? null, lines }, null, 1));
      fs.rmSync(path.join(dirOf(entry.id), 'whisper.json'), { force: true });
      entry.language = out.result?.language ?? null;
      entry.status = 'done';
      entry.error = null;
    } catch (error) {
      entry.status = 'failed';
      entry.error = error.message;
      log(`transcribing ${entry.id} failed: ${error.message}`);
    }
    busy = false;
    save(); onChange();
    next();
  }

  function runWhisper({ bin, model, vad }, wav, outBase) {
    const threads = String(Math.max(1, Math.min(8, os.cpus().length - 1)));
    const args = ['-m', model, '-f', wav, '-l', 'auto', '-di', '-sns', '-np', '-oj', '-of', outBase, '-t', threads];
    if (vad) args.push('--vad', '-vm', vad);
    return new Promise((resolve, reject) => {
      const p = spawn(bin, args, { cwd: path.dirname(bin), windowsHide: true, stdio: ['ignore', 'ignore', 'pipe'] });
      let err = '';
      p.stderr.on('data', d => { err = (err + d).slice(-2000); });
      p.on('error', reject);
      p.on('close', code => {
        if (code !== 0) return reject(new Error(`whisper exited with ${code}: ${err.trim().split(/\r?\n/).pop() || 'no output'}`));
        try { resolve(JSON.parse(fs.readFileSync(`${outBase}.json`, 'utf8'))); } catch (e) { reject(new Error('whisper wrote no transcript')); }
      });
    });
  }

  function retry(id) {
    const entry = find(id);
    if (!entry || entry.transcribe !== true || !['failed', 'no-engine'].includes(entry.status)) return;
    entry.status = 'queued';
    queue.push(id);
    save(); onChange();
    next();
  }

  function remove(id) {
    const i = list.findIndex(r => r.id === id);
    if (i < 0 || list[i].status === 'recording' || list[i].status === 'transcribing') return false;
    fs.rmSync(dirOf(id), { recursive: true, force: true });
    list.splice(i, 1);
    save(); onChange();
    return true;
  }

  function transcript(id) {
    if (find(id)?.transcribe !== true) return null;
    try { return JSON.parse(fs.readFileSync(path.join(dirOf(id), 'transcript.json'), 'utf8')); } catch { return null; }
  }

  // A crash mid call leaves a header that says zero bytes: repair it from the file size.
  for (const entry of list) {
    if (entry.status === 'recording') {
      const file = path.join(dirOf(entry.id), 'audio.wav');
      if (fs.existsSync(file)) {
        const bytes = fs.statSync(file).size - 44;
        const fd = fs.openSync(file, 'r+');
        fs.writeSync(fd, wavHeader(bytes - (bytes % 4)), 0, 44, 0);
        fs.closeSync(fd);
        entry.seconds = Math.round(bytes / BYTES_PER_SECOND);
        entry.status = entry.transcribe === true ? 'queued' : 'saved';
        if (entry.transcribe === true) queue.push(entry.id);
      } else {
        entry.status = 'failed';
        entry.error = 'The recording file is missing.';
      }
    }
    if ((entry.status === 'transcribing' || entry.status === 'queued') && entry.transcribe === true) { entry.status = 'queued'; if (!queue.includes(entry.id)) queue.push(entry.id); }
  }
  save();
  next();

  return {
    start, write, stop, retry, remove, transcript,
    get active() { return open?.entry ?? null; },
    file: (id, name) => (find(id) && (name === 'audio.wav' || (name === 'transcript.txt' && find(id).transcribe === true)) ? path.join(dirOf(id), name) : null),
    folder: id => (find(id) ? dirOf(id) : root),
  };
}
