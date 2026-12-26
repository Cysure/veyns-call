// Builds the downloads the person you call runs on their own computer:
//   site/download/VeynsCall-Windows.zip  Node bundled, double-click "Start Veyns Call"
//   site/download/VeynsCall-Mac.zip      uses the Mac's own Node, double-click "Start Veyns Call.command"
//
// Both carry the transcription model in whisper/ (vendor/whisper, fetched by scripts/get-whisper.js).
// Windows also carries whisper-cli.exe; on a Mac, Homebrew's whisper-cpp provides it.
//   build/desktop/VeynsCall              what the Windows installer (desktop/) carries next to its
//                                        built-in Rust engine: the page, the speech models, the pinned
//                                        settings and bootstrap.txt (the meeting point addresses)
// Usage: node scripts/pack.js [windows|mac|desktop]   (no argument builds the two zips)
//
// The Veyns client ID, issuer and token algorithm are copied from this repo's .env and pinned
// into each zip's own .env: they are every node's trust anchor and are never fetched at run time.
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const root = path.resolve(import.meta.dirname, '..');
const downloads = path.join(root, 'site', 'download');
const targets = process.argv[2] ? [process.argv[2]] : ['windows', 'mac'];

const env = {};
for (const line of fs.readFileSync(path.join(root, '.env'), 'utf8').split(/\r?\n/)) {
  const m = /^\s*([A-Z_]+)\s*=\s*(.*)\s*$/.exec(line);
  if (m) env[m[1]] = m[2].replace(/^"(.*)"$/, '$1');
}
for (const key of ['VEYNS_ISSUER', 'VEYNS_CLIENT_ID', 'VEYNS_TOKEN_ALG', 'VEYNS_CALL_RELAY']) {
  if (!env[key]) throw new Error(`Set ${key} in .env before packing.`);
}

const nodeEnv = eol => [
  `VEYNS_ISSUER=${env.VEYNS_ISSUER}`,
  `VEYNS_CLIENT_ID=${env.VEYNS_CLIENT_ID}`,
  `VEYNS_TOKEN_ALG=${env.VEYNS_TOKEN_ALG}`,
  `VEYNS_CALL_RELAY=${env.VEYNS_CALL_RELAY}`,
  'VEYNS_CALL_NAME=me',
  'VEYNS_CALL_PORT=7100',
  'VEYNS_CALL_DATA=data',
  '',
].join(eol);

const readme = (start, allow, eol) => [
  `Veyns Call for ${start.os}`,
  '',
  `1. ${start.how}. Your browser opens at http://localhost:7100`,
  `2. ${allow}`,
  '3. Sign in with your Veyns palm, draw your secret avatar and pick a username.',
  '4. Find the person you want to call by their username, connect, then call.',
  '',
  'Keep the window that opened in step 1 open during calls. Closing it takes you offline.',
  'Recording: during a call press Record. It starts only when the other person agrees.',
  'Recordings and transcripts are saved in "data/recordings" on this computer and never uploaded.',
  'Your identity is stored in the "data" folder next to this file.',
  '',
].join(eol);

/** Copies the app into build/<target>/VeynsCall, keeping only the native builds that platform needs. */
function stage(target, keepPrebuild) {
  const base = path.join(root, 'build', target);
  const dir = path.join(base, 'VeynsCall');
  fs.rmSync(base, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  for (const item of ['server.js', 'package.json', 'src', 'public', 'node_modules']) {
    fs.cpSync(path.join(root, item), path.join(dir, item), { recursive: true });
  }
  for (const rel of fs.readdirSync(path.join(dir, 'node_modules'), { recursive: true })) {
    if (path.basename(rel) !== 'prebuilds') continue;
    const full = path.join(dir, 'node_modules', rel);
    if (!fs.statSync(full).isDirectory()) continue;
    for (const platform of fs.readdirSync(full)) {
      if (!keepPrebuild(platform)) fs.rmSync(path.join(full, platform), { recursive: true, force: true });
    }
  }
  return { base, dir };
}

const WHISPER = path.join(root, 'vendor', 'whisper');
const MODELS = ['ggml-base-q5_1.bin', 'ggml-silero-v5.1.2.bin'];

/** Puts the speech model (and on Windows the engine) next to the app. Nothing is fetched at run time. */
function addWhisper(dir, withEngine) {
  const out = path.join(dir, 'whisper');
  fs.mkdirSync(out, { recursive: true });
  for (const m of MODELS) {
    if (!fs.existsSync(path.join(WHISPER, m))) throw new Error(`Missing vendor/whisper/${m}: run node scripts/get-whisper.js`);
    fs.copyFileSync(path.join(WHISPER, m), path.join(out, m));
  }
  if (!withEngine) return;
  const bin = path.join(WHISPER, 'win-x64', 'Release');
  for (const f of fs.readdirSync(bin)) {
    if (f === 'whisper-cli.exe' || f === 'whisper.dll' || /^ggml.*\.dll$/.test(f)) fs.copyFileSync(path.join(bin, f), path.join(out, f));
  }
}

function report(out) {
  console.log(`${out} (${(fs.statSync(out).size / 1048576).toFixed(1)} MB)`);
}

function packWindows() {
  const { base, dir } = stage('windows', p => p === 'win32-x64');
  fs.mkdirSync(path.join(dir, 'node'));
  fs.copyFileSync(process.execPath, path.join(dir, 'node', 'node.exe'));
  fs.writeFileSync(path.join(dir, '.env'), nodeEnv('\r\n'));
  addWhisper(dir, true);
  fs.writeFileSync(path.join(dir, 'Start Veyns Call.cmd'), [
    '@echo off',
    'cd /d "%~dp0"',
    'title Veyns Call',
    'echo Starting Veyns Call. Keep this window open while you use it.',
    'echo If Windows asks about network access for Node.js, choose Allow.',
    'start "" cmd /c "timeout /t 3 /nobreak >nul & start "" http://localhost:7100/"',
    '"%~dp0node\\node.exe" server.js',
    'echo.',
    'echo Veyns Call stopped.',
    'pause',
    '',
  ].join('\r\n'));
  fs.writeFileSync(path.join(dir, 'READ ME.txt'), readme(
    { os: 'Windows', how: 'Double-click "Start Veyns Call"' },
    'If Windows asks whether Node.js may use the network, choose Allow.', '\r\n'));
  const out = path.join(downloads, 'VeynsCall-Windows.zip');
  fs.rmSync(out, { force: true });
  // Windows' own tar writes zip files with -a (Git Bash's GNU tar cannot).
  execFileSync(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe'),
    ['-a', '-c', '-f', out, '-C', base, 'VeynsCall'], { stdio: 'inherit' });
  report(out);
}

/** Stages what the installed Windows app needs beside its Rust engine; desktop/ bundles it with Tauri. */
function packDesktop() {
  const base = path.join(root, 'build', 'desktop');
  const dir = path.join(base, 'VeynsCall');
  fs.rmSync(base, { recursive: true, force: true });
  fs.mkdirSync(dir, { recursive: true });
  fs.cpSync(path.join(root, 'public'), path.join(dir, 'public'), { recursive: true });
  fs.writeFileSync(path.join(dir, '.env'), nodeEnv('\r\n'));
  const boot = path.join(root, 'bootstrap.txt');
  if (!fs.existsSync(boot)) throw new Error('Put the meeting point address in bootstrap.txt before packing (see README).');
  fs.copyFileSync(boot, path.join(dir, 'bootstrap.txt'));
  addWhisper(dir, false);
  console.log(`${dir} staged for the installer`);
}

function packMac() {
  const { base, dir } = stage('mac', p => p.startsWith('darwin-'));
  fs.writeFileSync(path.join(dir, '.env'), nodeEnv('\n'));
  addWhisper(dir, false);
  fs.writeFileSync(path.join(dir, 'Start Veyns Call.command'), [
    '#!/bin/bash',
    'cd "$(dirname "$0")" || exit 1',
    '# Files from a download are quarantined; clear it so the native modules can load.',
    'xattr -dr com.apple.quarantine . 2>/dev/null',
    'export PATH="/opt/homebrew/bin:/usr/local/bin:$PATH"',
    'if ! command -v node >/dev/null 2>&1 || [ "$(node -p \'process.versions.node.split(".")[0]\')" -lt 24 ]; then',
    '  echo "Veyns Call needs Node.js 24 or newer."',
    '  echo "The download page is opening now. Install it, then double-click Start Veyns Call again."',
    '  open "https://nodejs.org/en/download"',
    '  read -n 1 -s -r -p "Press any key to close."',
    '  exit 1',
    'fi',
    'if ! command -v whisper-cli >/dev/null 2>&1; then',
    '  echo "Optional: to transcribe recorded calls on this Mac, install whisper.cpp once with: brew install whisper-cpp"',
    'fi',
    'echo "Starting Veyns Call. Keep this window open while you use it."',
    'echo "If your Mac asks whether node may accept incoming connections, choose Allow."',
    '(sleep 3; open "http://localhost:7100/") &',
    'node server.js',
    'echo',
    'read -n 1 -s -r -p "Veyns Call stopped. Press any key to close."',
    '',
  ].join('\n'));
  fs.writeFileSync(path.join(dir, 'READ ME.txt'), readme(
    { os: 'Mac', how: 'Right-click "Start Veyns Call.command", choose Open, then Open again (first time only; after that a double-click is enough)' },
    'If your Mac asks whether node may accept incoming connections, choose Allow. If Node.js is missing, the download page opens: install it and start again.', '\n'));
  const out = path.join(downloads, 'VeynsCall-Mac.zip');
  fs.rmSync(out, { force: true });
  // A zip written on Windows carries no Unix permissions, so the start file would not run.
  // Python's zipfile sets them explicitly: 755 for the start file, 644 for everything else.
  execFileSync('python', ['-I', '-c', `
import os, sys, zipfile
base, out = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(out, 'w', zipfile.ZIP_DEFLATED) as z:
    for folder, _, files in os.walk(os.path.join(base, 'VeynsCall')):
        for f in files:
            full = os.path.join(folder, f)
            info = zipfile.ZipInfo.from_file(full, os.path.relpath(full, base).replace(os.sep, '/'))
            info.create_system = 3
            info.external_attr = (0o100755 if f.endswith('.command') else 0o100644) << 16
            info.compress_type = zipfile.ZIP_DEFLATED
            with open(full, 'rb') as src:
                z.writestr(info, src.read())
`, base, out], { stdio: 'inherit' });
  report(out);
}

fs.mkdirSync(downloads, { recursive: true });
for (const target of targets) {
  if (target === 'windows') packWindows();
  else if (target === 'mac') packMac();
  else if (target === 'desktop') packDesktop();
  else throw new Error(`Unknown target ${target}: use windows, mac or desktop.`);
}
