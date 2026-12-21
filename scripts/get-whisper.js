// Fetches the transcription engine and models into vendor/whisper for packing and local runs.
// whisper.cpp is MIT licensed (github.com/ggml-org/whisper.cpp). Run once: node scripts/get-whisper.js
import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const dir = path.resolve(import.meta.dirname, '..', 'vendor', 'whisper');
const files = {
  'whisper-bin-x64.zip': 'https://github.com/ggml-org/whisper.cpp/releases/download/b5907/whisper-bin-x64.zip',
  'ggml-base-q5_1.bin': 'https://huggingface.co/ggerganov/whisper.cpp/resolve/main/ggml-base-q5_1.bin',
  'ggml-silero-v5.1.2.bin': 'https://huggingface.co/ggml-org/whisper-vad/resolve/main/ggml-silero-v5.1.2.bin',
};
fs.mkdirSync(dir, { recursive: true });
for (const [name, url] of Object.entries(files)) {
  const out = path.join(dir, name);
  if (fs.existsSync(out)) continue;
  console.log(`fetching ${name}`);
  const res = await fetch(url);
  if (!res.ok) throw new Error(`${url}: ${res.status}`);
  fs.writeFileSync(out, Buffer.from(await res.arrayBuffer()));
}
if (!fs.existsSync(path.join(dir, 'win-x64', 'Release', 'whisper-cli.exe'))) {
  fs.mkdirSync(path.join(dir, 'win-x64'), { recursive: true });
  execFileSync(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe'), ['-x', '-f', path.join(dir, 'whisper-bin-x64.zip'), '-C', path.join(dir, 'win-x64')], { stdio: 'inherit' });
}
console.log('whisper ready in', dir);
