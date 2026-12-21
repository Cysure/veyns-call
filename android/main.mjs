// Phone entry point: the same engine as the laptop app, started by the Android app.
// Node.js for mobile is Node 18, which keeps Web Crypto behind a flag; the post-quantum
// library needs it, so it is switched on here before the engine loads.
import { webcrypto } from 'node:crypto';
import dns from 'node:dns';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const dataDir = process.argv[2];
const nativeDir = process.argv[3];

if (!globalThis.crypto) Object.defineProperty(globalThis, 'crypto', { value: webcrypto, configurable: true });
dns.setDefaultResultOrder('ipv4first');

// Android only runs native code from the app's own library folder, not from files the app
// unpacked. The add-ons ship there as libudx-native.so and libsodium-native.so, so a load of
// their prebuilt .node file is pointed at that copy instead.
if (nativeDir) {
  const dlopen = process.dlopen;
  process.dlopen = (module, filename, ...rest) => {
    const m = /[\\/]prebuilds[\\/]android-arm64[\\/]([\w-]+)\.node$/.exec(filename);
    if (m) filename = path.join(nativeDir, `lib${m[1]}.so`);
    return dlopen.call(process, module, filename, ...rest);
  };
}

process.chdir(here);
// Errors also go to a file the app shows on screen if the engine never comes up.
const describe = e => {
  let text = String(e?.stack || e);
  for (let c = e?.cause; c; c = c.cause) text += `\nCaused by: ${c?.stack || c}`;
  return text;
};
const note = (kind, e) => {
  const line = `${new Date().toISOString()} ${kind}: ${describe(e)}`;
  console.error(line);
  try { fs.appendFileSync(path.join(dataDir, 'engine.log'), line + '\n'); } catch {}
};
// Everything the engine prints also goes to a file, so the app can show the last lines
// after a crash. It starts fresh on every launch and stops growing at 256 KB.
{
  const out = path.join(dataDir, 'engine-output.log');
  try { fs.writeFileSync(out, `${new Date().toISOString()} engine starting\n`); } catch {}
  for (const level of ['log', 'warn', 'error']) {
    const write = console[level].bind(console);
    console[level] = (...args) => {
      write(...args);
      try {
        if (fs.statSync(out).size < 262144) fs.appendFileSync(out, args.map(a => (typeof a === 'string' ? a : a?.stack || JSON.stringify(a))).join(' ') + '\n');
      } catch {}
    };
  }
}
process.on('uncaughtException', e => note('uncaught', e));
process.on('unhandledRejection', e => note('unhandled', e));

const env = {};
for (const line of fs.readFileSync(path.join(here, '.env'), 'utf8').split(/\r?\n/)) {
  const m = /^\s*([A-Z_]+)\s*=\s*(.*)\s*$/.exec(line);
  if (m) env[m[1]] = m[2];
}

let startNode;
try {
  ({ startNode } = await import('./src/node.js'));
} catch (e) {
  note('could not load the engine', e);
  throw e;
}
try {
  await startNode({
    name: 'me',
    port: 7100,
    dataDir,
    issuer: env.VEYNS_ISSUER.replace(/\/$/, ''),
    clientId: env.VEYNS_CLIENT_ID,
    tokenAlg: env.VEYNS_TOKEN_ALG || 'ES256',
    relay: env.VEYNS_CALL_RELAY,
    log: console.log,
  });
} catch (e) {
  note('the engine could not start', e);
  throw e;
}
