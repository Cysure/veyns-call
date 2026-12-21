// Builds the Palmwire Android app: packs the engine (same code as the laptop app) into the
// APK's assets, then runs Gradle. Usage: node scripts/pack-android.js
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const android = path.join(root, 'android');
const stage = path.join(root, 'build', 'android-engine');
const vendor = path.join(root, 'vendor', 'android');
const tar = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe');

// Trust anchor: pinned from this repo's .env, exactly as the laptop zips are.
const env = {};
for (const line of fs.readFileSync(path.join(root, '.env'), 'utf8').split(/\r?\n/)) {
  const m = /^\s*([A-Z_]+)\s*=\s*(.*)\s*$/.exec(line);
  if (m) env[m[1]] = m[2].replace(/^"(.*)"$/, '$1');
}
for (const key of ['VEYNS_ISSUER', 'VEYNS_CLIENT_ID', 'VEYNS_TOKEN_ALG', 'VEYNS_CALL_RELAY']) {
  if (!env[key]) throw new Error(`Set ${key} in .env before packing.`);
}

fs.rmSync(stage, { recursive: true, force: true });
fs.mkdirSync(stage, { recursive: true });
fs.copyFileSync(path.join(android, 'main.mjs'), path.join(stage, 'main.mjs'));
fs.copyFileSync(path.join(root, 'package.json'), path.join(stage, 'package.json'));
fs.cpSync(path.join(root, 'src'), path.join(stage, 'src'), { recursive: true, filter: f => !f.endsWith('sim-issuer.js') });
fs.cpSync(path.join(root, 'public'), path.join(stage, 'public'), { recursive: true });
fs.cpSync(path.join(root, 'node_modules'), path.join(stage, 'node_modules'), { recursive: true });
fs.writeFileSync(path.join(stage, '.env'), ['VEYNS_ISSUER', 'VEYNS_CLIENT_ID', 'VEYNS_TOKEN_ALG', 'VEYNS_CALL_RELAY'].map(k => `${k}=${env[k]}`).join('\n') + '\n');

// Android runs native code only from the app's library folder, so the add-ons go into the
// APK as lib<name>.so (main.mjs points Node at them) and are left out of the engine zip.
const jniDir = path.join(android, 'app', 'libnode', 'bin', 'arm64-v8a');
fs.mkdirSync(jniDir, { recursive: true });
for (const pkg of ['udx-native', 'sodium-native']) {
  // Also make each add-on list libnode.so, so it finds Node's functions however Node was loaded.
  execFileSync('python', [path.join(root, 'scripts', 'link-android-addons.py'),
    path.join(root, 'node_modules', pkg, 'prebuilds', 'android-arm64', `${pkg}.node`), path.join(jniDir, `lib${pkg}.so`)],
  { stdio: 'inherit', env: { ...process.env, PYTHONPATH: path.join(vendor, 'pylib') } });
}

// Keep only the phone's native builds; drop every other platform and the Bare variants.
(function prune(dir) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (!e.isDirectory()) continue;
    if (e.name === 'prebuilds') {
      for (const plat of fs.readdirSync(p)) {
        if (plat !== 'android-arm64') fs.rmSync(path.join(p, plat), { recursive: true, force: true });
        else for (const f of fs.readdirSync(path.join(p, plat))) {
          // The .node files stay as empty stand-ins so the add-on loader still finds a path.
          if (f.endsWith('.bare')) fs.rmSync(path.join(p, plat, f));
          else if (f.endsWith('.node')) fs.writeFileSync(path.join(p, plat, f), '');
        }
      }
    } else if (['test', 'tests', 'docs', 'example', 'examples', '.github'].includes(e.name)) {
      fs.rmSync(p, { recursive: true, force: true });
    } else prune(p);
  }
})(path.join(stage, 'node_modules'));

const assets = path.join(android, 'app', 'src', 'main', 'assets');
fs.mkdirSync(assets, { recursive: true });
const zip = path.join(assets, 'nodejs-project.zip');
fs.rmSync(zip, { force: true });
execFileSync(tar, ['-a', '-c', '-f', zip, '-C', stage, ...fs.readdirSync(stage)]);
console.log('engine', (fs.statSync(zip).size / 1e6).toFixed(1), 'MB');

// Node.js for mobile: library and headers, unpacked by scripts/get-android.js into vendor/android.
const libnode = path.join(android, 'app', 'libnode');
if (!fs.existsSync(path.join(libnode, 'bin', 'arm64-v8a', 'libnode.so'))) {
  fs.mkdirSync(path.join(libnode, 'bin'), { recursive: true });
  fs.cpSync(path.join(vendor, 'bin', 'arm64-v8a'), path.join(libnode, 'bin', 'arm64-v8a'), { recursive: true });
  fs.cpSync(path.join(vendor, 'include'), path.join(libnode, 'include'), { recursive: true });
}

// Signing key: made once, kept out of git. Losing it means people must reinstall to update.
const ksDir = path.join(android, 'keystore');
const ks = path.join(ksDir, 'palmwire.jks');
const passFile = path.join(ksDir, 'password.txt');
if (!fs.existsSync(ks)) {
  fs.mkdirSync(ksDir, { recursive: true });
  const pass = crypto.randomBytes(18).toString('base64url');
  fs.writeFileSync(passFile, pass);
  execFileSync('keytool', ['-genkeypair', '-keystore', ks, '-alias', 'palmwire', '-keyalg', 'RSA', '-keysize', '3072',
    '-validity', '10000', '-storepass', pass, '-keypass', pass, '-dname', 'CN=Palmwire'], { stdio: 'inherit' });
}

const gradle = path.join(android, process.platform === 'win32' ? 'gradlew.bat' : 'gradlew');
execFileSync(gradle, ['assembleRelease', '--no-daemon', '-q'], {
  cwd: android, stdio: 'inherit', shell: process.platform === 'win32',
  env: { ...process.env, PALMWIRE_KS_PASS: fs.readFileSync(passFile, 'utf8').trim() },
});
const apk = path.join(android, 'app', 'build', 'outputs', 'apk', 'release', 'app-release.apk');
const out = path.join(root, 'site', 'download', 'Palmwire-Android.apk');
fs.copyFileSync(apk, out);
console.log(out, (fs.statSync(out).size / 1e6).toFixed(1), 'MB');
