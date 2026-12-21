import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { ml_dsa44 } from '@noble/post-quantum/ml-dsa.js';
import { createPalmVerifier, actionDigest } from '../src/palm.js';

const ISS = 'https://uae.id.veyns.io';
const CLIENT = 'vc_test';
const b64u = v => Buffer.from(typeof v === 'string' ? v : JSON.stringify(v)).toString('base64url');

const pq = ml_dsa44.keygen(crypto.randomBytes(32));
const ec = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
const ecJwk = ec.publicKey.export({ format: 'jwk' });
const jwks = { keys: [
  { kty: 'AKP', alg: 'ML-DSA-44', kid: 'pq1', pub: Buffer.from(pq.publicKey).toString('base64url') },
  { ...ecJwk, alg: 'ES256', kid: 'ec1' },
] };
const fetchImpl = async () => ({ ok: true, json: async () => jwks });

const now = Math.floor(Date.now() / 1000);
const statement = 'Start a call on Veyns Call';
const details = { app: 'veyns-call', kind: 'call' };
const claims = {
  iss: ISS, aud: [CLIENT], sub: `pairwise:${CLIENT}:human-1`, iat: now, exp: now + 120, auth_time: now,
  veyns_intent: 'action', amr: ['veyns:palm'], veyns_action: { digest: actionDigest(statement, details) },
};

function pqToken(c = claims) {
  const head = b64u({ alg: 'ML-DSA-44', kid: 'pq1', typ: 'JWT' });
  const body = b64u(c);
  return `${head}.${body}.${Buffer.from(ml_dsa44.sign(Buffer.from(`${head}.${body}`), pq.secretKey)).toString('base64url')}`;
}
function ecToken(c = claims) {
  const head = b64u({ alg: 'ES256', kid: 'ec1', typ: 'JWT' });
  const body = b64u(c);
  const sig = crypto.sign('sha256', Buffer.from(`${head}.${body}`), { key: ec.privateKey, dsaEncoding: 'ieee-p1363' });
  return `${head}.${body}.${sig.toString('base64url')}`;
}

const pinned = alg => createPalmVerifier({ trusted: new Map([[ISS, CLIENT]]), alg, fetchImpl });

test('an ML-DSA-44 palm proof verifies, with an array audience and a pairwise subject', async () => {
  const out = await pinned('ML-DSA-44').verifyPalm({ decision: pqToken() }, { statement, details, human: 'human-1', maxAge: 60 });
  assert.equal(out.human, 'human-1');
});

test('a client pinned to ML-DSA-44 refuses an ES256 token, and the reverse', async () => {
  await assert.rejects(pinned('ML-DSA-44').verifyPalm({ decision: ecToken() }, { statement, details }), /expected ML-DSA-44/);
  await assert.rejects(pinned('ES256').verifyPalm({ decision: pqToken() }, { statement, details }), /expected ES256/);
});

test('a tampered ML-DSA-44 token is refused', async () => {
  const [h, , s] = pqToken().split('.');
  const forged = `${h}.${b64u({ ...claims, sub: `pairwise:${CLIENT}:someone-else` })}.${s}`;
  await assert.rejects(pinned('ML-DSA-44').verifyPalm({ decision: forged }, { statement, details }), /did not verify/);
});

test('a token for another app is refused', async () => {
  await assert.rejects(pinned('ML-DSA-44').verifyPalm({ decision: pqToken({ ...claims, aud: ['vc_other'] }) }, { statement, details }), /different app/);
});
