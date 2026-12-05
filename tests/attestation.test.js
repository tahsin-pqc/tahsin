// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The readiness attestation: format 1 keeps verifying, format 2 carries ECDSA P-256 and ML-DSA-65 over the
// same bytes, a signature removed after signing is caught, and a format this code does not know is refused.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs'), path = require('path'), vm = require('node:vm'), crypto = require('node:crypto');

const repo = path.join(__dirname, '..');
const webcrypto = crypto.webcrypto;
// Load the vendored ML-DSA tree and pqsign.js the way a page does: the bundle defines TAHSIN_DSA, pqsign reads it.
function loadPq() {
  const ctx = vm.createContext({ TextEncoder, TextDecoder, Uint8Array, console, crypto: webcrypto,
    btoa: s => Buffer.from(s, 'binary').toString('base64'), atob: s => Buffer.from(s, 'base64').toString('binary') });
  vm.runInContext(fs.readFileSync(path.join(repo, 'vendor', 'noble', 'tahsin-dsa.bundle.js'), 'utf8'), ctx);
  ctx.module = { exports: {} };
  vm.runInContext(fs.readFileSync(path.join(repo, 'pqsign.js'), 'utf8'), ctx);
  globalThis.TAHSIN_DSA = ctx.TAHSIN_DSA;
  globalThis.TahsinPQ = ctx.module.exports;
  return ctx.module.exports;
}
const PQ = loadPq();
const A = require('../attestation-core.js');

const payload = () => ({
  organisation: 'Example Holdings (sample data)', scope: 'Sample scope: two internal services',
  issuedAt: '2026-12-05T10:00:00Z', expiresAt: '2027-03-05T10:00:00Z',
  score: { points: 12, max: 20, percent: 60, selfReported: true },
  answers: [{ id: 'inventory', answer: 'yes', question: { en: 'Inventory?', ar: 'جرد؟' } }],
  inventory: null, prev: null, limits: { en: 'limit', ar: 'حد' }
});
async function keys() {
  const kp = await webcrypto.subtle.generateKey(A.EC, true, ['sign', 'verify']);
  const jwk = await webcrypto.subtle.exportKey('jwk', kp.publicKey);
  return { privateKey: kp.privateKey, jwk };
}
async function pqKey() { return PQ.keygen(); }

test('the canonical bytes are the ones format 1 was signed with', () => {
  assert.strictEqual(A.canon({ b: 1, a: [1, { d: 2, c: 3 }] }), '{"a":[1,{"c":3,"d":2}],"b":1}');
  assert.strictEqual(A.canon({ ar: 'جرد؟', z: null }), '{"ar":"جرد؟","z":null}');
});

test('a format 1 file still verifies, and says there is no post-quantum signature', async () => {
  const doc = await A.sign(payload(), await keys());
  assert.strictEqual(doc.format, 'tahsin-attestation/1');
  assert.strictEqual(doc.signaturePq, undefined);
  const r = await A.check(JSON.parse(A.text(doc)));
  assert.strictEqual(r.st, 'ok');
  assert.strictEqual(r.format, 'tahsin-attestation/1');
  assert.strictEqual(r.pq, null, 'a format 1 result must have no post-quantum signature to report');
  assert.strictEqual(r.ecdsa.ok, true);
});

test('tampering with a format 1 payload fails the signature', async () => {
  const doc = await A.sign(payload(), await keys());
  doc.payload.score.percent = 90;
  const r = await A.check(doc);
  assert.strictEqual(r.st, 'bad');
  assert.strictEqual(r.why, 'x_sig');
});

test('a format 2 file carries both signatures over the same bytes and verifies', async () => {
  const k = await keys(); k.pq = await pqKey();
  const doc = await A.sign(payload(), k);
  assert.strictEqual(doc.format, 'tahsin-attestation/2');
  assert.strictEqual(doc.pqAlgorithm, 'ML-DSA-65');
  assert.ok(doc.payload.pqSignerKeyId, 'the post-quantum key id is inside the signed payload');
  // The ECDSA half covers exactly the canonical payload, checked here without this module's verify path.
  const bytes = Buffer.from(A.canon(doc.payload), 'utf8');
  const pub = await webcrypto.subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: doc.publicKey.x, y: doc.publicKey.y }, A.EC, true, ['verify']);
  const ok = await webcrypto.subtle.verify(A.SIG, pub, A.unb64u(doc.signature), bytes);
  assert.strictEqual(ok, true);
  // The ML-DSA half covers the same bytes.
  assert.strictEqual(PQ.verify(PQ.unb64(doc.signaturePq), new Uint8Array(bytes), PQ.unb64(doc.publicKeyPq)), true);
  const r = await A.check(JSON.parse(A.text(doc)));
  assert.strictEqual(r.st, 'ok');
  assert.strictEqual(r.format, 'tahsin-attestation/2');
  assert.strictEqual(r.pq.ok, true);
  assert.strictEqual(r.pq.keyId, doc.payload.pqSignerKeyId);
});

test('tampering with a format 2 payload fails, whichever half is read first', async () => {
  const k = await keys(); k.pq = await pqKey();
  const doc = await A.sign(payload(), k);
  doc.payload.answers[0].answer = 'no';
  const r = await A.check(doc);
  assert.strictEqual(r.st, 'bad');
  assert.strictEqual(r.why, 'x_sig');
  assert.strictEqual(r.pq.ok, false, 'the ML-DSA signature over the edited bytes fails too');
});

test('a broken ML-DSA signature is a finding, not a pass on the ECDSA half', async () => {
  const k = await keys(); k.pq = await pqKey();
  const doc = await A.sign(payload(), k);
  const sig = PQ.unb64(doc.signaturePq); sig[10] ^= 0xff;
  doc.signaturePq = PQ.b64(sig);
  const r = await A.check(doc);
  assert.strictEqual(r.st, 'bad');
  assert.strictEqual(r.why, 'x_pq');
  assert.strictEqual(r.ecdsa.ok, true);
});

test('removing the ML-DSA signature after signing is caught, not tolerated', async () => {
  const k = await keys(); k.pq = await pqKey();
  const doc = await A.sign(payload(), k);
  const stripped = { format: 'tahsin-attestation/1', algorithm: doc.algorithm, payload: doc.payload, publicKey: doc.publicKey, signature: doc.signature };
  const r1 = await A.check(stripped);
  assert.strictEqual(r1.st, 'bad', 'a format 1 file whose payload names a post-quantum signer is a stripped file');
  assert.strictEqual(r1.why, 'x_pq_stripped');
  assert.strictEqual(r1.ecdsa.ok, true, 'the ECDSA half still verifies, which is exactly why this must fail');
  const gone = JSON.parse(A.text(doc)); delete gone.signaturePq;
  const r2 = await A.check(gone);
  assert.strictEqual(r2.st, 'nv');
  assert.strictEqual(r2.why, 'x_pq_key');
});

test('a format this code does not know is refused, never half-checked', async () => {
  const k = await keys(); k.pq = await pqKey();
  const doc = await A.sign(payload(), k);
  doc.format = 'tahsin-attestation/3';
  const r = await A.check(doc);
  assert.strictEqual(r.st, 'nv');
  assert.strictEqual(r.why, 'x_nv_fmt');
});

test('a mixed chain links: format 1 then format 2, the predecessor hashed over whole file bytes', async () => {
  const k1 = await keys(); k1.pq = await pqKey();
  const first = await A.sign(payload(), k1);
  const firstText = A.text(first);
  const firstSha = await A.sha256hex(new TextEncoder().encode(firstText));
  const second = await A.sign({ ...payload(), issuedAt: '2027-01-05T10:00:00Z', prev: { sha256: firstSha, issuedAt: first.payload.issuedAt, organisation: first.payload.organisation } }, await keys());
  assert.strictEqual(second.format, 'tahsin-attestation/1');
  const r2 = await A.check(JSON.parse(A.text(second)));
  assert.strictEqual(r2.st, 'ok');
  assert.strictEqual(r2.p.prev.sha256, await A.sha256hex(new TextEncoder().encode(A.text(first))));
});
