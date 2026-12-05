// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The ML-DSA-65 implementation the page carries (the vendored @noble tree) has not had an independent
// third-party audit. This test shrinks that caveat to what it is: it cross-verifies the implementation
// against an independent one, in both directions.
//   ours -> theirs: a signature the page's code makes is verified by python-cryptography's ML-DSA-65
//   theirs -> ours: a signature python-cryptography makes is verified by the page's code
// A signature nobody else can verify would be worse than no post-quantum signature at all, so this test is a
// gate, not a nicety. It skips when python3 or its cryptography package is not on the machine, and says so.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs'), path = require('path'), os = require('os'), vm = require('node:vm');
const { execFileSync } = require('child_process');

const repo = path.join(__dirname, '..');
const webcrypto = require('node:crypto').webcrypto;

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

const PY_VERIFY = `
import sys, json, base64
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import load_der_public_key
spki, sig, msg = open(sys.argv[1],'rb').read(), open(sys.argv[2],'rb').read(), open(sys.argv[3],'rb').read()
pk = load_der_public_key(spki)
pk.verify(sig, msg)
print(json.dumps({'ok': True, 'alg': type(pk).__name__}))
`;

const PY_SIGN = `
import sys, json, base64
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
msg = open(sys.argv[1],'rb').read()
sk = mldsa.MLDSA65PrivateKey.generate()
sig = sk.sign(msg)
pub = sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
print(json.dumps({'sig': base64.b64encode(sig).decode(), 'pub': base64.b64encode(pub).decode(), 'alg': type(sk).__name__}))
`;

function pythonHasMldsa() {
  try {
    const out = execFileSync('python3', ['-c', 'from cryptography.hazmat.primitives.asymmetric import mldsa; import cryptography; print(cryptography.__version__)'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    return out.trim();
  } catch (e) { return null; }
}

const pqVersion = pythonHasMldsa();
const skip = pqVersion ? false : 'python3 with the cryptography package (ML-DSA-65) is not on this machine';

test('a signature the page makes verifies in python-cryptography', { skip }, () => {
  const PQ = loadPq();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-interop-'));
  const msg = Buffer.from('{"attestation":"canonical payload bytes","n":1}', 'utf8');
  const kp = PQ.keygen();
  const sig = PQ.sign(new Uint8Array(msg), kp.secretKey);
  fs.writeFileSync(path.join(dir, 'spki.der'), Buffer.from(PQ.spki(kp.publicKey)));
  fs.writeFileSync(path.join(dir, 'sig.bin'), Buffer.from(sig));
  fs.writeFileSync(path.join(dir, 'msg.bin'), msg);
  fs.writeFileSync(path.join(dir, 'verify.py'), PY_VERIFY);
  const out = execFileSync('python3', [path.join(dir, 'verify.py'), path.join(dir, 'spki.der'), path.join(dir, 'sig.bin'), path.join(dir, 'msg.bin')], { encoding: 'utf8' });
  const r = JSON.parse(out.trim());
  assert.strictEqual(r.ok, true);
  assert.strictEqual(r.alg, 'MLDSA65PublicKey', 'python-cryptography read the SPKI as ML-DSA-65');
});

test('a signature python-cryptography makes verifies in the page\'s code', { skip }, () => {
  const PQ = loadPq();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-interop2-'));
  const msg = Buffer.from('{"attestation":"the other direction","n":2}', 'utf8');
  fs.writeFileSync(path.join(dir, 'msg.bin'), msg);
  fs.writeFileSync(path.join(dir, 'sign.py'), PY_SIGN);
  const out = execFileSync('python3', [path.join(dir, 'sign.py'), path.join(dir, 'msg.bin')], { encoding: 'utf8' });
  const r = JSON.parse(out.trim());
  assert.strictEqual(r.alg, 'MLDSA65PrivateKey');
  const pub = new Uint8Array(Buffer.from(r.pub, 'base64'));
  const sig = new Uint8Array(Buffer.from(r.sig, 'base64'));
  assert.strictEqual(pub.length, 1952, 'ML-DSA-65 public key is 1952 bytes');
  assert.strictEqual(sig.length, 3309, 'ML-DSA-65 signature is 3309 bytes');
  assert.strictEqual(PQ.verify(sig, new Uint8Array(msg), pub), true);
});

test('a whole tahsin-attestation/2 file made here verifies its ML-DSA half there', { skip }, async () => {
  const PQ = loadPq();
  const A = require('../attestation-core.js');
  const kp = await webcrypto.subtle.generateKey(A.EC, true, ['sign', 'verify']);
  const jwk = await webcrypto.subtle.exportKey('jwk', kp.publicKey);
  const keys = { privateKey: kp.privateKey, jwk, pq: PQ.keygen() };
  const doc = await A.sign({ organisation: 'Interop sample', scope: 's', issuedAt: '2026-12-05T10:00:00Z', expiresAt: '2027-03-05T10:00:00Z', score: { points: 1, max: 20, percent: 5, selfReported: true }, answers: [], inventory: null, prev: null, limits: { en: 'l', ar: 'ح' } }, keys);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-interop3-'));
  const msg = Buffer.from(A.canon(doc.payload), 'utf8');
  fs.writeFileSync(path.join(dir, 'msg.bin'), msg);
  fs.writeFileSync(path.join(dir, 'sig.bin'), Buffer.from(PQ.unb64(doc.signaturePq)));
  fs.writeFileSync(path.join(dir, 'spki.der'), Buffer.from(PQ.spki(PQ.unb64(doc.publicKeyPq))));
  fs.writeFileSync(path.join(dir, 'verify.py'), PY_VERIFY);
  const out = execFileSync('python3', [path.join(dir, 'verify.py'), path.join(dir, 'spki.der'), path.join(dir, 'sig.bin'), path.join(dir, 'msg.bin')], { encoding: 'utf8' });
  assert.strictEqual(JSON.parse(out.trim()).ok, true);
  // and the file still passes its own check, with both signatures reported
  const r = await A.check(JSON.parse(A.text(doc)));
  assert.strictEqual(r.st, 'ok');
  assert.strictEqual(r.pq.ok, true);
  assert.strictEqual(r.ecdsa.ok, true);
});
