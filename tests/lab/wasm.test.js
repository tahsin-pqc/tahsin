// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Parity: the C++/WASM classifier must give the same status as the JS classifier.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..', '..'), core = require(path.join(root, 'src/core.js'));
const NAMES = ['unknown', 'ok', 'pqc', 'hybrid', 'vulnerable', 'weak'];
const JSMAP = { review: 0, ok: 1, pqc: 2, hybrid: 3, vulnerable: 4, weak: 5 };
let wasm;
async function load() {
  if (wasm) return wasm;
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(path.join(root, 'classify.wasm')), {});
  const e = instance.exports; const ptr = e.input();
  wasm = s => { const b = Buffer.from(String(s), 'utf8'); new Uint8Array(e.memory.buffer, ptr, Math.min(b.length, 4000)).set(b.subarray(0, 4000)); return e.classify(b.length); };
  return wasm;
}
const TRICKY = ['RSA-2048', 'RSA-1024', 'rsa 512 bit', 'RSA-OAEP-SHA512', 'ECDSA with SHA-256', 'ecdsa-with-SHA256', 'X25519MLKEM768', 'X25519', 'ML-KEM-768', 'ML-DSA-65', 'SHA-1', 'MD5', 'SHA-256', 'AES-128-GCM', 'AES-256-GCM', 'TLSv1.0', 'TLSv1.3', 'SSLv3', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 'AES128-SHA', 'AES256-GCM-SHA384', 'DHE-RSA-AES128-SHA', 'ffdhe2048', 'DSA', '3DES', 'RC4', 'Ed25519', 'secp256r1', 'prime256v1', 'P-384', 'SLH-DSA-SHA2-128s', 'falcon-512', 'HQC', 'LMS', 'xmss', 'pbkdf2', 'argon2id', 'HKDF', 'MGF1', 'rsaEncryption 1024', 'key 2048 bit', 'RSA + ML-KEM', 'sntrup761x25519-sha512', 'SSLv2 not offered', 'hello world', '', 'EC key', 'ec-', 'Blowfish', 'with RSA', 'sha1WithRSAEncryption', 'sha256WithRSAEncryption', 'RSA 4096', 'JWT none (unsigned JWT, alg "none")', 'JWT RS256 (RSA-SHA256 signature)', 'JWK RSA 2048', 'JWT FOO9'];
function corpus() {
  const out = new Set(TRICKY);
  const dirs = ['tests/fixtures', '.']; 
  for (const d of dirs) for (const f of fs.readdirSync(path.join(root, d))) {
    if (!/\.(json|txt)$/.test(f) || /^package/.test(f)) continue;
    let txt; try { txt = fs.readFileSync(path.join(root, d, f), 'utf8'); } catch (e) { continue; }
    try { for (const i of core.parse(txt).items) out.add(i.cname || i.text); } catch (e) {}
    txt.split(/\r?\n/).slice(0, 4000).forEach(l => { if (l.length < 200) out.add(l.trim()); });
  }
  return [...out];
}
const has = fs.existsSync(path.join(root, 'classify.wasm'));
// A missing classify.wasm used to skip these tests, so a parity break could hide exactly where it happened:
// the local run said "1 skipped" and green while CI built the wasm and failed. Missing wasm is now a failure.
const MISSING = 'classify.wasm is not built: run npm run test:wasm, which builds it first (it needs pip install ziglang==0.17.1). This file is outside npm test on purpose; see tests/lab/README.md.';
test('wasm classifier matches the JS classifier on real and tricky inputs', async () => {
  assert.ok(has, MISSING);
  const w = await load(), C = corpus(); let bad = [];
  for (const s of C) { const j = JSMAP[core.classify(s).status]; const x = w(s); if (j !== x) bad.push([s.slice(0, 80), NAMES[j], NAMES[x]]); }
  assert.ok(C.length > 300, 'corpus size ' + C.length);
  assert.deepEqual(bad.slice(0, 15), [], bad.length + ' mismatches out of ' + C.length);
});

test('wasm returns an explicit "too long" code (6) above 4000 bytes instead of truncating', async () => {
  assert.ok(has, MISSING); const w = await load();
  assert.equal(w('x'.repeat(4000) + '-rsa-1024'), 6);
  assert.equal(w('x'.repeat(3000) + ' rsa-1024'), JSMAP[core.classify('x'.repeat(3000) + ' rsa-1024').status]);
});
test('wasm matches JS on padded and multi-line static-RSA suite names', async () => {
  assert.ok(has, MISSING); const w = await load(); const bad = [];
  for (const s of ['AES128-SHA', ' AES128-SHA ', '\tAES256-GCM-SHA384\t', '\nAES128-SHA', 'AES128-SHA\r', 'AES128-SHA\nfoo', 'CAMELLIA128-SHA\f', '\u00a0AES128-SHA', 'AES128-SHA\u2003', 'foo\nAES128-SHA']) if (JSMAP[core.classify(s).status] !== w(s)) bad.push(s);
  assert.deepEqual(bad, []);
});
test('seeded random parity: 20,000 generated names give the same class in JS and wasm', async () => {
  assert.ok(has, MISSING); const w = await load();
  let seed = 20261130; const rnd = n => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed % n; };
  const T = ['RSA', 'rsa-2048', 'RSA-1024', 'ECDSA', 'P-256', 'secp384r1', 'X25519', 'x448', 'Curve448', 'SM2', 'ElGamal', 'ECIES', 'Ed25519', 'DH', 'DHE', 'DSA', 'ML-KEM-768', 'ML-DSA-65', 'Kyber768', 'Dilithium3', 'SLH-DSA', 'XMSS', 'LMS', 'Falcon-512', 'HQC', 'sntrup761', 'MLKEM768', 'AES-128', 'AES-256-GCM', 'ChaCha20', 'SHA-1', 'SHA-256', 'SHA-3', 'MD5', 'HMAC', 'HKDF', 'DES', '3DES', 'RC4', 'Blowfish', 'SSLv3', 'TLSv1', 'TLS 1.0', 'TLS 1.1', 'TLSv1.2', 'TLS 1.3', 'TLS_AES_128_GCM_SHA256', 'ECDHE', 'WITH', 'camellia128-sha', 'aes128-sha', 'bit', '1024', '4096', 'key', 'cert'];
  const SEP = ['-', '_', ' ', '', '/', '+', ':', '\t'];
  const bad = [];
  for (let n = 0; n < 20000; n++) {
    let s = ''; const k = 1 + rnd(4);
    for (let i = 0; i < k; i++) { let t = T[rnd(T.length)]; if (rnd(3) === 0) t = t.toUpperCase(); else if (rnd(3) === 0) t = t.toLowerCase(); s += (i ? SEP[rnd(SEP.length)] : '') + t; }
    const j = JSMAP[core.classify(s).status], x = w(s);
    if (j !== x) bad.push([s, NAMES[j], NAMES[x]]);
  }
  assert.deepEqual(bad.slice(0, 10), [], bad.length + ' mismatches out of 20000');
});
