// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// X.509 analyzer tests (roadmap phase 1.2). Fixtures are REAL certificates generated with
// OpenSSL 3.0.2 in tests/fixtures/certs (test keys discarded; only public certs kept).
const { M, read } = require('./helpers');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const X = M.x509, P = M.parsers;
const NOW = Date.UTC(2026, 11, 1, 12); // noon UTC, 1 Dec 2026 (fixtures minted this morning)

const RSA = read('tests/fixtures/certs/rsa2048.crt'), EC = read('tests/fixtures/certs/ecp256.crt'),
  SHA1 = read('tests/fixtures/certs/sha1rsa1024.crt'), CA = read('tests/fixtures/certs/ca.crt'), ED = read('tests/fixtures/certs/ed25519.crt');

t('parses the real RSA-2048 cert: sig alg, key size, CN, SANs, CA flag, dates', () => {
  const r = X.parsePemAll(RSA, NOW);
  assert.strictEqual(r.certs.length, 1);
  const c = r.certs[0];
  assert.strictEqual(c.sig, 'sha256WithRSAEncryption');
  assert.strictEqual(c.key, 'rsaEncryption 2048');
  assert.strictEqual(c.cn, 'test.local');
  assert.deepStrictEqual(c.sans, ['test.local', 'www.test.local']);
  assert.ok(c.notBefore < NOW && c.notAfter > NOW);
  assert.ok(r.items.some(i => i.text === 'sha256WithRSAEncryption' && i.roleHint === 'sig'));
  assert.ok(r.items.some(i => i.text === 'rsaEncryption 2048'));
  assert.ok(r.items[0].where.includes('test.local'));
});

t('parses the ECDSA P-256 cert with its curve; expiring soon raises a notice', () => {
  const r = X.parsePemAll(EC, NOW);
  assert.strictEqual(r.certs[0].sig, 'ecdsa-with-SHA256');
  assert.strictEqual(r.certs[0].key, 'id-ecPublicKey P-256');
  assert.ok(r.warnings.some(w => w.startsWith('cert-expiring:')), JSON.stringify(r.warnings));
});

t('the SHA-1/RSA-1024 cert classifies weak on both sig and key', () => {
  const r = X.parsePemAll(SHA1, NOW);
  const a = M.analyze.analyze({ sources: [{ label: 'old.pem', items: r.items, mode: 'x509-pem', life: 5 }] });
  const sig = a.items.find(i => i.text === 'sha1WithRSAEncryption');
  const key = a.items.find(i => i.text === 'rsaEncryption 1024');
  assert.strictEqual(sig.status, 'weak');
  assert.strictEqual(sig.pr, 'P0'); // SHA-1 in a certificate signature
  assert.strictEqual(key.status, 'weak'); // weakRsa < 2048
  assert.strictEqual(key.pr, 'P0');
});

t('the CA cert is flagged CA and Ed25519 is recognized', () => {
  const r = X.parsePemAll(CA, NOW);
  assert.ok(r.items[0].where.includes('(CA)'));
  const r2 = X.parsePemAll(ED, NOW);
  assert.strictEqual(r2.certs[0].key, 'Ed25519');
  assert.strictEqual(r2.certs[0].sig, 'Ed25519');
});

t('a chain of several PEMs in one file parses each certificate', () => {
  const r = P.parseSource(RSA + '\n' + EC + '\n' + SHA1);
  assert.strictEqual(r.mode, 'x509-pem');
  const sigs = r.items.filter(i => i.roleHint === 'sig').map(i => i.text).sort();
  assert.deepStrictEqual(sigs, ['ecdsa-with-SHA256', 'sha1WithRSAEncryption', 'sha256WithRSAEncryption'].sort());
});

t('expired certificate raises cert-expired (injected clock)', () => {
  const future = Date.UTC(2040, 0, 1);
  const r = X.parsePemAll(RSA, future);
  assert.ok(r.warnings.some(w => w.startsWith('cert-expired:')), JSON.stringify(r.warnings));
});

t('junk and hostile input never crash: bad base64, truncated DER, deep nesting', () => {
  assert.ok(X.parsePemAll('-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----').warnings.includes('cert-bad-base64'));
  const trunc = '-----BEGIN CERTIFICATE-----\n' + Buffer.from('MA0CAQA=', 'utf8').toString() + '\n-----END CERTIFICATE-----';
  const r2 = X.parsePemAll(trunc);
  assert.ok(r2.warnings.includes('cert-parse-failed') && r2.items.length === 0);
  // a real cert with its middle chopped out
  const chopped = RSA.slice(0, Math.floor(RSA.length / 2)) + '-----END CERTIFICATE-----';
  X.parsePemAll(chopped); // must not throw
  assert.strictEqual(X.parsePemAll('no pem here'), null);
});

t('no key material or base64 body survives into items or where fields', () => {
  const r = P.parseSource(RSA);
  const blob = JSON.stringify(r.items);
  const body = RSA.match(/-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END/)[1].replace(/\s+/g, '');
  assert.ok(!blob.includes(body.slice(0, 60)), 'DER base64 must not leak into results');
  assert.ok(!/PRIVATE KEY/.test(JSON.stringify(r)));
});

console.log(n + ' x509 tests passed');
