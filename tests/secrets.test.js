// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M } = require('./helpers');
const P = M.parsers, C = M.core;
const cases = {
  aws: 'RSA-2048\nAKIAABCDEFGHIJKLMNOP', ghp: 'RSA-2048\nghp_' + 'a'.repeat(36), slack: 'RSA-2048 xoxb-1234567890-abcdef',
  openssh: '-----BEGIN OPENSSH PRIVATE KEY-----\nabc', pgp: '-----BEGIN PGP PRIVATE KEY BLOCK-----\nabc', assign: 'RSA-2048\npassword=hunter2hunter2',
  json: '{"components":[],"client_secret":"abcd1234"}'
};
for (const [k, v] of Object.entries(cases)) test('secret refused: ' + k, () => { const r = P.parseSource(v); assert.ok(r.errors.includes('secret')); assert.equal(r.items.length, 0); });
// JWTs are no longer refused: they are audited by header alg and discarded (tests/jwt.test.js).
test('ordinary names are not flagged as secrets', () => {
  for (const v of ['RSA-2048\nECDHE-RSA-AES128-GCM-SHA256', 'ML-KEM-768, secret-service.example', 'TLS_AES_256_GCM_SHA384']) assert.ok(!P.parseSource(v).errors.includes('secret'), v);
});
test('PQC status labels', () => {
  assert.equal(C.classify('Kyber768').pqStatus, 'pre-standard'); assert.equal(C.classify('ML-KEM-768').pqStatus, 'final');
  assert.equal(C.classify('Falcon-512').pqStatus, 'not-final'); assert.equal(C.classify('DES-CBC3-SHA').family, 'symmetric'); assert.equal(C.classify('Ed25519').family, 'public-key');
});
