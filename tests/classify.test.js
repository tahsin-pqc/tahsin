// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M, cls } = require('./helpers');
test('RSA sizes: under 2048 is weak, 2048+ is quantum-vulnerable', () => {
  assert.equal(cls('RSA-1024').status, 'weak');
  assert.equal(cls('RSA-1536').status, 'weak');
  assert.equal(cls('RSA-2048').status, 'vulnerable');
  assert.equal(cls('RSA-4096').status, 'vulnerable');
});
test('RSA-OAEP-SHA512 is not misread as a small key', () => {
  assert.notEqual(cls('RSA-OAEP-SHA512').status, 'weak');
});
test('real hybrid constructs are hybrid', () => {
  assert.equal(cls('X25519MLKEM768').status, 'hybrid');
});
test('plain ML-KEM is pqc', () => { assert.equal(cls('ML-KEM-768').status, 'pqc'); });
test('a name mixing classical and PQC words is sent to review, not hybrid', () => {
  const c = cls('RSA-2048 with ML-KEM-768 support');
  assert.notEqual(c.status, 'hybrid');
});
test('AES-256 and SHA-256 are not quantum-vulnerable', () => {
  assert.ok(!['vulnerable', 'weak'].includes(cls('AES-256-GCM').status));
  assert.ok(!['vulnerable', 'weak'].includes(cls('SHA-256').status));
});
test('broken algorithms are weak', () => {
  for (const n of ['MD5', 'RC4', '3DES']) assert.equal(cls(n).status, 'weak', n);
});

// Reviewer 1 fixes (v1.0 prep)
test('old TLS/SSL names with spaces or no dot are weak; TLS 1.2/1.3 are not', () => {
  for (const n of ['TLS 1.0', 'TLS 1.1', 'TLSv1', 'TLSv1.0', 'SSL 3.0', 'SSL 2.0', 'SSLv3']) assert.equal(cls(n).status, 'weak', n);
  for (const n of ['TLS 1.2', 'TLSv1.2', 'TLS 1.3', 'TLSv1.3']) assert.notEqual(cls(n).status, 'weak', n);
});
test('Curve448, SM2, ElGamal and ECIES are quantum-vulnerable', () => {
  for (const n of ['Curve448', 'SM2', 'ElGamal', 'ECIES']) assert.equal(cls(n).status, 'vulnerable', n);
});
test('sntrup761x25519 (OpenSSH hybrid) is hybrid, not vulnerable', () => {
  assert.equal(cls('sntrup761x25519-sha512@openssh.com').status, 'hybrid');
});
