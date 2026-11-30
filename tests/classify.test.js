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
