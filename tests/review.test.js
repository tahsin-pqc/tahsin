const test = require('node:test'), assert = require('node:assert');
const { M } = require('./helpers');
const A = M.analyze, C = M.core;
const multi = (texts) => A.analyze({ sources: texts.map((text, i) => ({ label: 's' + i, text })) });
test('same algorithm repeated: rows are per (asset, source); counts add up to findings', () => {
  const a = multi(['RSA-2048\nRSA-2048', 'RSA-2048', 'ECDSA-P256']);
  const rsa = a.list.filter(g => /rsa-2048/i.test(g.text));
  assert.equal(rsa.length, 2); assert.deepEqual(rsa.map(g => g.count).sort(), [1, 2]);
  assert.equal(a.list.length, 3); assert.equal(a.counts.total, 4);
  assert.equal(new Set(a.list.map(g => g.text.toLowerCase())).size, 2);
});
test('broken, deprecated and quantum-vulnerable stay separate classes', () => {
  const a = multi(['MD5\nSHA-1\nRSA-2048\nTLS_RSA_WITH_3DES_EDE_CBC_SHA']);
  const by = Object.fromEntries(a.list.map(g => [g.text, g.cls]));
  assert.equal(by['MD5'], 'broken'); assert.equal(by['SHA-1'], 'deprecated'); assert.equal(by['RSA-2048'], 'quantum-vulnerable');
});
test('a PQC name is not scored as migrated risk-free, and the report says so', () => {
  const a = multi(['ML-KEM-768']);
  assert.equal(a.list[0].pr, 'M'); assert.equal(a.counts.vulnerable, 0);
  const md = C.reportMD(C.analyze('ML-KEM-768'), 'en', '2026-12-01');
  assert.match(md, /migrated/i);
});
test('readiness is labelled an internal indicator', () => {
  const md = C.reportMD(C.analyze('RSA-2048\nML-KEM-768'), 'en', '2026-12-01');
  assert.match(md, /internal indicator/i);
});
