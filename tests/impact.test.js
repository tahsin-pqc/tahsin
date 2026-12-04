// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M } = require('./helpers');
const one = (text, extra) => M.analyze.analyze(Object.assign({ Y: 5, Z: 15, sources: [Object.assign({ label: 't', text }, extra || {})] }, {})).list[0];

test('a quantum-vulnerable key exchange says recorded traffic is decrypted later', () => {
  const g = one('ECDH-P256');
  assert.ok(g.gain.keys.includes('decrypt'));
  assert.match(g.gain.en.join(' '), /recorded traffic decrypted/);
});

test('a quantum-vulnerable signature says signatures can be forged, a certificate adds impersonation', () => {
  assert.ok(one('ECDSA-P256').gain.keys.includes('forge'));
  const cert = M.impact.of({ text: 'sha256WithRSAEncryption', type: 'certificate', role: 'sig', status: 'vulnerable' });
  assert.ok(cert.keys.includes('forge'));
  assert.ok(cert.keys.includes('impersonate'));
});

test('a small RSA key says the private key itself can be recovered', () => {
  const g = one('RSA-1024');
  assert.ok(g.gain.keys.includes('recover'));
});

test('broken today is said plainly and never blamed on a quantum computer', () => {
  const g = one('MD5');
  assert.ok(g.gain.keys.includes('forge'));
  assert.match(g.gain.lines[0].why, /collisions/);
  assert.doesNotMatch(JSON.stringify(g.gain), /quantum computer exists/);
});

test('nothing is claimed where nothing is known', () => {
  const g = one('AES-256-GCM');
  assert.deepEqual(g.gain.keys, ['nothing']);
  assert.match(g.gain.en[0], /no known gain/);
});

test('every asset carries a gain in both languages, and the export carries it', () => {
  const a = M.analyze.analyze({ sources: [{ label: 't', text: 'ECDH-P256\nMD5\nAES-256-GCM' }] });
  a.list.forEach(g => { assert.ok(Array.isArray(g.gain.ar) && g.gain.ar.length); assert.ok(Array.isArray(g.gain.en) && g.gain.en.length); });
  const j = JSON.parse(M.exporter.toJSON(a, '2026-12-02'));
  assert.ok(Array.isArray(j.assets[0].adversary_gain));
});
