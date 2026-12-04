// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M } = require('./helpers');
const AI = M.algoinfo;

const IDS = ['rsa', 'ecc', 'dh', 'elgamal', 'dsa', 'md5', 'sha1', 'sshrsa', 'sshdss', 'jwtnone', 'des', 'tlsold', 'aes128', 'aes', 'tls', 'pqc'];

test('every classification rule has a per-algorithm entry with all four parts', () => {
  for (const id of IDS) {
    const a = AI.table[id];
    assert.ok(a, 'missing entry for ' + id);
    assert.equal(a.primitive.length, 2, id + ' primitive must be bilingual');
    assert.ok(a.primitive[0] && a.primitive[1], id + ' primitive empty');
    assert.ok(['shor', 'grover', 'none', 'proto'].includes(a.quantum), id + ' quantum: ' + a.quantum);
    assert.ok(a.nist && a.nist.status, id + ' nist status missing');
    assert.equal(a.replace.length, 2, id + ' replace must be bilingual');
    assert.ok(a.replace[0] && a.replace[1], id + ' replace empty');
    if (a.nist.cite) assert.ok(/^https:\/\//.test(a.nist.cite.url), id + ' citation needs an https url');
  }
});

test('the disallow date is stated only where the cited source states it', () => {
  for (const id of ['rsa', 'ecc', 'dh', 'elgamal']) assert.equal(AI.table[id].nist.disallow, '2035', id);
  for (const id of ['dsa', 'sha1', 'md5', 'des', 'tlsold', 'aes128', 'aes', 'tls', 'pqc', 'jwtnone', 'sshrsa', 'sshdss']) assert.equal(AI.table[id].nist.disallow, '', id + ' must not claim a disallow date');
  const w = AI.why('sha256WithRSAEncryption', 'en');
  assert.match(w.text, /disallowed after 2035/);
  assert.match(w.text, /NIST IR 8547/);
  assert.equal(w.cite.url, 'https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf');
});

test('the replacement is concrete and named for every quantum-vulnerable algorithm', () => {
  for (const id of ['rsa', 'ecc', 'dh', 'elgamal', 'dsa', 'sshdss']) {
    assert.match(AI.table[id].replace[1], /ML-KEM|ML-DSA|SLH-DSA|ed25519/, id);
  }
  assert.match(AI.why('ECDHE-RSA-AES256-GCM-SHA384', 'en').text, /ML-KEM/);
});

test('a size is reported only when the asset text states it', () => {
  assert.equal(AI.sizeOf('rsaEncryption 2048', 'rsa'), '2048-bit');
  assert.equal(AI.sizeOf('RSA-OAEP-SHA512', 'rsa'), '');
  assert.equal(AI.sizeOf('aes-128-cbc', 'aes128'), '128-bit');
  assert.equal(AI.sizeOf('sha-256', 'aes'), '256-bit');
  assert.equal(AI.sizeOf('ecdsa p-256', 'ecc'), '256-bit curve');
  assert.equal(AI.why('AES-128-CBC', 'ar').text.includes('128-bit'), true);
  // A cipher-suite name is read as static RSA key exchange, so no AES size is claimed from it.
  assert.match(AI.why('AES128-SHA', 'en').text, /RSA/);
  assert.equal(AI.why('AES128-SHA', 'en').text.includes('128-bit'), false);
});

test('an asset the table does not know gets no verdict line instead of an invented one', () => {
  assert.equal(AI.why('frobnicator-9000', 'en'), null);
  assert.equal(AI.why('', 'ar'), null);
});

test('every asset the tool produces gets a line in both languages', () => {
  const res = M.analyze.analyze({ sources: [{ label: 't', items: [
    { text: 'sha256WithRSAEncryption' }, { text: 'rsaEncryption 2048' }, { text: 'ECDHE-RSA-AES128-GCM-SHA256' },
    { text: 'TLS 1.2' }, { text: 'sha-1' }, { text: '3DES-EDE-CBC' }, { text: 'ML-KEM-768' }, { text: 'ssh-rsa' }
  ], mode: 'text' }] });
  for (const g of res.list) {
    const ar = AI.why(g.text, 'ar'), en = AI.why(g.text, 'en');
    assert.ok(ar && en, 'no line for ' + g.text);
    assert.ok(ar.text.length > 40 && en.text.length > 40, g.text);
    assert.match(ar.text, /البديل|لا إجراء|البديل:/);
  }
});
