// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// A rule that matches a short token must not match it inside a longer name. "3DES" contains "DES"
// and "HMAC-MD5" contains "MD5", so the broken-ciphers rule fired on every 3DES suite and the MD5
// rule fired on HMAC-MD5: a reader was told a 3DES suite is broken, in a sentence naming the rule,
// while the whole point of the 3DES rule is that it is deprecated and not broken.
//
// These assert the rule ids the classifier returns, because the ids are what the report, the fix
// list and the priority table are built from.
const test = require('node:test');
const assert = require('assert');
const { M } = require('./helpers');
const ids = t => (M.core.classify(t).rules || []).map(r => r.id);
const show = t => t + ' -> ' + (ids(t).join(',') || '(none)');

test('a 3DES suite fires the 3DES rule and RSA, and not the broken-DES rule', () => {
  const r = ids('TLS_RSA_WITH_3DES_EDE_CBC_SHA');
  assert.ok(r.includes('des3'), 'the 3DES rule must fire: ' + show('TLS_RSA_WITH_3DES_EDE_CBC_SHA'));
  assert.ok(r.includes('rsa'), 'the RSA rule must fire: ' + show('TLS_RSA_WITH_3DES_EDE_CBC_SHA'));
  assert.ok(!r.includes('des'), 'the broken-DES rule must not fire on a 3DES name: ' + show('TLS_RSA_WITH_3DES_EDE_CBC_SHA'));
  const c = M.core.classify('TLS_RSA_WITH_3DES_EDE_CBC_SHA');
  assert.equal(c.cls, 'deprecated', 'a 3DES suite is deprecated, not broken, got ' + c.cls);
});

test('every 3DES spelling is 3DES and never DES', () => {
  for (const name of ['3DES', 'DES-CBC3-SHA', 'DES-EDE3-CBC', 'DES-EDE-CBC', '2-key-3DES', 'triple-DES', 'TDEA', 'TLS_RSA_WITH_3DES_EDE_CBC_SHA']) {
    const r = ids(name);
    assert.ok(r.includes('des3'), 'the 3DES rule must fire: ' + show(name));
    assert.ok(!r.includes('des'), 'the broken-DES rule must not fire: ' + show(name));
    assert.equal(M.core.classify(name).cls, 'deprecated', 'deprecated, not broken: ' + show(name));
  }
});

test('single DES, RC4, RC2 and Blowfish still fire the broken rule', () => {
  for (const name of ['DES', 'DES-CBC-SHA', 'TLS_RSA_WITH_DES_CBC_SHA', 'RC4', 'TLS_RSA_WITH_RC4_128_SHA', 'RC2', 'Blowfish']) {
    assert.ok(ids(name).includes('des'), 'the broken-ciphers rule must fire: ' + show(name));
    assert.equal(M.core.classify(name).cls, 'broken', 'broken: ' + show(name));
  }
});

test('HMAC-MD5 fires the HMAC rule only, and a bare MD5 still fires the MD5 rule', () => {
  assert.deepEqual(ids('HMAC-MD5'), ['hmacmd5'], 'HMAC-MD5 must fire hmacmd5 alone: ' + show('HMAC-MD5'));
  assert.deepEqual(ids('hmac-md-5'), ['hmacmd5'], 'HMAC-MD5 must fire hmacmd5 alone: ' + show('hmac-md-5'));
  assert.ok(ids('MD5').includes('md5'), 'a bare MD5 must fire the MD5 rule: ' + show('MD5'));
  assert.ok(ids('RC4-MD5').includes('md5'), 'MD5 next to another token still fires the MD5 rule: ' + show('RC4-MD5'));
});

// The priority table is built from these ids, so the rule fix must not move the priorities.
test('the priorities the rule fix touches are unchanged', () => {
  const one = x => M.analyze.analyze({ sources: [{ label: 't', items: [{ text: x }], mode: 'text' }] }).list[0];
  assert.equal(one('TLS_RSA_WITH_3DES_EDE_CBC_SHA').pr, 'P0', '3DES inside a TLS suite');
  assert.equal(one('3DES').pr, 'P1', '3DES with no context');
  assert.equal(one('DES').pr, 'P0', 'DES is broken today');
  assert.equal(one('HMAC-MD5').pr, 'P3', 'HMAC-MD5 is not urgent');
  assert.equal(one('MD5').pr, 'P0', 'MD5 is broken today');
});

// HMAC-SHA1 is a MAC, not a signature. It used to fire the SHA-1 rule, whose sentence says
// collisions are practical and the hash is not safe for signatures: true of SHA-1, false of HMAC.
test('HMAC-SHA1 has its own rule and does not fire the SHA-1 rule', () => {
  for (const name of ['HMAC-SHA1', 'HMAC-SHA-1', 'hmac-sha1', 'hmac_sha_1']) {
    assert.deepEqual(ids(name), ['hmacsha1'], 'HMAC-SHA1 must fire hmacsha1 alone: ' + show(name));
    assert.ok(!ids(name).includes('sha1'), 'the SHA-1 rule must not fire on a MAC: ' + show(name));
  }
  assert.deepEqual(ids('SHA1'), ['sha1'], 'a bare SHA-1 still fires the SHA-1 rule: ' + show('SHA1'));
  assert.deepEqual(ids('SHA-1'), ['sha1'], 'a bare SHA-1 still fires the SHA-1 rule: ' + show('SHA-1'));
  assert.deepEqual(ids('SHA256'), ['aes'], 'SHA-256 does not fire the SHA-1 rule: ' + show('SHA256'));
});

test('the HMAC-SHA1 sentence does not claim SHA-1 is broken for signatures', () => {
  const why = M.core.classify('HMAC-SHA1').rules[0].why;
  for (const lang of [0, 1]) {
    const text = why[lang];
    assert.ok(!/not safe for signatures|forged signature|Collisions are practical/i.test(text), 'the MAC sentence must not carry the signature claim: ' + text);
    assert.ok(/message authentication code|رمز مصادقة رسالة/.test(text), 'the sentence must say what a MAC is: ' + text);
    assert.ok(/margin|هامش/.test(text), 'the sentence must give the real reason to move: ' + text);
  }
  const info = M.algoinfo.infoFor('HMAC-SHA1');
  assert.equal(info.id, 'hmacsha1', 'the panel must read the HMAC rule, got ' + (info && info.id));
  assert.equal(info.quantum, 'none', 'a MAC has no quantum break at this size, got ' + info.quantum);
});

// Main's rule for tonight: stop the false sentence, do not reclassify.
test('HMAC-SHA1 and SHA-1 priorities are unchanged by the new rule', () => {
  const one = x => M.analyze.analyze({ sources: [{ label: 't', items: [{ text: x }], mode: 'text' }] }).list[0];
  assert.equal(one('HMAC-SHA1').pr, 'P3', 'HMAC-SHA1 stays P3');
  assert.equal(one('SHA-1').pr, 'P1', 'a bare SHA-1 stays P1');
  assert.equal(one('HMAC-SHA1').cls, 'deprecated', 'HMAC-SHA1 stays deprecated, not broken');
});

test('HMAC-SHA-256 has its own rule too, so the two HMAC cases are consistent', () => {
  for (const name of ['HMAC-SHA256', 'HMAC-SHA-256', 'hmac-sha2-256', 'HMAC-SHA384']) {
    assert.ok(ids(name).includes('hmacsha2'), 'HMAC-SHA-2 must fire its own rule: ' + show(name));
    assert.ok(!ids(name).includes('sha1'), 'no SHA-1 rule on a SHA-2 MAC: ' + show(name));
  }
  assert.equal(M.core.classify('HMAC-SHA256').status, 'ok', 'HMAC-SHA-256 is fine today');
});
