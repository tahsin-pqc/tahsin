// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The per-algorithm panel must state the status the engine actually computed, and only the status the
// cited text supports. These are the regression tests for the defects a specialist review found.
const { M } = require('./helpers');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const why = (name, lang, role) => (M.algoinfo.why(name, lang || 'en', role || 'conf') || { text: '' }).text;

t('Kyber is a pre-standard name, never FIPS 203', () => {
  const w = why('Kyber512');
  assert.ok(/pre-standard/.test(w), w);
  assert.ok(!/published final NIST standard/.test(w), w);
});

// The label was already right while the status stayed pqc, so a Kyber512 scan still reported the
// migration finished at 100% and the risk low. These assert the status and the counters, which are
// what feed migrated, need, progress and the risk level, not the wording of the panel.
t('a scan of one Kyber512 asset is not reported as migrated', () => {
  assert.notEqual(M.core.classify('Kyber512').status, 'pqc');
  const r = M.analyze.analyze({ sources: [{ label: 't', items: [{ text: 'Kyber512' }], mode: 'text' }] });
  assert.notEqual(r.progress, 100, 'progress must not be 100, got ' + r.progress);
  assert.notEqual(r.level, 'low', 'level must not be low, got ' + r.level);
  assert.equal(r.migrated, 0, 'migrated must be 0, got ' + r.migrated);
  const g = r.list[0];
  assert.notEqual(g.status, 'pqc', 'status must not be pqc, got ' + g.status);
  assert.equal(g.pr, 'R', 'priority must be review, got ' + g.pr);
});

t('HMAC-MD5 is P3 and 3DES is P1 unless it protects a signature or TLS', () => {
  const one = x => M.analyze.analyze({ sources: [{ label: 't', items: [{ text: x }], mode: 'text' }] }).list[0];
  assert.equal(one('HMAC-MD5').pr, 'P3', 'HMAC-MD5 priority');
  assert.equal(one('HMAC-MD5').cls, 'deprecated', 'HMAC-MD5 class');
  assert.equal(one('3DES').pr, 'P1', '3DES priority');
  assert.equal(one('3DES').cls, 'deprecated', '3DES class');
  assert.equal(one('DES-CBC3-SHA').pr, 'P0', '3DES inside a TLS suite');
  assert.equal(one('DES').cls, 'broken', 'DES stays broken');
});

t('Dilithium and SPHINCS+ are pre-standard too', () => {
  for (const name of ['Dilithium3', 'SPHINCS+-128s']) {
    assert.ok(/pre-standard/.test(why(name)), name + ': ' + why(name));
    assert.ok(!/published final NIST standard/.test(why(name)), name);
  }
});

t('ML-KEM, ML-DSA and SLH-DSA are the final standards', () => {
  for (const name of ['ML-KEM-768', 'ML-DSA-65', 'SLH-DSA-SHA2-128s']) assert.ok(/published final NIST standard/.test(why(name)), name + ': ' + why(name));
});

t('Falcon, HQC and sntrup are not final standards', () => {
  for (const name of ['Falcon-512', 'HQC-128', 'sntrup761']) {
    const w = why(name);
    assert.ok(/not a final standard/.test(w), name + ': ' + w);
    assert.ok(!/published final NIST standard/.test(w), name);
  }
});

t('XMSS and LMS are SP 800-208 stateful signatures, not FIPS 203/204/205', () => {
  for (const name of ['XMSS-SHA256', 'LMS-SHA256', 'HSS/LMS']) {
    const w = why(name);
    assert.ok(/SP 800-208/.test(w), name + ': ' + w);
    assert.ok(!/published final NIST standard/.test(w), name + ': ' + w);
  }
});

t('a Learning Management System or a Home Subscriber Server is not post-quantum', () => {
  for (const name of ['LMS', 'Learning Management System LMS', 'Home Subscriber Server HSS']) {
    assert.notStrictEqual(M.core.classify(name).status, 'pqc', name);
    assert.notStrictEqual(M.core.classify(name).pqStatus, 'stateful', name);
  }
});

t('a hybrid gets its own verdict, not the classical component verdict', () => {
  const w = why('X25519MLKEM768');
  assert.ok(/hybrid/.test(w), w);
  assert.ok(!/broken by a large quantum computer/.test(w), 'a hybrid must not be called broken: ' + w);
  assert.ok(/PQC-only/.test(w), 'the second transition is stated: ' + w);
});

t('ssh-rsa cites RFC 8332 and OpenSSH 8.8, not RFC 9142', () => {
  const w = why('ssh-rsa');
  assert.ok(/RFC 8332/.test(w), w);
  assert.ok(!/RFC 9142/.test(w), w);
});

t('HMAC-MD5 is not urgent to remove, and new designs should avoid it', () => {
  const w = why('HMAC-MD5');
  assert.ok(/not urgent/.test(w), w);
  assert.ok(/RFC 6151/.test(w), w);
});

t('3DES is Sweet32 and deprecation, not decryption with ordinary tools', () => {
  const w = why('3DES');
  assert.ok(/Sweet32/.test(w), w);
  assert.ok(!/ordinary tools/.test(w), w);
});

t('ElGamal and ECIES get no NIST date they do not have', () => {
  for (const name of ['ElGamal', 'ECIES']) {
    const w = why(name);
    assert.ok(!/2035/.test(w), name + ' must not carry a 2035 date: ' + w);
    assert.ok(/no transition date/.test(w), name + ': ' + w);
  }
});

t('a signature asset is not told its captured data will be decrypted later', () => {
  const sig = why('ECDSA P-256 signature key', 'en', 'sig');
  assert.ok(/forgery/.test(sig), sig);
  assert.ok(!/decrypted later/.test(sig), sig);
  const conf = why('ECDHE key exchange', 'en', 'conf');
  assert.ok(/decrypted later/.test(conf), conf);
});

t('the Arabic panel carries the same distinction', () => {
  const sig = why('ECDSA P-256 signature key', 'ar', 'sig');
  assert.ok(/تزوير/.test(sig), sig);
  assert.ok(!/تُفك لاحقًا/.test(sig), sig);
});

console.log(n + ' status tests passed');
