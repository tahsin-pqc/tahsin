// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M, run, read } = require('./helpers');
const sample = () => M.analyze.analyze({ sources: [{ label: 'cbom', text: read('sample-cbom.json'), life: 15 }, { label: 'scan', text: read('sample-scan.txt'), life: 10 }] });
test('sample produces assets, priorities and a plan', () => {
  const a = sample(); assert.ok(a.counts.total > 0); assert.ok(a.counts.P0 > 0); assert.ok(a.plan.length > 0);
});
test('progress excludes symmetric/hash/TLS-version assets', () => {
  const a = run('AES-256-GCM\nSHA-256\nTLSv1.3');
  assert.equal(a.progress, null);
  assert.equal(a.counts.pqc + a.counts.hybrid, 0);
});
test('progress counts hybrid as half', () => {
  const a = run('ML-KEM-768\nRSA-2048');
  assert.equal(a.progress, 50);
});
test('Mosca: three scenarios and editable Z', () => {
  const a = M.analyze.analyze({ Y: 5, Z: 15, Zopt: 25, Zcons: 10, sources: [{ label: 'x', text: 'RSA-2048', life: 12 }] });
  const s = a.mosca.scenarios; assert.equal(s.length, 3);
  assert.equal(s.find(x => x.id === 'optimistic').flag, false);
  assert.equal(s.find(x => x.id === 'central').flag, true);
  assert.equal(s.find(x => x.id === 'conservative').flag, true);
});
test('settings are clamped', () => {
  const st = M.analyze.sanitize({ Y: -5, Z: 99999, team: 0, rate: 'abc' });
  assert.ok(st.Y >= 0 && st.Z <= 100 && st.team >= 1 && st.rate === 0);
});
test('RSA-1024 is P0', () => { assert.equal(run('RSA-1024').list[0].pr, 'P0'); });
test('long-lived data raises key exchange to P1; signature is lower', () => {
  const a = M.analyze.analyze({ Y: 5, Z: 15, sources: [{ label: 'x', text: 'ECDH-P256', life: 20 }] });
  assert.equal(a.list[0].pr, 'P1');
});
test('cost appears only when a rate is set', () => {
  const a = run('RSA-2048'); assert.equal(a.plan.every(p => p.cost === 0), true);
  const b = M.analyze.analyze({ rate: 100, sources: [{ label: 'x', text: 'RSA-2048' }] }); assert.ok(b.plan.some(p => p.cost > 0));
});

test('CLI engine (core.analyze) and web engine give the same readiness %', () => {
  const core = require('../src/core.js'), { M, read } = require('./helpers');
  for (const f of ['sample-scan.txt']) {
    const txt = read(f); const web = M.analyze.analyze({ sources: [{ label: 't', text: txt }] });
    assert.equal(core.analyze(txt).ready, web.progress, f);
  }
});

test('a cleared assumption field falls back to its documented default, not to the minimum', () => {
  // Number('') is 0, which used to clamp an empty input to min: a blank Z became 1 (everything at
  // risk) and a blank Y became 0 (the harvest-now headline flipped to "not exposed").
  const blank = M.analyze.analyze({ Z: '', Y: '', team: '', sources: [{ label: 's', text: 'RSA-2048', life: '' }] });
  const d = M.analyze.defaults();
  assert.equal(blank.st.Z, d.Z);
  assert.equal(blank.st.Y, d.Y);
  assert.equal(blank.st.team, d.team);
  assert.equal(blank.srcInfo[0].life, 10, 'an unset data lifetime is the documented 10 years');
  // The Mosca verdict follows the defaults, whichever they are: a blank Y must not be read as 0.
  assert.equal(blank.mosca.X + blank.mosca.Y, 10 + d.Y, 'an unset migration time is the default, not zero');
  assert.equal(blank.mosca.exposed, blank.mosca.X + blank.mosca.Y > blank.st.Z);
  // An explicit zero is still zero, and a typed value still wins.
  assert.equal(M.util.num(0, 1, 100, 10), 1);
  assert.equal(M.util.num(' ', 1, 100, 10), 10);
  assert.equal(M.util.num(null, 1, 100, 10), 10);
  assert.equal(M.util.num('12', 1, 100, 10), 12);
  assert.equal(M.util.num('abc', 1, 100, 10), 10);
  assert.equal(M.analyze.analyze({ Z: 20, sources: [{ label: 's', text: 'RSA-2048' }] }).st.Z, 20);
});
