// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Known-answer tests for the mathematics behind Tahsin's scores.
//
// Every expected value in this file was worked out from the cited source by hand, not read back from
// the implementation: the Shor rows are transcribed from Roetteler et al. 2017 Table 2, the classical
// strengths from NIST SP 800-57 Part 1 Rev. 5 Table 2, the Grover rows from Grassl et al. 2016
// Table 5, and the priority cases from the decision table written in docs/math-derivations.md. A
// change that breaks a formula has to break one of these tests; a test that only restates the code
// would not.
const { test } = require('node:test'), assert = require('node:assert'), fs = require('node:fs'), path = require('node:path');
const { M } = require('./helpers');
const E = M.equations;
const A = M.analyze;
const run = (text, opts) => {
  opts = opts || {};
  const src = { label: 's', text: text, life: opts.life != null ? opts.life : 10 };
  if (opts.sens) src.sens = opts.sens;
  if (opts.impact) src.impact = opts.impact;
  const st = { Y: 5, Z: 15, now: 2026, over: opts.over || {}, sources: [src] };
  return A.analyze(st);
};
const one = (text, opts) => run(text, opts).list[0];

// ---- 1. Mosca ---------------------------------------------------------------------------------

test('Mosca: the inequality is strict, and x = 0 (real-time data) is a valid input', () => {
  assert.equal(E.mosca(15, 5, 20).exposed, false, '20 against Z=20 is not exposed');
  assert.equal(E.mosca(15, 5, 19).exposed, true, '20 against Z=19 is exposed');
  assert.equal(E.mosca(0, 5, 5).exposed, false, 'the paper allows x = 0 for real-time security');
  assert.equal(E.mosca(10, 5, 15).margin, 0);
  assert.equal(E.mosca(15, 5, 15).margin, -5);
  assert.match(E.MOSCA_SRC, /2015\/1075/);
});

test('Mosca X reads the per-asset lifetime, so the headline and the P1/P2 order agree', () => {
  // The data set says 10 years; the user entered 40 for this asset. 40 + 5 > 15, so the row is P1.
  // The headline must read 40 as well, or the page says "not exposed" beside a P1 row.
  const a = A.analyze({ Y: 5, Z: 15, sources: [{ label: 's', text: 'ECDH-P256', life: 10 }], over: { 'ecdh-p256': { cl: 40 } } });
  assert.equal(a.list[0].pr, 'P1');
  assert.equal(a.mosca.X, 40);
  assert.equal(a.mosca.exposed, true);
  assert.equal(a.counts.atRisk, 1);
  for (const s of a.mosca.scenarios) assert.equal(s.exposed, 1, 'exposed count at Z=' + s.Z);
});

test('Mosca: the default lifetime is used when the user set none, and the boundary is exact', () => {
  const at = A.analyze({ Y: 5, Z: 15, sources: [{ label: 's', text: 'ECDH-P256', life: 10 }] });
  assert.equal(at.mosca.X, 10);
  assert.equal(at.mosca.exposed, false, '10 + 5 = 15 is not > 15');
  assert.equal(at.list[0].pr, 'P2');
  const over = A.analyze({ Y: 5, Z: 15, sources: [{ label: 's', text: 'ECDH-P256', life: 11 }] });
  assert.equal(over.mosca.exposed, true);
  assert.equal(over.list[0].pr, 'P1');
});

// ---- 2. Shor ----------------------------------------------------------------------------------

// Transcribed from Roetteler et al., ASIACRYPT 2017, Table 2 (PDF, 2026-12-19).
const SHOR_TABLE = [
  ['RSA-512', 512, 1026, 6.41e10], ['RSA-1024', 1024, 2050, 5.81e11], ['RSA-2048', 2048, 4098, 5.20e12],
  ['RSA-3072', 3072, 6146, 1.86e13], ['RSA-7680', 7680, 15362, 3.30e14], ['RSA-15360', 15360, 30722, 2.87e15],
  ['P-110', 110, 1014, 9.44e9], ['P-160', 160, 1466, 2.97e10], ['P-192', 192, 1754, 5.30e10],
  ['P-224', 224, 2042, 8.43e10], ['P-256', 256, 2330, 1.26e11], ['P-384', 384, 3484, 4.52e11],
  ['P-521', 521, 4719, 1.14e12]
];

test('the Shor table is the paper\'s Table 2, row for row', () => {
  for (const [key, bits, qubits, toffoli] of SHOR_TABLE) {
    const r = E.SHOR_LOGICAL.rows[key];
    assert.ok(r, key + ' is missing from the table');
    assert.equal(r.qubits, qubits, key + ' qubits');
    assert.ok(Math.abs(r.toffoli / toffoli - 1) < 0.005, key + ' Toffoli gates');
    assert.equal(!!r.interpolated, key.startsWith('RSA'), key + ' interpolation flag');
    assert.ok(bits > 0);
  }
});

test('the closed forms reproduce every row of Table 2', () => {
  for (const [key, bits, qubits] of SHOR_TABLE) {
    const f = key.startsWith('RSA') ? 2 * bits + 2 : 9 * bits + 2 * Math.ceil(Math.log2(bits)) + 10;
    assert.equal(f, qubits, key);
  }
});

test('a tabulated key size gets its own row; an unlisted size is a stated bound', () => {
  const p224 = E.explain('ECC', 224).blocks[0].inputs[1];
  assert.match(p224, /P-224 row/, 'a 224-bit curve must use the P-224 row, not the P-256 one');
  assert.match(p224, /2042/);
  const rsa4096 = E.explain('RSA', 4096).blocks[0].inputs[1];
  assert.match(rsa4096, /RSA-3072 row/);
  assert.match(rsa4096, /lower bound/, 'a larger key costs at least as much as the row below it');
  const rsa1024 = E.explain('RSA', 1024).blocks[0].inputs[1];
  assert.match(rsa1024, /RSA-1024 row/);
});

test('the physical estimates are the published ones, with their assumptions', () => {
  const g19 = E.SHOR_PHYSICAL.find(x => x.id === 'gidney-ekera-2019');
  const g25 = E.SHOR_PHYSICAL.find(x => x.id === 'gidney-2025');
  assert.equal(g19.physicalQubits, '20,000,000');
  assert.equal(g19.time[1], '8 hours');
  assert.equal(g25.physicalQubits[1], '< 1,000,000');
  assert.equal(g25.time[1], '< 1 week');
  assert.match(g19.src, /1905\.09749/);
  assert.match(g25.src, /2505\.15917/);
});

// ---- 3. Grover --------------------------------------------------------------------------------

test('the Grover table is Grassl et al. Table 5', () => {
  const r = E.GROVER_AES.rows;
  assert.ok(Math.abs(r['AES-128'].tGates / (1.19 * 2 ** 86) - 1) < 1e-9);
  assert.ok(Math.abs(r['AES-192'].tGates / (1.81 * 2 ** 118) - 1) < 1e-9);
  assert.ok(Math.abs(r['AES-256'].tGates / (1.41 * 2 ** 151) - 1) < 1e-9);
  assert.deepEqual([r['AES-128'].qubits, r['AES-192'].qubits, r['AES-256'].qubits], [2953, 4449, 6681]);
  assert.ok(Math.abs(r['AES-256'].depth / (1.57 * 2 ** 145) - 1) < 1e-9);
});

// ---- 4. Security strength ---------------------------------------------------------------------

test('classical strength follows SP 800-57 Table 2 and brackets the sizes it does not list', () => {
  for (const [bits, s] of [[1024, 80], [2048, 112], [3072, 128], [7680, 192], [15360, 256]]) {
    const r = E.rsaStrength(bits);
    assert.equal(r.bits, s, 'RSA-' + bits);
    assert.equal(r.basis, 'table');
    assert.equal(E.classicalStrength('RSA', bits), s);
  }
  const mid = E.rsaStrength(4096);
  assert.equal(mid.basis, 'between-rows');
  assert.equal(mid.low, 128); assert.equal(mid.high, 192);
  assert.equal(mid.bits, 128, 'the conservative end is printed');
  assert.equal(E.rsaStrength(512).basis, 'at-most');
  assert.equal(E.rsaStrength(20000).basis, 'at-least');
  // ECC ranges are the table's own, not interpolated
  assert.equal(E.classicalStrength('ECC', 223), 80);
  assert.equal(E.classicalStrength('ECC', 224), 112);
  assert.equal(E.classicalStrength('ECC', 255), 112);
  assert.equal(E.classicalStrength('ECC', 256), 128);
  assert.equal(E.classicalStrength('ECC', 384), 192);
  assert.equal(E.classicalStrength('ECC', 512), 256);
});

test('classical strength never decreases as the key grows', () => {
  let prev = -1;
  for (let n = 256; n <= 20000; n += 64) {
    const r = E.rsaStrength(n);
    assert.ok(r.bits >= prev, 'RSA-' + n + ' is weaker than the size below it');
    prev = r.bits;
  }
});

test('quantum-effective strength is per primitive, and never invents a number', () => {
  assert.equal(E.quantumStrength('RSA', 2048), 0);
  assert.equal(E.quantumStrength('ECC', 256), 0);
  assert.equal(E.quantumStrength('ED25519', 255), 0);
  assert.equal(E.quantumStrength('AES', 128), 64);
  assert.equal(E.quantumStrength('AES', 256), 128);
  assert.equal(E.quantumStrength('3TDEA', 168), 56, '3TDEA has 112 bits of classical strength, not a 168-bit margin');
  assert.equal(E.quantumStrength('2TDEA', 112), 40);
  assert.equal(E.quantumStrength('SHA-256', 256), 85, 'collision resistance is about n/3');
  assert.equal(E.quantumStrength('FOO', 128), 0, 'an unknown primitive gets no claim');
});

// ---- 5. The priority function -----------------------------------------------------------------

test('the priority decision table, case by case', () => {
  const cases = [
    // broken today: the rule decides, and nothing else moves it
    ['MD5', {}, 'P0'],
    ['RSA-1024', {}, 'P0'],
    ['TLSv1.0', {}, 'P0'],
    ['SHA1', {}, 'P1'],                 // deprecated, use unknown
    ['3DES', {}, 'P1'],
    ['HMAC-SHA1', {}, 'P3'],            // a MAC, not a signature: not broken by SHA-1 collisions
    // quantum-vulnerable: Mosca decides P1 against P2
    ['ECDH-P256', {}, 'P2'],            // 10 + 5 = 15 is not > 15
    ['ECDH-P256', { life: 11 }, 'P1'],
    ['ECDH-P256', { over: { 'ecdh-p256': { cl: 40 } } }, 'P1'],
    // signatures: P3 unless long-lived or critical trust infrastructure
    ['ECDSA-P256', {}, 'P3'],
    ['ECDSA-P256', { over: { 'ecdsa-p256': { tl: 20 } } }, 'P2'],
    ['Root CA code-signing certificate ECDSA-P256', {}, 'P2'],
    // modifiers, in the documented order
    ['ECDH-P256', { life: 20, sens: 'low' }, 'P2'],
    ['ECDH-P256', { impact: 'high' }, 'P1'],
    ['ECDH-P256', { over: { 'ecdh-p256': { ce: 'hardware' } } }, 'P1'],
    ['ECDH-P256', { over: { 'ecdh-p256': { cl: 40, ce: 'config' } } }, 'P2'],
    ['RSA-2048', { impact: 'high', over: { 'rsa-2048': { ce: 'hardware' } } }, 'P1']
  ];
  for (const [text, opts, want] of cases) {
    const g = one(text, opts);
    assert.equal(g.pr, want, text + ' ' + JSON.stringify(opts) + ' should be ' + want + ', got ' + g.pr);
  }
});

test('no broken-today asset is ranked below a quantum-vulnerable one, except the documented MACs', () => {
  const weak = ['MD5', 'DES', 'RC4', 'TLSv1.0', 'RSA-1024', 'SHA1', '3DES', 'SHA1withRSA'];
  const vuln = ['ECDH-P256', 'RSA-2048', 'ECDSA-P256', 'DHE-2048', 'Ed25519'];
  const rank = { P0: 0, P1: 1, P2: 2, P3: 3 };
  const worstVuln = Math.max(...vuln.map(t => rank[one(t).pr]));
  for (const t of weak) {
    const g = one(t);
    assert.ok(rank[g.pr] <= worstVuln, t + ' is ranked ' + g.pr + ', below a quantum-vulnerable asset');
  }
  for (const mac of ['HMAC-MD5', 'HMAC-SHA1']) {
    const g = one(mac);
    assert.equal(g.status, 'weak');
    assert.equal(g.pr, 'P3', mac + ' is a MAC: documented as not broken by the collision attacks');
  }
});

test('only a rule can produce P0: no modifier lifts a quantum-vulnerable asset there', () => {
  for (const over of [{ ce: 'hardware' }, { ce: 'vendor' }, { cl: 100 }]) {
    for (const impact of ['low', 'medium', 'high']) {
      const g = one('ECDH-P256', { impact, over: { 'ecdh-p256': over } });
      assert.notEqual(g.pr, 'P0', JSON.stringify({ over, impact }));
    }
  }
});

test('an RSA size below the table is an upper bound, not a figure', () => {
  const r = E.rsaStrength(512);
  assert.equal(r.basis, 'at-most');
  assert.equal(r.bits, 0, 'the numeric field carries the weaker bound');
  assert.equal(r.high, 80);
  assert.equal(E.classicalStrength('RSA', 512), 0);
});

// ---- 6. Crypto agility ------------------------------------------------------------------------

test('the agility score is monotone in every answer and cannot be moved by an asset', () => {
  const ids = M.agility.QUESTIONS.map(q => q.id);
  const all = v => Object.fromEntries(ids.map(id => [id, v]));
  assert.equal(M.agility.assess(all('yes')).score, 100);
  assert.equal(M.agility.assess(all('no')).score, 0);
  assert.equal(M.agility.assess(all('partial')).score, 50);
  const base = M.agility.assess(all('partial')).score;
  for (const id of ids) {
    const up = Object.assign(all('partial'), { [id]: 'yes' });
    const down = Object.assign(all('partial'), { [id]: 'no' });
    assert.ok(M.agility.assess(up).score >= base, id + ' lowered the score when answered yes');
    assert.ok(M.agility.assess(down).score <= base, id + ' raised the score when answered no');
  }
  // the score reads answers only: the same answers give the same score whatever the inventory is
  const before = M.agility.assess(all('partial')).score;
  run('RSA-2048\nML-KEM-768\nMD5');
  assert.equal(M.agility.assess(all('partial')).score, before);
});

// ---- 7. Readiness -----------------------------------------------------------------------------

test('readiness is migrated / need a post-quantum migration', () => {
  assert.equal(run('RSA-2048').progress, 0);
  assert.equal(run('ML-KEM-768').progress, 100);
  assert.equal(run('RSA-2048\nML-KEM-768').progress, 50);
  assert.equal(run('AES-256-GCM\nSHA-256\nTLSv1.3').progress, null, 'classical-only assets need no PQC migration');
  // a hybrid is in the denominator, not the numerator
  assert.equal(run('RSA-2048\nML-KEM-768\nX25519MLKEM768').progress, 33);
});

test('classical-only breakage does not move the readiness percentage', () => {
  // Replacing HMAC-SHA1 with HMAC-SHA256 is not a PQC migration, and deleting a classical finding from
  // the inventory must not raise the quantum number.
  const base = run('RSA-2048\nML-KEM-768');
  assert.equal(base.progress, 50);
  for (const extra of ['MD5', 'HMAC-SHA1', '3DES', 'TLSv1.0']) {
    const withIt = run('RSA-2048\nML-KEM-768\n' + extra);
    assert.equal(withIt.progress, 50, extra + ' moved the readiness percentage');
    assert.equal(withIt.counts.classicalOnly, 1, extra + ' is not counted as classical-only');
  }
});

test('readiness falls when a quantum-vulnerable asset is added and rises when one is migrated', () => {
  const a = run('ML-KEM-768');
  const b = run('ML-KEM-768\nRSA-2048');
  const c = run('ML-KEM-768\nRSA-2048\nECDH-P256');
  assert.ok(b.progress < a.progress);
  assert.ok(c.progress < b.progress);
  const d = run('ML-KEM-768\nML-KEM-1024\nRSA-2048');
  assert.ok(d.progress > b.progress);
});

// ---- 8. Readiness map -------------------------------------------------------------------------

test('every asset has exactly one readiness class, and the classes sum to the total', () => {
  const STATUS = ['vulnerable', 'weak', 'review', 'ok', 'pqc', 'hybrid'];
  const a = run('RSA-2048,/a\nMD5,/b\nML-KEM-768,/c\nAES-256-GCM,/d\nFOO,/e\nX25519MLKEM768,/f');
  for (const g of a.list) assert.ok(STATUS.includes(g.status), g.text + ' has class ' + g.status);
  const sum = STATUS.reduce((n, s) => n + a.list.filter(g => g.status === s).length, 0);
  assert.equal(sum, a.list.length, 'the classes do not cover every row exactly once');
  // and the same row count is what the map draws
  assert.equal(a.counts.total, a.list.length);
});

// ---- 9. Confidence ----------------------------------------------------------------------------

test('the data-set default lifetime caps confidence at medium, and an entered one does not', () => {
  const doc = fs.readFileSync(path.join(__dirname, 'corpus', 'cbom', 'qtonic-nginx.json'), 'utf8');
  const go = over => A.analyze({ sources: [{ label: 'q', text: doc }], over: over || {} });
  const kex = go().list.find(g => /X25519/.test(g.text));
  assert.equal(kex.pr, 'P2');
  assert.equal(kex.confidence.code, 'default-lifetime');
  assert.equal(kex.confidence.level, 'medium');
  assert.match(kex.confidence.basis[4], /data set default/);
  const entered = go({ [A.assetKey(kex.text)]: { cl: 40 } }).list.find(g => /X25519/.test(g.text));
  assert.notEqual(entered.confidence.code, 'default-lifetime');
  assert.match(entered.confidence.basis[4], /value you entered/);
  // a signature row's rank does not use a lifetime, so it keeps its level
  const sig = go().list.find(g => g.role === 'sig');
  assert.ok(sig);
  assert.equal(sig.confidence.basis[4], 'the rank does not depend on a lifetime');
});

// ---- 10. Comparing two scans ------------------------------------------------------------------

test('a comparison across two readiness formulas does not report a progress delta', () => {
  const mk = pf => JSON.parse(JSON.stringify({ assets: [], summary: {}, progress_percent: 7, progress_formula: pf }));
  const same = M.compare.compare(mk(2), mk(2));
  assert.equal(same.before.progress, 7);
  assert.equal(same.after.progress, 7);
  const across = M.compare.compare({ assets: [], summary: {}, progress_percent: 7 }, mk(2));
  assert.equal(across.before.progress, null, 'an old-formula percentage is not comparable with a new one');
  assert.equal(across.after.progress, null);
  assert.equal(across.progressComparable, false);
  assert.equal(same.progressComparable, true);
});

test('a stored scan row records its readiness formula, and an older row is kept but marked', () => {
  const a = run('RSA-2048\nML-KEM-768');
  const fresh = M.history.entry(a, '2026-12-19');
  assert.equal(fresh.pf, 2);
  const store = { v: JSON.stringify([fresh, { t: '2026-12-18', total: 2, migrated: 1, need: 14, progress: 7 }]), getItem() { return this.v; }, setItem(k, v) { this.v = v; } };
  const rows = M.history.load(store);
  const old = rows.find(r => r.t === '2026-12-18'), now = rows.find(r => r.t === '2026-12-19');
  assert.equal(old.pf, null, 'a row written before the change must not claim the new formula');
  assert.equal(now.pf, 2);
  assert.equal(old.need, 14, 'the old row keeps the number it was written with');
  assert.equal(now.need, 2);
});
