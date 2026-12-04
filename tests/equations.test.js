// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Equations module tests. Every expected value below was hand-checked against the cited source
// (see RELEASE_READINESS.md): Roetteler et al. 2017 Table 2, Grassl et al. 2016 Table 5,
// NIST CFP 4.A.5, FIPS 203/204/205 sec. 6/11, SP 800-57 Pt1 r5 Table 2, Mosca ePrint 2015/1075 sec. 1.
const { M } = require('./helpers');
const E = M.equations;
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };

t('mosca: X+Y>Z exposes, X+Y<=Z does not', () => {
  assert.strictEqual(E.mosca(15, 5, 15).exposed, true);   // 20 > 15
  assert.strictEqual(E.mosca(15, 5, 20).exposed, false);  // 20 = 20, not ">"
  assert.strictEqual(E.mosca(5, 5, 25).exposed, false);
  assert.strictEqual(E.mosca(15, 5, 15).sum, 20);
  assert.strictEqual(E.mosca(15, 5, 15).margin, -5);
  assert.ok(E.mosca(1, 1, 1).src.includes('2015/1075'));
});

t('Shor logical estimates match Roetteler 2017 Table 2', () => {
  const r = E.SHOR_LOGICAL.rows;
  assert.strictEqual(r['P-256'].qubits, 2330); assert.strictEqual(r['P-256'].toffoli, 1.26e11);
  assert.strictEqual(r['P-384'].qubits, 3484); assert.strictEqual(r['P-384'].toffoli, 4.52e11);
  assert.strictEqual(r['P-521'].qubits, 4719); assert.strictEqual(r['P-521'].toffoli, 1.14e12);
  assert.strictEqual(r['RSA-1024'].qubits, 2050); assert.strictEqual(r['RSA-1024'].toffoli, 5.81e11);
  assert.strictEqual(r['RSA-2048'].qubits, 4098); assert.strictEqual(r['RSA-2048'].toffoli, 5.20e12);
  assert.strictEqual(r['RSA-3072'].qubits, 6146); assert.strictEqual(r['RSA-3072'].toffoli, 1.86e13);
  assert.ok(r['RSA-2048'].interpolated && !r['P-256'].interpolated);
  assert.ok(E.SHOR_LOGICAL.src.includes('1706.06752'));
});

t('Shor physical estimates cite Gidney/Ekera with their assumptions', () => {
  const g25 = E.SHOR_PHYSICAL.find(x => x.id === 'gidney-2025');
  const ge19 = E.SHOR_PHYSICAL.find(x => x.id === 'gidney-ekera-2019');
  assert.ok(g25 && ge19);
  assert.strictEqual(ge19.physicalQubits, '20,000,000');
  assert.ok(String(g25.physicalQubits[1]).includes('1,000,000'));
  assert.ok(g25.src.includes('2505.15917') && ge19.src.includes('1905.09749'));
  assert.ok(g25.assumptions[1].includes('0.1%') && ge19.assumptions[1].includes('10^-3'));
});

t('Grover/AES estimates match Grassl 2016 Table 5', () => {
  const r = E.GROVER_AES.rows;
  assert.ok(Math.abs(r['AES-128'].tGates - 1.19 * 2 ** 86) < 1);
  assert.ok(Math.abs(r['AES-128'].depth - 1.16 * 2 ** 81) < 1);
  assert.strictEqual(r['AES-128'].qubits, 2953);
  assert.ok(Math.abs(r['AES-192'].tGates - 1.81 * 2 ** 118) < 1); // Table 5 value (body text typo says 2^114)
  assert.ok(Math.abs(r['AES-192'].depth - 1.33 * 2 ** 113) < 1);
  assert.strictEqual(r['AES-192'].qubits, 4449);
  assert.ok(Math.abs(r['AES-256'].tGates - 1.41 * 2 ** 151) < 1);
  assert.ok(Math.abs(r['AES-256'].depth - 1.57 * 2 ** 145) < 1);
  assert.strictEqual(r['AES-256'].qubits, 6681);
  assert.ok(E.GROVER_AES.src.includes('1512.04965'));
});

t('NIST categories match CFP section 4.A.5', () => {
  const r = E.NIST_CATEGORIES.rows;
  assert.ok(r[1][1].includes('128-bit block cipher'));
  assert.ok(r[2][1].includes('256-bit hash'));
  assert.ok(r[3][1].includes('192-bit block cipher'));
  assert.ok(r[4][1].includes('384-bit hash'));
  assert.ok(r[5][1].includes('256-bit block cipher'));
});

t('FIPS 203/204/205 parameter-set categories', () => {
  const cat = s => E.FIPS_SETS.find(x => x.set === s).cat;
  assert.strictEqual(cat('ML-KEM-512'), 1); assert.strictEqual(cat('ML-KEM-768'), 3); assert.strictEqual(cat('ML-KEM-1024'), 5);
  assert.strictEqual(cat('ML-DSA-44'), 2); assert.strictEqual(cat('ML-DSA-65'), 3); assert.strictEqual(cat('ML-DSA-87'), 5);
  assert.strictEqual(cat('SLH-DSA-128s/128f'), 1); assert.strictEqual(cat('SLH-DSA-192s/192f'), 3); assert.strictEqual(cat('SLH-DSA-256s/256f'), 5);
});

t('classical strength matches SP 800-57 Pt1 r5 Table 2', () => {
  assert.strictEqual(E.classicalStrength('RSA', 1024), 80);
  assert.strictEqual(E.classicalStrength('RSA', 2048), 112);
  assert.strictEqual(E.classicalStrength('RSA', 3072), 128);
  assert.strictEqual(E.classicalStrength('RSA', 7680), 192);
  assert.strictEqual(E.classicalStrength('RSA', 15360), 256);
  assert.strictEqual(E.classicalStrength('ECC', 256), 128);
  assert.strictEqual(E.classicalStrength('ECC', 384), 192);
  assert.strictEqual(E.classicalStrength('ECC', 521), 256);
  assert.strictEqual(E.classicalStrength('AES', 128), 128);
  assert.strictEqual(E.classicalStrength('2TDEA'), 80);
  assert.strictEqual(E.classicalStrength('3TDEA'), 112);
});

t('quantum strength: Shor zeroes public-key, Grover halves symmetric', () => {
  assert.strictEqual(E.quantumStrength('RSA', 2048), 0);
  assert.strictEqual(E.quantumStrength('ECC', 256), 0);
  assert.strictEqual(E.quantumStrength('AES', 128), 64);
  assert.strictEqual(E.quantumStrength('AES', 256), 128);
});

t('explain returns bilingual blocks with sources and indicator label', () => {
  const x = E.explain('RSA', 2048);
  assert.ok(x.indicator[1].includes('Internal planning indicator'));
  const shor = x.blocks.find(b => b.title[1].includes('Shor'));
  assert.ok(shor && shor.src.includes('1706.06752') && shor.inputs[1].includes('4098'));
  assert.ok(x.blocks.some(b => b.title[1].includes('Mosca')));
  const g = E.explain('AES', 256).blocks.find(b => b.title[1].includes('Grover'));
  assert.ok(g.formula[1].includes('256/2 = 128') && g.src.includes('1512.04965'));
});

console.log('equations.test.js: ' + n + ' tests passed');

t('report findings carry the explain-why block with real citations', () => {
  const a = M.analyze.analyze({ sources: [{ label: 's', text: 'RSA-2048\naes-256-gcm\nTLS_RSA_WITH_AES_128_CBC_SHA', life: 10 }] });
  for (const lang of ['ar', 'en']) {
    const h = M.report.report(a, lang, '2026-12-01');
    assert.ok(h.includes('1706.06752'), lang + ' Roetteler citation');
    assert.ok(h.includes('2015/1075'), lang + ' Mosca citation');
    assert.ok(h.includes('details class="whyx"'), lang + ' details block');
  }
  const en = M.report.report(a, 'en', '2026-12-01');
  assert.ok(/4,098 logical qubits|4098/.test(en), 'RSA-2048 row picked');
  assert.ok(en.includes('Key size not stated in the name'), 'suite key-size assumption labelled');
  // AES-256 is not weak/vulnerable, so no Grover block should be rendered for it.
  assert.ok(!en.includes('1512.04965'), 'no Grover block for an OK asset');
});
n++; console.log('ok explain-why wiring in report');
