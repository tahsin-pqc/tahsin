// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M, read } = require('./helpers');
const a = M.analyze.analyze({ juris: ['SA', 'EG'], sources: [{ label: 'a', text: read('sample-cbom.json') }, { label: 'b', text: read('sample-scan.txt') }] });
test('reports render in both languages with matching direction', () => {
  assert.ok(M.report.report(a, 'ar', '2026-01-01').includes('dir="rtl"')); assert.ok(M.report.report(a, 'en', '2026-01-01').includes('dir="ltr"'));
});
test('report states verification status and limits', () => {
  const h = M.report.report(a, 'en', '2026-01-01'); assert.ok(/Unverified/i.test(h)); assert.ok(/not an audit/i.test(h));
});
test('every regulation item has a status and the unverified ones say so', () => {
  for (const r of M.regs.REG) { assert.ok(['verified', 'partial', 'unverified'].includes(r.st), r.id); assert.ok(r.meta, r.id); }
  assert.deepEqual(M.regs.REG.filter(r => r.st === 'verified').map(r => r.id).sort(), ['EG', 'KW', 'SA']); // EG upgraded 2026-12-01 after reading the full official EG-FinCSF v2.0 PDF (clauses 1.6.5.d, 4.2.5.i, 4.2.6.f)
});
test('solutions only include guides relevant to findings', () => {
  const clean = M.analyze.analyze({ sources: [{ label: 'x', text: 'ML-KEM-768' }] }); assert.equal(M.solutions.relevant(clean).length, 0);
  assert.ok(M.solutions.relevant(a).length > 0);
  for (const g of M.solutions.GUIDES) assert.ok(g.sources.length > 0 && g.caveat, g.id);
});
test('every issue code has Arabic and English text', () => {
  for (const c of Object.keys(M.report.ISSUE)) { assert.ok(M.report.issueText(c, 'ar')); assert.ok(M.report.issueText(c, 'en')); }
});
test('number pairs keep their order in Arabic: the migrated / need pair is isolated left-to-right', () => {
  const ar = M.report.report(a, 'ar', '2026-01-01');
  assert.ok(/<bdi dir="ltr">\d+ \/ \d+<\/bdi>/.test(ar), 'migrated / need pair is not wrapped');
  assert.ok(!/<b>\d+ \/ \d+<\/b>/.test(ar) && !/<td>\d+ \/ \d+<\/td>/.test(ar), 'a bare number pair remains');
});
