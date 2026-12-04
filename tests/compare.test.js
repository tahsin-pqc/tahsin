// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Scan comparison tests (ported from tahsin-pro history.py diff_runs idea).
// Expected values hand-checked against the two scan texts below.
const { M } = require('./helpers');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };

const SCAN1 = ['TLS_RSA_WITH_AES_128_CBC_SHA', 'ECDHE-RSA-AES256-GCM-SHA384', 'TLSv1.0'].join('\n');
const SCAN2 = ['ECDHE-RSA-AES256-GCM-SHA384', 'ML-KEM-768', 'TLS_RSA_WITH_AES_256_CBC_SHA'].join('\n');
const exportOf = (text, life) => JSON.parse(M.exporter.toJSON(M.analyze.analyze({ sources: [{ label: 's', text, life }] }), '2026-12-01'));
const prev = exportOf(SCAN1, 15), curr = exportOf(SCAN2, 15);

t('compare identifies added, resolved and unchanged assets', () => {
  const d = M.compare.compare(prev, curr);
  const added = d.added.map(a => a.asset).sort();
  const resolved = d.resolved.map(a => a.asset).sort();
  assert.deepStrictEqual(added, ['ML-KEM-768', 'TLS_RSA_WITH_AES_256_CBC_SHA'].sort());
  assert.deepStrictEqual(resolved, ['TLS_RSA_WITH_AES_128_CBC_SHA', 'TLSv1.0'].sort());
  assert.strictEqual(d.changed.length, 0); // ECDHE-RSA-AES256-GCM-SHA384 is identical in both
});

t('new P1 assets raise an alert', () => {
  const d = M.compare.compare(prev, curr);
  // life 15 + Y 5 > Z 15: static-RSA suites are at-risk P1
  assert.deepStrictEqual(d.alerts.map(a => a.asset), ['TLS_RSA_WITH_AES_256_CBC_SHA']);
  assert.strictEqual(d.alerts[0].priority, 'P1');
});

t('unchanged scans produce an empty diff', () => {
  const d = M.compare.compare(prev, exportOf(SCAN1, 15));
  assert.strictEqual(d.added.length + d.resolved.length + d.changed.length + d.alerts.length, 0);
});

t('summary numbers come from both reports', () => {
  const d = M.compare.compare(prev, curr);
  assert.strictEqual(d.before.total, 3);
  assert.strictEqual(d.after.total, 3);
  assert.strictEqual(typeof d.before.atRisk, 'number');
  assert.ok(d.after.progress > d.before.progress); // ML-KEM-768 is PQC
});

t('priority changes between scans are caught, with an alert when it gets hot', () => {
  // Same suite, but the previous scan had a short data lifetime (P2) and the new one a long one (P1).
  const oldP = exportOf('TLS_RSA_WITH_AES_128_CBC_SHA', 2);
  const newP = exportOf('TLS_RSA_WITH_AES_128_CBC_SHA', 15);
  const d = M.compare.compare(oldP, newP);
  assert.strictEqual(d.added.length + d.resolved.length, 0);
  assert.strictEqual(d.changed.length, 1);
  assert.strictEqual(d.changed[0].from, 'P2');
  assert.strictEqual(d.changed[0].to, 'P1');
  assert.strictEqual(d.alerts.length, 1);
});

t('rejects files that are not exported reports', () => {
  assert.throws(() => M.compare.compare({ hello: 1 }, curr), /not-report-json/);
  assert.throws(() => M.compare.compare(prev, 'x'), /not-report-json/);
  assert.throws(() => M.compare.compare(null, null), /not-report-json/);
});

t('asset identity is per asset+source, and long hostile fields are bounded', () => {
  const prev2 = { summary: {}, assets: [{ asset: 'A'.repeat(500), source: 'S'.repeat(500), status: 'ok', priority: 'none', count: 1e12 }] };
  const curr2 = { summary: {}, assets: [{ asset: 'A'.repeat(500), source: 'S'.repeat(500), status: 'ok', priority: 'none', count: 1e12 }] };
  const d = M.compare.compare(prev2, curr2);
  assert.strictEqual(d.added.length + d.resolved.length + d.changed.length, 0); // same bounded key
  const prev3 = { summary: {}, assets: [{ asset: 'RSA', source: 'x', status: 'ok', priority: 'none', count: 1 }] };
  const curr3 = { summary: {}, assets: [{ asset: 'RSA', source: 'y', status: 'ok', priority: 'none', count: 1 }] };
  const d2 = M.compare.compare(prev3, curr3);
  assert.strictEqual(d2.added.length, 1);
  assert.strictEqual(d2.resolved.length, 1);
});

console.log(n + ' compare tests passed');
