// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// SARIF export: the shape GitHub code scanning and other SARIF readers expect, and the honesty
// rule that a priority is labelled as this tool's assessment rather than a compliance finding.
const { M } = require('./helpers');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const SCAN = ['TLS_RSA_WITH_AES_128_CBC_SHA', 'ECDHE-RSA-AES256-GCM-SHA384', 'ML-KEM-768'].join('\n');
const a = M.analyze.analyze({ sources: [{ label: 'scan.txt', text: SCAN, life: 15 }] });
const sarif = JSON.parse(M.exporter.toSARIF(a, '2026-12-02'));

t('sarif: 2.1.0 envelope with the tool driver', () => {
  assert.strictEqual(sarif.version, '2.1.0');
  assert.strictEqual(sarif.runs.length, 1);
  assert.strictEqual(sarif.runs[0].tool.driver.name, 'Tahsin');
  assert.ok(sarif.runs[0].tool.driver.informationUri.startsWith('https://'));
  assert.strictEqual(sarif.runs[0].tool.driver.rules.length, 5, 'one rule per priority, including M');
});

t('sarif: one result per asset, each pointing at a declared rule', () => {
  const run = sarif.runs[0];
  assert.strictEqual(run.results.length, a.list.length);
  const ids = new Set(run.tool.driver.rules.map(r => r.id));
  for (const r of run.results) {
    assert.ok(ids.has(r.ruleId), 'undeclared rule ' + r.ruleId);
    assert.ok(['error', 'warning', 'note', 'none'].includes(r.level));
    assert.ok(r.message.text.length > 10);
    assert.strictEqual(r.locations[0].physicalLocation.region.startLine, 1);
  }
});

t('sarif: priority maps to the expected level', () => {
  const run = sarif.runs[0];
  const want = { P0: 'error', P1: 'warning', P2: 'note', P3: 'note', M: 'none' };
  for (const r of run.results) assert.strictEqual(r.level, want[r.properties.priority]);
});

t('sarif: says plainly it is not an audit', () => {
  assert.ok(/not an audit/i.test(sarif.runs[0].properties.note));
  assert.ok(!/compliant|certified/i.test(JSON.stringify(sarif)));
});

t('sarif: no undefined or NaN leaks into the file', () => {
  const s = JSON.stringify(sarif);
  assert.ok(!s.includes('undefined') && !s.includes('NaN'));
});

t('json report: matches the published schema on the required fields', () => {
  const fs = require('fs'), path = require('path');
  const schema = JSON.parse(fs.readFileSync(path.join(__dirname, '..', 'docs/schema/tahsin-report-1.0.schema.json'), 'utf8'));
  const rep = JSON.parse(M.exporter.toJSON(a, '2026-12-02'));
  for (const k of schema.required) assert.ok(k in rep, 'report is missing ' + k);
  for (const k of schema.properties.assets.items.required) assert.ok(k in rep.assets[0], 'asset is missing ' + k);
  assert.ok(['P0', 'P1', 'P2', 'P3', 'M'].includes(rep.assets[0].priority));
});

console.log(n + ' sarif tests passed');
