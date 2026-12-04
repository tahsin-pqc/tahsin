// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The ES module a developer imports (tahsin.mjs), and the examples shown on developers.html.
// The examples are real files in examples/dev/ and are executed here, so the page cannot
// drift into decorative snippets that do not run.
const test = require('node:test'), assert = require('node:assert/strict');
const fs = require('fs'), cp = require('child_process'), path = require('path');

const ROOT = path.join(__dirname, '..');
const EX = ['examples/dev/analyze.mjs', 'examples/dev/json.mjs'];

test('tahsin.mjs loads as an ES module and exposes the analysis core', async () => {
  const m = await import('../tahsin.mjs');
  for (const k of ['analyze', 'defaults', 'reportHtml', 'toJSON', 'version', 'engineVersion'])
    assert.equal(typeof m[k] !== 'undefined', true, 'missing export ' + k);
  assert.match(m.version, /^\d+\.\d+\.\d+$/);
  const r = m.analyze({ sources: [{ label: 'cbom', text: fs.readFileSync(path.join(ROOT, 'sample-cbom.json'), 'utf8'), life: 15 }] });
  assert.ok(r.list.length > 0, 'no assets parsed');
  assert.ok(r.counts.P0 >= 1, 'sample should contain P0 items');
  assert.ok(r.ready >= 0 && r.ready <= 100);
  assert.equal(typeof r.level, 'string');
  const html = m.reportHtml(r, 'en', '2026-12-01');
  assert.match(html, /^<article class="rep"/); assert.match(html, /Readiness Report/);
  const j = JSON.parse(m.toJSON(r, '2026-12-01'));
  assert.ok(Array.isArray(j.assets));
});

test('tahsin.mjs is the generated file, not hand-edited', () => {
  const s = fs.readFileSync(path.join(ROOT, 'tahsin.mjs'), 'utf8');
  assert.match(s.split('\n')[0], /tahsin\.mjs - Tahsin analysis core as an ES module/);
  assert.match(s, /export const analyze = settings =>/);
  assert.ok(s.length > 100000, 'module looks truncated');
});

for (const rel of EX) {
  test('example runs: ' + rel, () => {
    const out = cp.execFileSync('node', [rel], { cwd: ROOT, encoding: 'utf8' });
    assert.ok(out.trim().length > 0, 'example printed nothing');
    if (/analyze\.mjs$/.test(rel)) {
      assert.match(out, /readiness \d+% \(\w+\)/);
      assert.match(out, /assets \d+ at risk \d+/);
    } else {
      assert.match(out, /wrote results\.json \d+ bytes/);
      assert.match(out, /progress \d+% risk \w+ assets \d+/);
      const p = path.join(ROOT, 'results.json');
      if (fs.existsSync(p)) { const j = JSON.parse(fs.readFileSync(p, 'utf8')); assert.ok(Array.isArray(j.assets)); fs.unlinkSync(p); }
    }
  });
}
