// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The dashboard must not be a second source of truth. Every number it shows comes from board.js,
// which runs the same src/ modules the tool runs; this test re-runs that engine and fails when the
// page and the engine drift, and fails when the page stops being a pure function of engine output.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), crypto = require('crypto'), { spawnSync } = require('child_process');
const root = path.join(__dirname, '..');
const { i18nFragment } = require('../i18n-lib.js');
const { boards } = require(path.join(root, 'board.js'));
const DASH = require(path.join(root, 'dashboard-page.js'));
const html = fs.readFileSync(path.join(root, 'dashboard.html'), 'utf8');

test('the page body is exactly what the engine output renders to', () => {
  assert.ok(html.includes(i18nFragment(DASH.bodyHtml(boards()), { write: false })), 'dashboard.html body does not match bodyHtml(boards())');
});

test('the page script is exactly what the engine output renders to', () => {
  assert.ok(html.includes(DASH.pageScript(boards())), 'dashboard.html script does not match pageScript(boards())');
});

test('both samples are present, the small one first and selected by default', () => {
  const b = boards();
  assert.strictEqual(b.length, 2);
  assert.strictEqual(b[0].key, 'small');
  assert.strictEqual(b[1].key, 'bank');
  assert.ok(html.includes('class="smp on" data-key="small"'), 'the small sample is not the default');
});

// The landing page shows a sample readiness ring and a Mosca line. They are the small board's own
// numbers, so they must move with the engine like every other figure.
test('the landing page preview shows the small sample\'s own numbers', () => {
  const b = boards()[0];
  const home = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
  const ring = home.match(/<div class="ring" style="--p:(\d+)"><span>(\d+)%<\/span>/);
  assert.ok(ring, 'the landing page has no readiness ring');
  assert.strictEqual(+ring[1], b.progress, 'the ring width is not the sample readiness');
  assert.strictEqual(+ring[2], b.progress, 'the ring number is not the sample readiness');
  // The line is spelled out now ("X years the data must stay secret + Y years to migrate > Z ..."), so
  // the check anchors on the numbers inside the preview block rather than on the bare formula it used to be.
  const preview = home.slice(home.indexOf('class="pv"'));
  const line = preview.match(/\(<span[^>]*>(\d+) \+ (\d+) = (\d+) &gt; (\d+)<\/span>\)/);
  assert.ok(line, 'the landing page has no Mosca line');
  assert.deepStrictEqual(line.slice(1).map(Number), [b.mosca.X, b.mosca.Y, b.mosca.X + b.mosca.Y, b.mosca.Z],
    'the Mosca line on the landing page is not the sample\'s own arithmetic');
});

test('the generated bank sample is byte-for-byte reproducible', () => {
  const r = spawnSync(process.execPath, ['scripts/make-sample-bank.js', '--check'], { cwd: root, encoding: 'utf8' });
  assert.strictEqual(r.status, 0, 'scripts/make-sample-bank.js --check failed: ' + (r.stderr || r.stdout));
});

test('the bank sample still holds the few hundred assets it was built to hold', () => {
  const bank = boards()[1];
  assert.strictEqual(bank.counts.total, 312);
  assert.ok(bank.families.length >= 8, 'the bank sample should exercise most algorithm families');
});

test('the asset table lists every engine row and nothing else', () => {
  const b = boards();
  const rows = (html.match(/<tr data-p=/g) || []).length;
  assert.strictEqual(rows, b[0].rows.length + b[1].rows.length);
  for (const board of b) {
    // The asset cell may carry extra attributes (the narrow-screen fix adds data-l), so match the
    // cell by its dir and text rather than by an exact attribute list.
    for (const r of board.rows) {
      const text = r.t.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      assert.ok(new RegExp('<td[^>]*dir="ltr"[^>]*>' + text + '</td>').test(html), 'missing row ' + r.t);
    }
  }
});

test('changing the engine output changes the page: no figure is typed into the template', () => {
  const b = boards();
  const before = DASH.bodyHtml(b);
  b[0].counts.P0 += 7; b[0].counts.total += 7; b[0].days += 1; b[0].progress = 41;
  const after = DASH.bodyHtml(b);
  assert.notStrictEqual(before, after, 'bodyHtml ignored a change in engine output');
  assert.ok(after.includes('41%'), 'the readiness figure did not follow the engine');
  assert.ok(!before.includes('41%'), 'the readiness figure was already in the page before the change');
});

test('the inlined ECharts file is the vendored one, and its hash is in script-src', () => {
  const lib = fs.readFileSync(path.join(root, 'vendor/echarts/echarts.min.js'));
  const sha = crypto.createHash('sha256').update(lib).digest('base64');
  assert.ok(html.includes('sha256-' + sha), 'the vendored ECharts hash is not pinned in script-src');
  assert.ok(html.includes(lib.toString('utf8').slice(0, 400)), 'the vendored ECharts file is not the one inlined');
});

test('the page never fetches: no chart, table or sample loads data at runtime', () => {
  assert.ok(/connect-src 'self'(;|$)/.test(html), 'the dashboard CSP must allow only its own language files');
  assert.ok(!/fetch\(|XMLHttpRequest|import\(/.test(DASH.pageScript(boards())), 'the dashboard script must not load anything');
});
