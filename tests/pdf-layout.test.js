// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const { M, read } = require('./helpers');
const a = M.analyze.analyze({ sources: [{ label: 'a', text: read('sample-cbom.json') }, { label: 'b', text: read('sample-scan.txt') }] });

// Regression: a single-word risk value ("مرتفع" / "High") wrapped inside its card and the
// last letter fell outside the border in the printed Arabic report.
test('risk value is a nowrap word class in the report and the exec summary', () => {
  const h = M.report.report(a, 'ar', '2026-01-01');
  assert.match(h, /<div class="card"><b class="w" style="color:#[0-9a-f]+">[^<]+<\/b><span>مستوى الخطر<\/span>/);
  const x = M.report.exec(a, 'ar', '2026-01-01');
  assert.match(x, /<div class="k"><b class="w"><span style="color:#[0-9a-f]+">[^<]+<\/span><\/b><span>مستوى الخطر<\/span>/);
});

test('print CSS keeps single-word card values on one line', () => {
  const css = read('style.css');
  assert.match(css, /\.card b\{[^}]*white-space:nowrap/);
  assert.match(css, /\.card b\.w\{font-size:1\.35rem\}/);
  assert.match(read('src/report.js'), /\.k b\{display:block;font-size:1\.2rem;white-space:nowrap/);
  const ui = read('ui.css');
  assert.match(ui, /\.kpi b\{[^}]*white-space:nowrap/);
  assert.match(ui, /\.kpi b\.w\{font-size:1\.5rem\}/);
});

// The results table is the longest section; the print rules must stay dense enough for
// 10+ findings per A4 page, and must keep names breaking at hyphens rather than overflowing.
test('print CSS keeps the findings table dense and bounded', () => {
  const css = read('style.css');
  const m = /\.res table\{table-layout:fixed;font-size:([\d.]+)pt\}/.exec(css);
  assert.ok(m && parseFloat(m[1]) <= 7.4, 'findings table print font stays at or below 7.4pt');
  assert.match(css, /\.res td\{font-size:7pt\}/);
  assert.match(css, /\.res th,\.res td\{padding:2px 3px/);
  assert.match(css, /\.res details\.whyx\{display:none\}/);
  assert.match(css, /\.res tr\{break-inside:avoid\}/);
});

test('the built page carries the same card rules as the sources', () => {
  const html = read('index.html');
  assert.ok(html.includes('.kpi b{display:block;font-family:var(--fh);font-size:1.9rem;line-height:1.2;white-space:nowrap'));
  assert.ok(html.includes('.kpi b.w{font-size:1.5rem}'));
});
