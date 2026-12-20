// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Issue #37: on a phone a table row stacks and each cell shows its label from the data-l attributes. A label
// that holds both languages at once ("Asset / الأصل") cannot follow the language switch, so the cells that
// know both languages now carry data-l-ar and data-l-en and the stylesheet picks the page's own.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');
const BILINGUAL = /data-l="[^"]*\s\/\s[^"]*"/g;

test('a11y: no generated page carries a bilingual data-l label', () => {
  const bad = [];
  for (const p of fs.readdirSync(root).filter(f => f.endsWith('.html'))) {
    const m = read(p).match(BILINGUAL);
    if (m) bad.push(p + ': ' + m.length + ', first ' + m[0]);
  }
  assert.deepEqual(bad, [], 'a label holding both languages cannot follow the switch');
});

test('a11y: the tables that hold both languages carry both attributes', () => {
  const d = read('dashboard.html'), q = read('quantum.html');
  const both = s => (s.match(/data-l-ar="[^"]+" data-l-en="[^"]+"/g) || []).length;
  assert.ok(both(d) >= 2000, 'every cell of the rank table carries both labels, found ' + both(d));
  assert.equal(both(q), 5, 'the recorded-runs table: five columns');
  assert.ok(!/data-l-(ar|en)=""/.test(d + q), 'no empty label');
  // The visible header is still one language per cell, the way it was: only the stacked label changed.
  assert.match(d, /<thead><tr><th><span class="ar" data-i18n="[^"]+">الأصل<\/span>/);
  assert.match(q, /<thead><tr><th><span class="ar" data-i18n="[^"]+">التاريخ<\/span>/);
  assert.ok(!/<th>[^<]*\s\/\s[^<]*<\/th>/.test(d + q), 'no header cell holds two languages');
});

test('a11y: the stylesheet switches the stacked label with the page language and keeps data-l working', () => {
  for (const f of ['design.css', 'style.css']) {
    const css = read(f);
    assert.match(css, /body\[data-lang=en\] table\.rt td\[data-l-en\]:before\{content:attr\(data-l-en\)\}/, f + ': English');
    assert.match(css, /body\[data-lang=ar\] table\.rt td\[data-l-ar\]:before\{content:attr\(data-l-ar\)\}/, f + ': Arabic');
    assert.match(css, /table\.rt td:before\{content:attr\(data-l\)/, f + ': the plain data-l rule stays, for the cells that already carry one language');
  }
  const ui = read('ui.css');
  assert.match(ui, /body\[data-lang=en\] table\.at td\[data-l-en\]:before\{content:attr\(data-l-en\)\}/, 'ui.css table.at: English');
  assert.match(ui, /body\[data-lang=ar\] table\.at td\[data-l-ar\]:before\{content:attr\(data-l-ar\)\}/, 'ui.css table.at: Arabic');
});

test('a11y: the sources hold the labels as pairs, not as one bilingual string', () => {
  for (const f of ['dashboard-page.js', 'gen-pages.js']) {
    assert.ok(!BILINGUAL.test(read(f)), f + ' holds no bilingual data-l');
  }
});
