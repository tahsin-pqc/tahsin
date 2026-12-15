// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Every inline script on every built page must parse. A single missing brace in a generator's
// template string produces a page that looks fine and does nothing: the browser drops the whole
// block at parse time, so the menu, the charts or the tool silently never start. This test catches
// that class of bug for every page, generated or hand-written, without a browser.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path'), vm = require('vm');
const root = path.join(__dirname, '..');
// A dot-prefixed name is not a published page: Jekyll skips dot-paths, and tests/dated-claims.test.js
// writes its render probes as .probe-*.html in this directory and deletes them when the render ends.
// Enumerating them here read a file another test process was removing (ENOENT, and a half-written
// page that failed to parse), so the enumeration skips them, exactly as the site does.
const pages = fs.readdirSync(root)
  .filter(f => f.endsWith('.html') && f !== 'tpl-main.html' && !f.startsWith('.'))
  .sort();

for (const f of pages) {
  test('inline scripts parse in ' + f, () => {
    const html = fs.readFileSync(path.join(root, f), 'utf8');
    const bodies = [];
    // A <script type="application/json"> block is data the page reads, not code: the language layer
    // keeps a page's keys in one (#kmap) so a page that builds its own blocks can name them. Parsing it
    // as a script would report the JSON's colon as a syntax error. Only JS-typed blocks are code.
    html.replace(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, attrs, body) => {
      if (attrs && /\btype\s*=\s*["'](?!text\/javascript|module|application\/javascript)/i.test(attrs)) return m;
      bodies.push(body); return m;
    });
    assert.ok(bodies.length > 0, f + ' has no inline script');
    bodies.forEach((body, i) => {
      assert.doesNotThrow(() => new vm.Script(body, { filename: f + '#script' + i }),
        f + ': inline script ' + i + ' does not parse');
    });
  });
}
