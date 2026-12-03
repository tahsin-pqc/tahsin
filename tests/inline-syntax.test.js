// Every inline script on every built page must parse. A single missing brace in a generator's
// template string produces a page that looks fine and does nothing: the browser drops the whole
// block at parse time, so the menu, the charts or the tool silently never start. This test catches
// that class of bug for every page, generated or hand-written, without a browser.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path'), vm = require('vm');
const root = path.join(__dirname, '..');
const pages = fs.readdirSync(root).filter(f => f.endsWith('.html') && f !== 'tpl-main.html').sort();

for (const f of pages) {
  test('inline scripts parse in ' + f, () => {
    const html = fs.readFileSync(path.join(root, f), 'utf8');
    const bodies = [];
    html.replace(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, body) => { bodies.push(body); return m; });
    assert.ok(bodies.length > 0, f + ' has no inline script');
    bodies.forEach((body, i) => {
      assert.doesNotThrow(() => new vm.Script(body, { filename: f + '#script' + i }),
        f + ': inline script ' + i + ' does not parse');
    });
  });
}
