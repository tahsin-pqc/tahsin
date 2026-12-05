// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Every external script a published page loads is named in its own script-src by the sha384 of that
// file, and nothing wider sits beside it. A page that adds a script without a pin, or that keeps 'self'
// next to its pins, fails here: the first ships a page the browser refuses to run, the second ships a
// policy that allows any same-origin file that ever lands in the tree.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path'), crypto = require('crypto');
const ROOT = path.join(__dirname, '..');
const pages = fs.readdirSync(ROOT).filter(f => f.endsWith('.html') && f !== 'tpl-main.html').sort();
const sri = f => 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(path.join(ROOT, f))).digest('base64');

test('every external script on every page is pinned by its own bytes and nothing wider is allowed', () => {
  const offenders = [];
  for (const page of pages) {
    const html = fs.readFileSync(path.join(ROOT, page), 'utf8');
    const tags = html.match(/<script[^>]*\ssrc="[^"]+"[^>]*>/g) || [];
    if (!tags.length) continue;
    const csp = /Content-Security-Policy" content="([^"]*)"/.exec(html);
    if (!csp) { offenders.push(page + ': no CSP'); continue; }
    const list = (/script-src ([^;]*)/.exec(csp[1]) || ['', ''])[1].trim().split(/\s+/).filter(Boolean);
    const bare = list.map(x => x.replace(/^'|'$/g, ''));
    for (const tag of tags) {
      const src = /src="([^"]+)"/.exec(tag)[1];
      const int = /integrity="(sha384-[^"]+)"/.exec(tag);
      if (!int) { offenders.push(page + ': ' + src + ' has no integrity pin'); continue; }
      if (int[1] !== sri(src)) { offenders.push(page + ': ' + src + ' pin does not match the file'); continue; }
      if (!bare.includes(int[1])) offenders.push(page + ': ' + src + ' pin is not admitted by script-src');
    }
    if (bare.includes('self')) offenders.push(page + ": script-src keeps 'self' beside the pins, so the pins add nothing");
    if (bare.includes('*')) offenders.push(page + ': script-src carries a wildcard beside the pins');
  }
  assert.deepEqual(offenders, [], offenders.join('\n'));
});
