// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Every URL the site has published keeps working. The restructure in v1.16.0 moves pages under
// /tools/ and /docs/, and this test is the guard against silently breaking a link somebody already
// has: the inventory below is the promise, and every internal href on every page must resolve to a
// file that exists.
const fs = require('fs'), path = require('path');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const root = path.join(__dirname, '..');
const PAGES = ['index.html', 'verify.html', 'docs.html', 'trust.html', 'developers.html', 'api.html', 'quantum.html',
  'checklist.html', 'playbook.html', 'glossary.html', 'faq.html', 'privacy.html', 'terms.html',
  'copyright.html', '404.html'];
// Published paths people may already link to, or that a release hands out.
const INVENTORY = PAGES.concat([
  'tahsin.mjs', 'tahsin-0.4.4.mjs', 'fonts/fonts.css', 'favicon.svg', 'favicon-32.png',
  'apple-touch-icon.png', 'og.png', 'SHA256SUMS.txt', 'verify-bundle.json', 'data/module-hash.json',
  'docs/schema/tahsin-report-1.0.schema.json'
]);
// Published but owned by another maintainer, so a working copy may not carry it. Checked when it is
// there, and said out loud when it is not, so its absence is never mistaken for a pass.
const OWNED_ELSEWHERE = ['.well-known/security.txt'];
const exists = p => fs.existsSync(path.join(root, p));

t('every published path still exists', () => {
  const missing = INVENTORY.filter(p => !exists(p));
  assert.deepStrictEqual(missing, [], 'published paths are missing');
  const absent = OWNED_ELSEWHERE.filter(p => !exists(p));
  if (absent.length) console.log('note: not in this working copy, checked when present: ' + absent.join(', '));
});

t('every internal link on every page resolves to a file', () => {
  const broken = [];
  for (const f of PAGES) {
    // Script and style bodies contain template strings that look like hrefs; strip them first.
    const h = fs.readFileSync(path.join(root, f), 'utf8').replace(/<script[\s\S]*?<\/script>/gi, '').replace(/<style[\s\S]*?<\/style>/gi, '');
    for (const m of h.matchAll(/href="([^"]+)"/g)) {
      const href = m[1];
      if (/^(https?:|mailto:|tel:|#|data:)/i.test(href)) continue;
      let target = href.split('#')[0].split('?')[0];
      if (!target) continue;
      if (target.startsWith('/tahsin/')) target = target.slice(8) || 'index.html';
      if (target.startsWith('/') || target.includes('${') || target.includes("' +")) continue;
      if (!exists(target) && !OWNED_ELSEWHERE.includes(target)) broken.push(f + ' -> ' + href);
    }
  }
  assert.deepStrictEqual([...new Set(broken)], [], 'broken internal links');
});

console.log(n + ' url tests passed');
