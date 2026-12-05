// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Keeps the hand-written pages that must load no external script carrying the current print helper.
// commitment.html and disclosure.html are built by commit-build.js, which copies the block itself;
// evidence-pack.html and readiness-badge.html are edited by hand, so this rewrites their copy from
// print-input.js. tests/print-inline.test.js then checks the behaviour of every copy against the shared
// file, so a page that somehow keeps an old block fails the build rather than printing an older rule.
//   node scripts/print-inline-sync.js evidence-pack.html readiness-badge.html
const fs = require('fs'), path = require('path');
const ROOT = path.join(__dirname, '..');
const B = '/* print-input-inline:begin */', E = '/* print-input-inline:end */';
const src = fs.readFileSync(path.join(ROOT, 'print-input.js'), 'utf8');
const i = src.indexOf(B), j = src.indexOf(E);
if (i < 0 || j < i) throw new Error('print-input.js: no marked block to copy');
const block = src.slice(i, j + E.length);
let changed = 0;
for (const f of process.argv.slice(2)) {
  const file = path.join(ROOT, f);
  let html = fs.readFileSync(file, 'utf8');
  const a = html.indexOf(B), b = html.indexOf(E);
  if (a < 0 || b < a) throw new Error(f + ': no inline print helper to update');
  const next = html.slice(0, a) + block + html.slice(b + E.length);
  if (next !== html) { fs.writeFileSync(file, next); changed++; console.log('synced ' + f); }
}
console.log('print helper in sync on ' + (process.argv.length - 2) + ' page(s), ' + changed + ' rewritten');
