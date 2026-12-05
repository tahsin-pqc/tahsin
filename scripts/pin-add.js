// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Pin one external script onto a hand-written page without disturbing anything the page already
// admits. scripts/pin-scripts.js owns the two tool pages that load a dozen external files and are
// free of inline script; it rebuilds script-src from scratch. These pages are the opposite: their
// logic is inline and their CSP lists sha256 hashes for it, so the pin must be additive.
//   node scripts/pin-add.js print-input.js commitment.html disclosure.html ...
// Idempotent: a tag that is already correct is left alone, and a hash already listed is not added twice.
const fs = require('fs'), crypto = require('crypto');
const [src, ...pages] = process.argv.slice(2);
if (!src || !pages.length) { console.error('usage: node scripts/pin-add.js <src> <page...>'); process.exit(2); }
const hash = 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(src)).digest('base64');
for (const f of pages) {
  let html = fs.readFileSync(f, 'utf8');
  const tag = '<script src="' + src + '" integrity="' + hash + '"></script>';
  const re = new RegExp('<script\\s+src="' + src.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '"(?:\\s+integrity="[^"]*")?\\s*></script>');
  if (re.test(html)) html = html.replace(re, tag);
  else html = html.replace('</body>', tag + '</body>');
  const csp = /(<meta http-equiv="Content-Security-Policy" content="[^"]*?script-src )([^;]*)/;
  if (csp.test(html)) {
    html = html.replace(csp, (m, head, list) => {
      const parts = list.trim().split(/\s+/).filter(Boolean);
      if (!parts.includes("'" + hash + "'")) parts.push("'" + hash + "'");
      return head + parts.join(' ');
    });
  }
  fs.writeFileSync(f, html);
  console.log('pinned ' + src + ' on ' + f);
}
