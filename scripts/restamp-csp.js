// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Re-stamps the script-src of the CSP in a hand-written page from the inline scripts it actually contains.
// The generated pages get this from csp.js at build time; the hand-written ones (evidence-pack.html,
// readiness-badge.html) carry their own meta tag, and a hash list that is one script out of date blocks the
// page instead of allowing it. Run after editing a hand-written page: node scripts/restamp-csp.js evidence-pack.html
const fs = require('fs'), crypto = require('crypto');
const files = process.argv.slice(2);
if (!files.length) { console.error('usage: node scripts/restamp-csp.js <page.html>...'); process.exit(2); }
for (const f of files) {
  let html = fs.readFileSync(f, 'utf8');
  if (/<script[^>]*\ssrc=/i.test(html)) throw new Error(f + ': external script found; this tool assumes inline scripts only');
  const hashes = [];
  html.replace(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, body) => {
    const h = "'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'";
    if (hashes.indexOf(h) < 0) hashes.push(h);
    return m;
  });
  if (!/script-src [^;"]*/.test(html)) throw new Error(f + ': no script-src to re-stamp');
  html = html.replace(/script-src [^;"]*/, () => "script-src 'self' " + hashes.join(' '));
  fs.writeFileSync(f, html);
  console.log(f + ': ' + hashes.length + ' inline scripts hashed');
}
