// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Pins every external script on a page by the bytes of the file it loads: sha384 on the tag and in
// script-src. Pages generated through csp.js get this at build time; this script exists for the two
// hand-written tool pages, and it is idempotent.
const fs = require('fs'), crypto = require('crypto');
for (const f of process.argv.slice(2)) {
  let html = fs.readFileSync(f, 'utf8'), hashes = [];
  html = html.replace(/<script\s+src="([^"]+)"(?:\s+integrity="sha384-[^"]*")?\s*><\/script>/g, (m, src) => {
    const h = 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(src)).digest('base64');
    hashes.push("'" + h + "'");
    return '<script src="' + src + '" integrity="' + h + '"></script>';
  });
  html = html.replace(/(<meta http-equiv="Content-Security-Policy" content="[^"]*?script-src )([^;]*)/, (m, head, list) => {
    const keep = list.trim().split(/\s+/).filter(x => x && !x.startsWith("'sha384-"));
    return head + keep.concat(hashes).join(' ');
  });
  fs.writeFileSync(f, html);
  console.log('pinned ' + hashes.length + ' script(s) on ' + f);
}
