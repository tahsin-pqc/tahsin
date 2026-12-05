// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Builds attestation/index.html from attestation/page.html by inlining two things the page must not fetch:
//   <!--@core-->  attestation-core.js, the signing and checking code the tests also run
//   <!--@pq-->    the vendored ML-DSA-65 tree and pqsign.js, so the post-quantum signature is made and checked
//                 inside the page with no network request and the same code in every browser.
// The page's own promise is that it makes no network request; a <script src> would break that promise, so the
// code is carried in the page. Run: node attestation-build.js   (--check verifies index.html is current)
process.env.NO_COLOR = '1'; process.env.FORCE_COLOR = '0';
const fs = require('fs');

const read = f => fs.readFileSync(f, 'utf8');
// A script body that contains "</script" would end the block early; escaping it keeps the bytes inside a string.
const inline = s => s.replace(/<\/script/gi, '<\\/script');

function build() {
  const core = read('attestation-core.js');
  const pq = read('vendor/noble/tahsin-dsa.bundle.js') + '\n' + read('pqsign.js');
  let html = read('attestation/page.html');
  if (html.indexOf('<!--@core-->') < 0 || html.indexOf('<!--@pq-->') < 0) throw new Error('attestation/page.html is missing a <!--@core--> or <!--@pq--> marker');
  html = html.replace('<!--@core-->', inline(core)).replace('<!--@pq-->', inline(pq));
  if (/<!--@(core|pq)-->/.test(html)) throw new Error('a marker was left in the built page');
  return html;
}

const out = build();
if (process.argv.includes('--check')) {
  const have = fs.existsSync('attestation/index.html') ? read('attestation/index.html') : '';
  if (have.trimEnd() !== out.trimEnd()) { console.error('attestation/index.html is stale: run node attestation-build.js'); process.exit(1); }
  console.log('attestation/index.html is current (' + Buffer.byteLength(out) + ' bytes)');
} else {
  fs.writeFileSync('attestation/index.html', out);
  console.log('wrote attestation/index.html, ' + Buffer.byteLength(out) + ' bytes');
}
