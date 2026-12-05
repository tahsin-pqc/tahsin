// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Recomputes the script-src hashes of a page's inline scripts and writes them into its CSP meta tag.
// Usage: node scripts/csp-hash.js page.html [...]
const fs = require('fs'), crypto = require('crypto');
for (const f of process.argv.slice(2)) {
  let s = fs.readFileSync(f, 'utf8');
  const hashes = [];
  // Executable inline scripts only: a <script type="application/json"> data block is never run, so it
  // gets no hash (and the browser never checks one). Matches what check-pages.js counts.
  s.replace(/<script(\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, attrs, body) => {
    if (attrs && /\btype\s*=\s*["'](?!text\/javascript|module|application\/javascript)/i.test(attrs)) return m;
    // An empty block is not a script: it runs nothing, and the page checker does not count one either, so
    // pinning it would put a hash in the policy that no script matches.
    if (!body.trim()) return m;
    hashes.push("'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'"); return m;
  });
  // A page that loads scripts as files pins each file by its own bytes: the sha384 goes on the tag and in
  // script-src. This script recomputes both, because a pin that drifted breaks check-pages and a CSP that
  // drops it refuses the script at runtime.
  const pins = [];
  s = s.replace(/<script\s+src="([^"]+)"([^>]*)><\/script>/g, (m, src, rest) => {
    const h = 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(src)).digest('base64');
    pins.push("'" + h + "'");
    return '<script src="' + src + '" integrity="' + h + '"></script>';
  });
  // Never list the same hash twice.
  const uniq = [...new Set(hashes)];
  // Every external script is pinned above, so script-src needs no 'self': naming the exact bytes is
  // stricter than allowing any same-origin file that ever lands in the tree. A tag this pass could not
  // pin is an error, never a fallback to 'self'.
  const referenced = (s.match(/<script[^>]*\ssrc="/g) || []).length;
  if (referenced !== pins.length) throw new Error(f + ': ' + (referenced - pins.length) + ' external script tag(s) could not be pinned; refusing to fall back to \'self\'');
  // Keywords the page's own policy carries for a reason csp-hash cannot see from the markup: a page that
  // compiles WebAssembly needs 'wasm-unsafe-eval', and dropping it here silently breaks sql.js at runtime.
  // Only keyword tokens are kept; every hash is recomputed above, and 'self'/'none' are rebuilt below.
  const cur = (s.match(/script-src ([^;"]*)/) || ['', ''])[1].split(/\s+/).filter(Boolean);
  const keep = cur.filter(t => /^'[a-z-]+'$/.test(t) && t !== "'self'" && t !== "'none'");
  const body = [...new Set(pins)].concat(uniq, [...new Set(keep)]).join(' ');
  const out = s.replace(/script-src [^;"]*/, 'script-src ' + (body || "'none'"));
  if (out !== s) { fs.writeFileSync(f, out); console.log(f, 'updated', hashes.length); } else console.log(f, 'unchanged', hashes.length);
}
