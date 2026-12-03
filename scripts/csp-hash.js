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
  // Keep 'self' when the page loads its own src/ scripts, and never list the same hash twice.
  const uniq = [...new Set(hashes)];
  const self = /<script[^>]*\ssrc=/.test(s) ? "'self' " : '';
  const body = [...new Set(pins)].concat(uniq).join(' ');
  const out = s.replace(/script-src [^;"]*/, 'script-src ' + self + (body || (self ? '' : "'none'")).trim());
  if (out !== s) { fs.writeFileSync(f, out); console.log(f, 'updated', hashes.length); } else console.log(f, 'unchanged', hashes.length);
}
