// Recomputes the script-src hashes of a page's inline scripts and writes them into its CSP meta tag.
// Usage: node scripts/csp-hash.js page.html [...]
const fs = require('fs'), crypto = require('crypto');
for (const f of process.argv.slice(2)) {
  let s = fs.readFileSync(f, 'utf8');
  const hashes = [];
  s.replace(/<script>([\s\S]*?)<\/script>/g, (m, body) => { hashes.push("'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'"); return m; });
  // Keep 'self' when the page loads its own src/ scripts, and never list the same hash twice.
  const uniq = [...new Set(hashes)];
  const self = /<script[^>]*\ssrc=/.test(s) ? "'self' " : '';
  const out = s.replace(/script-src [^;"]*/, 'script-src ' + self + (uniq.length ? uniq.join(' ') : (self ? '' : "'none'")).trim());
  if (out !== s) { fs.writeFileSync(f, out); console.log(f, 'updated', hashes.length); } else console.log(f, 'unchanged', hashes.length);
}
