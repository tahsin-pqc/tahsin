// Build check for hand-written pages that render the shared menu and footer from nav.js.
// The menu script is injected by navHtml(); if a page also keeps an older copy of it, the two
// listeners toggle the panel twice and one click leaves it closed. A CSP hash list that does not
// match the page's inline scripts fails the same way: the menu never runs. So each page listed
// below must carry exactly what nav.js emits today, one copy of each inline script, and a
// script-src list that matches those scripts.
// Usage: node scripts/check-pages.js [page.html ...]   (no argument: the pages listed in PAGES)
const fs = require('fs'), crypto = require('crypto'), path = require('path');
const { navHtml, footerHtml } = require(path.join(__dirname, '..', 'nav.js'));

// Add a page here once it renders its nav and footer from nav.js. The other hand-written tool
// pages still carry their own copies, so they are not listed yet: run this with their names to
// see what each one needs.
const PAGES = ['scan-diff.html', 'quantum.html'];

const sha = b => 'sha256-' + crypto.createHash('sha256').update(b, 'utf8').digest('base64');

function inlineScripts(html) {
  const out = [];
  html.replace(/<script>([\s\S]*?)<\/script>/g, (m, body) => { out.push(body); return m; });
  return out;
}

function check(file) {
  const problems = [];
  const s = fs.readFileSync(file, 'utf8');
  const base = path.basename(file);
  const nav = /<nav>[\s\S]*?<\/nav>(?:<script>[\s\S]*?<\/script>)*/.exec(s);
  if (!nav) problems.push('no <nav> block');
  else if (nav[0] !== navHtml(base)) problems.push('the nav block is not what nav.js emits (stale or duplicated menu script)');
  const foot = /<footer>[\s\S]*?<\/footer>/.exec(s);
  if (!foot) problems.push('no <footer> block');
  else if (foot[0] !== footerHtml(base)) problems.push('the footer is not the shared sitemap footer from nav.js');
  const bodies = inlineScripts(s);
  const seen = new Set(), dup = new Set();
  bodies.forEach(b => { if (seen.has(b)) dup.add(b); seen.add(b); });
  if (dup.size) problems.push(dup.size + ' inline script(s) appear more than once (one click toggles the menu twice)');
  const csp = /Content-Security-Policy" content="([^"]*)"/.exec(s);
  if (!csp) problems.push('no CSP meta tag');
  else {
    const list = (/script-src ([^;]*)/.exec(csp[1]) || [, ''])[1].trim().split(/\s+/).filter(Boolean);
    const want = new Set([...seen].map(sha));
    const bare = list.map(x => x.replace(/^'|'$/g, ''));
    // script-src may carry keywords that are not hashes ('wasm-unsafe-eval', 'unsafe-inline', a nonce
    // source) and sha384 pins for external scripts. Only real hash tokens are compared with the page's
    // inline scripts, and an sha384 pin is checked against the file it names, not against a script body.
    const sri = new Set(bare.filter(x => x.startsWith('sha384-')));
    const has = new Set(bare.filter(x => /^sha(256|384|512)-/.test(x)));
    const missing = [...want].filter(h => !has.has(h));
    const extra = [...has].filter(h => !want.has(h) && !sri.has(h));
    if (missing.length) problems.push('the CSP is missing the hash of ' + missing.length + ' inline script(s), so the menu or the file labels never run');
    if (extra.length) problems.push('the CSP lists ' + extra.length + ' hash(es) no inline script on the page matches');
    const external = /<script[^>]*\ssrc=/.test(s);
    if (external && !bare.includes('self')) problems.push("the page loads src/ scripts but script-src has no 'self'");
    // every external script is pinned by its own bytes, and the pin is admitted by the CSP
    const crypto = require('crypto');
    (s.match(/<script\s+src="[^"]+"[^>]*>/g) || []).forEach(tag => {
      const src = /src="([^"]+)"/.exec(tag)[1], int = /integrity="(sha384-[^"]+)"/.exec(tag);
      if (!int) return problems.push(src + ' is loaded without an integrity hash');
      const want = 'sha384-' + crypto.createHash('sha384').update(require('fs').readFileSync(src)).digest('base64');
      if (int[1] !== want) problems.push(src + ' has an integrity hash that does not match the file');
      if (!sri.has(int[1].replace(/^sha384-/, 'sha384-'))) problems.push(src + ' integrity hash is not in script-src');
    });
    if (!external && bare.includes('self')) problems.push("script-src allows 'self' but the page loads no external script");
  }
  return problems;
}

if (require.main === module) {
  const pages = process.argv.slice(2).length ? process.argv.slice(2) : PAGES;
  let bad = 0;
  for (const f of pages) {
    const p = check(f);
    if (p.length) { bad++; console.error(f + ':\n  - ' + p.join('\n  - ') + '\n  run: node scripts/apply-design.js ' + f + ' && node scripts/csp-hash.js ' + f); }
  }
  if (bad) process.exit(1);
  console.log('nav, footer and CSP hashes are current on ' + pages.length + ' page(s): ' + pages.join(', '));
}

module.exports = { check, PAGES };
