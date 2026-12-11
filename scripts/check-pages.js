// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Build check for the hand-written pages: the shared menu and footer, the CSP, and the pins.
//
// Why each rule exists:
// - The menu script is injected by navHtml(); if a page also keeps an older copy of it, the two
//   listeners toggle the panel twice and one click leaves it closed.
// - A CSP hash list that does not match the page's inline scripts fails the same way: the menu never
//   runs. A script or stylesheet whose integrity hash does not match its file is refused by the
//   browser, so the page loads without code or without its design.
// - script-src 'self' on a page that loads no external script is a widening with nothing to show for
//   it: it lets any same-origin file run if a sink ever appears. Two cases are not a widening and are
//   allowed: a page that starts a same-origin worker (worker-src 'self') runs that worker's own scripts
//   under script-src, and 'wasm-unsafe-eval' is not a script source at all, so neither counts as a
//   script hash and neither is reported.
// - A stylesheet a page loads is not pinned in the browser, so the published hash list is what covers
//   it: every stylesheet must be named in SHA256SUMS.txt, and so must the fonts it calls.
//
// Every page at the repository root is checked for the CSP and the pins. The menu and footer are
// checked on the pages that render them from nav.js; index.html is excluded because it asks navHtml
// for the home variant, and commitment.html and disclosure.html because they still carry their own
// footer copy (add them here once they are regenerated from nav.js).
//
// Usage: node scripts/check-pages.js [page.html ...]   (no argument: every page)
const fs = require('fs'), crypto = require('crypto'), path = require('path');
const { navHtml, footerHtml } = require(path.join(__dirname, '..', 'nav.js'));

const NAV_PAGES = ['404.html', 'about.html', 'api.html', 'checklist.html', 'copyright.html', 'dashboard.html', 'developers.html',
  'docs.html', 'evidence-pack.html', 'faq.html', 'glossary.html', 'measurement.html', 'migration-plan.html', 'playbook.html',
  'domain.html', 'witness.html', 'deep.html', 'pqcheck.html', 'presenter.html', 'readiness-map.html', 'privacy.html', 'quantum.html', 'readiness-badge.html', 'scan-diff.html', 'blast.html', 'services.html', 'sitemap.html', 'sql.html',
  'terms.html', 'tools.html', 'trust.html', 'verify.html',
  // The nine pages that explain the product as a whole were reachable only by direct link until they
  // joined the menu; they are in the list now so a stale menu on one of them fails the build too.
  'assessment.html', 'cbom.html', 'contact.html', 'migration.html', 'platform.html', 'pricing.html',
  'reports.html', 'risk.html', 'security.html'];
const PAGES = fs.readdirSync(path.join(__dirname, '..')).filter(f => f.endsWith('.html') && f !== 'tpl-main.html' && !f.startsWith('.')).sort();

const sha = b => 'sha256-' + crypto.createHash('sha256').update(b, 'utf8').digest('base64');
const sri = f => 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(f)).digest('base64');

function inlineScripts(html) {
  // Executable inline scripts only. A <script type="application/json"> block is data the page reads
  // (the language layer keeps a page's keys in one), never executed, so it needs no CSP hash: the
  // browser does not apply script-src to it, and requiring one here reported a page as stale when its
  // only "missing" script was that block.
  const out = [];
  html.replace(/<script(?![^>]*\ssrc=)(\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, attrs, body) => {
    if (attrs && /\btype\s*=\s*["'](?!text\/javascript|module|application\/javascript)/i.test(attrs)) return m;
    out.push(body); return m;
  });
  return out;
}

function check(file) {
  const problems = [];
  const s = fs.readFileSync(file, 'utf8');
  const base = path.basename(file);
  if (NAV_PAGES.includes(base)) {
    // navHtml() emits the skip link in front of the nav, so the compared region starts there; a page
    // that kept an older skip link (or none) shows up as a mismatch, which is what we want to catch.
    const nav = /(?:<a class="skip" href="#main">[\s\S]*?<\/a>)*\s*<nav>[\s\S]*?<\/nav>(?:<script>[\s\S]*?<\/script>)*/.exec(s);
    if (!nav) problems.push('no <nav> block');
    else if (nav[0].replace(/^\s+/, '') !== navHtml(base)) problems.push('the nav block is not what nav.js emits (stale or duplicated menu script)');
    const foot = /<footer>[\s\S]*?<\/footer>/.exec(s);
    if (!foot) problems.push('no <footer> block');
    else if (foot[0] !== footerHtml(base)) problems.push('the footer is not the shared sitemap footer from nav.js');
  }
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
    // sha384 entries are subresource-integrity pins for external scripts, not inline-script hashes
    // Keywords are not hashes. 'wasm-unsafe-eval' in particular is what lets a page instantiate a wasm
    // module (sql.js does); counting it as a hash reported it as one no script matches, which is wrong.
    const KEYWORDS = new Set(['self', 'none', 'unsafe-inline', 'unsafe-eval', 'wasm-unsafe-eval', 'strict-dynamic', 'report-sample']);
    // sha384 entries are subresource-integrity pins for external scripts, not inline-script hashes
    const pinned = new Set(bare.filter(x => x.startsWith('sha384-')));
    const has = new Set(bare.filter(x => !KEYWORDS.has(x) && !x.startsWith('sha384-') && !x.startsWith('nonce-')));
    const missing = [...want].filter(h => !has.has(h));
    const extra = [...has].filter(h => !want.has(h));
    if (missing.length) problems.push('the CSP is missing the hash of ' + missing.length + ' inline script(s), so the menu or the file labels never run');
    if (extra.length) problems.push('the CSP lists ' + extra.length + ' hash(es) no inline script on the page matches');
    const external = /<script[^>]*\ssrc=/.test(s);
    // A page that starts a same-origin worker needs 'self' in script-src even when it loads no script by
    // tag: the worker's own importScripts() calls are checked against script-src, not against worker-src.
    const workerSelf = /worker-src ([^;]*)/.test(csp[1]) && /\bself\b/.test((/worker-src ([^;]*)/.exec(csp[1]) || [, ''])[1]);
    // An external script must be approved by script-src in one of two ways, and the strict way is the
    // one to prefer: every external file named by its own sha384, with no 'self' and no wildcard beside
    // it, because 'self' allows any same-origin script that ever lands in the tree. 'self' alone is
    // allowed while no pin is present, so a page can be tightened one at a time rather than all at once.
    const wildcard = bare.includes('*');
    if (external && !pinned.size && !bare.includes('self')) problems.push("the page loads an external script that script-src approves neither by 'self' nor by a sha384 pin of its bytes");
    if (external && pinned.size && (bare.includes('self') || wildcard)) problems.push("script-src approves external scripts by 'self' or a wildcard beside a sha384 pin, so the pin adds nothing: drop the wider allowance");
    // every external script is pinned by its own bytes, and the pin is admitted by the CSP
    (s.match(/<script\s+src="[^"]+"[^>]*>/g) || []).forEach(tag => {
      const src = /src="([^"]+)"/.exec(tag)[1], int = /integrity="(sha384-[^"]+)"/.exec(tag);
      if (!int) return problems.push(src + ' is loaded without an integrity hash');
      if (int[1] !== sri(src)) problems.push(src + ' has an integrity hash that does not match the file');
      if (!pinned.has(int[1])) problems.push(src + ' integrity hash is not in script-src');
    });
    if (!external && !workerSelf && bare.includes('self')) problems.push("script-src allows 'self' but the page loads no external script and starts no same-origin worker");
  }
  // The stylesheets are the one local file a page loads that the browser does not pin: design.css and
  // components.css are linked with a ?v= cache-buster and no integrity attribute, so a swapped file is
  // refused by nothing in the browser. What covers them is the published list, so the list has to name
  // them. docs.html says this in those words; this rule keeps the list side of it true.
  const sums = new Set(fs.readFileSync(path.join(__dirname, '..', 'SHA256SUMS.txt'), 'utf8').split('\n')
    .filter(l => l && !l.startsWith('#')).map(l => l.trim().split(/\s+/)[1]));
  // A page with no design.css link renders as unstyled HTML: Times New Roman on white, the menu as a list
  // of blue links. The link is added by scripts/apply-design.js, which for a while could only add it to a
  // page that already had a <style> block, so nine pages shipped without it and nothing here noticed.
  if (!/<link\s+rel="stylesheet"\s+href="design\.css/.test(s)) problems.push('the page does not link design.css, so it renders unstyled');
  (s.match(/<link\s+rel="stylesheet"[^>]*>/g) || []).forEach(tag => {
    const href = /href="([^"]+)"/.exec(tag);
    if (!href) return problems.push('a stylesheet link has no href');
    const file = href[1].split('?')[0].split('#')[0];
    if (/^(https?:)?\/\//i.test(file)) return problems.push('a stylesheet is loaded from another host: ' + file);
    if (!fs.existsSync(path.join(__dirname, '..', file))) return problems.push('a stylesheet link points at a missing file: ' + file);
    if (!sums.has(file)) return problems.push(file + ' is loaded by a page but not listed in SHA256SUMS.txt');
  });
  return problems;
}

if (require.main === module) {
  const pages = process.argv.slice(2).length ? process.argv.slice(2) : PAGES;
  let bad = 0;
  for (const f of pages) {
    const p = check(f);
    if (p.length) { bad++; console.error(f + ':\n  - ' + p.join('\n  - ') + '\n  run: node scripts/apply-design.js ' + f + ' && node scripts/csp-hash.js ' + f + ' && node scripts/pin-scripts.js ' + f); }
  }
  if (bad) process.exit(1);
  console.log('CSP, pins, nav and footer are current on ' + pages.length + ' page(s)');
}

module.exports = { check, PAGES, NAV_PAGES };
