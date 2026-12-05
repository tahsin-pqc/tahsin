// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Regenerates the chrome of migration-plan.html: the shared menu (with its scripts) and the shared
// footer sitemap come from nav.js, and the CSP script-src is re-stamped with the hash of every inline
// script while keeping 'self' for the page's own two script files.
//
// Why: the page carried an old copy of the nav (no file-name script, no short logo markup) and the menu
// script twice, so the menu button toggled twice per click and the CSP hash list no longer matched the
// scripts the shared nav emits. Any edit to nav.js needs this run; --check fails when the page is stale.
//
// Usage: node scripts/build-migration-plan.js [--check]
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const ROOT = path.join(__dirname, '..');
const PAGE = path.join(ROOT, 'migration-plan.html');

function build() {
  const { navHtml, footerHtml } = require(path.join(ROOT, 'nav.js'));
  let s = fs.readFileSync(PAGE, 'utf8');

  // Shared menu: nav.js emits the nav plus its own inline scripts, so replacing the whole region
  // (nav and any copies of the menu script after it) leaves exactly one of each.
  // Any skip links already sitting in front of the nav are part of the region: navHtml emits one,
  // and replacing only the <nav> would stack a new one on every run.
  const navRe = /(?:<a class="skip" href="#main">[\s\S]*?<\/a>)*\s*<nav>[\s\S]*?<\/nav>(?:\s*<script(?:\s[^>]*)?>[\s\S]*?<\/script>)*/;
  if (!navRe.test(s)) throw new Error('migration-plan.html: no <nav> block found');
  s = s.replace(navRe, () => navHtml('migration-plan.html'));

  // Shared footer sitemap.
  if (!/<footer>[\s\S]*?<\/footer>/.test(s)) throw new Error('migration-plan.html: no <footer> block found');
  s = s.replace(/<footer>[\s\S]*?<\/footer>/, () => footerHtml('migration-plan.html'));

  // script-src: the hash of every inline script, plus the pin of each external file (added below). No
  // 'self': every file this page loads is named by its bytes, which is stricter than an origin allowance.
  const hashes = [];
  s.replace(/<script(?![^>]*\ssrc=)(?:\s[^>]*)?>([\s\S]*?)<\/script>/g, (m, body) => {
    const h = "'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'";
    if (hashes.indexOf(h) < 0) hashes.push(h);
    return m;
  });
  if (!/script-src [^;"]*/.test(s)) throw new Error('migration-plan.html: no CSP script-src');
  s = s.replace(/script-src [^;"]*/, () => 'script-src ' + hashes.join(' '));

  // The page's own two script files are pinned by their bytes, the same way scripts/pin-scripts.js
  // does it for the hand-written pages: sha384 on the tag and in script-src. Done here as well so
  // this generator's output passes scripts/check-pages.js on its own, without a second command.
  const pins = [];
  s = s.replace(/<script\s+src="([^"]+)"(?:\s+integrity="sha384-[^"]*")?\s*><\/script>/g, (m, src) => {
    const h = 'sha384-' + crypto.createHash('sha384').update(fs.readFileSync(path.join(ROOT, src))).digest('base64');
    pins.push("'" + h + "'");
    return '<script src="' + src + '" integrity="' + h + '"></script>';
  });
  if (pins.length) {
    s = s.replace(/script-src ([^;"]*)/, (m, list) => {
      const keep = list.trim().split(/\s+/).filter(x => x && !x.startsWith("'sha384-"));
      return 'script-src ' + keep.concat(pins).join(' ');
    });
  }
  return s;
}

module.exports = { build };

if (require.main === module) {
  const next = build();
  const cur = fs.readFileSync(PAGE, 'utf8');
  if (process.argv.includes('--check')) {
    if (next !== cur) { console.error('migration-plan.html is out of date: run node scripts/build-migration-plan.js'); process.exit(1); }
    console.log('migration-plan.html up to date');
  } else if (next === cur) {
    console.log('migration-plan.html unchanged');
  } else {
    fs.writeFileSync(PAGE, next);
    console.log('migration-plan.html rebuilt (' + next.length + ' bytes)');
  }
}
