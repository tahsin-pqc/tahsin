// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Puts a hand-written page onto the shared design: links design.css and components.css, drops the page's private copy
// of the old shared stylesheet, and renders the one top menu from nav.js. Safe to re-run; run it from the repo root
// after adding or editing a tool page:   node scripts/apply-design.js commitment.html scan-diff.html ...
// What stays in the page's own <style> is only what is specific to that page, and it must use the tokens in design.css.
const fs = require('fs');
const { navHtml, footerHtml } = require('../nav.js');
const { designLink } = require('../integrity.js');
const OLD = new Set(fs.readFileSync(__dirname + '/old-shared.css', 'utf8').split('\n'));
// page-level button/field rules that fought the shared ones (a second orange, different radii and heights)
const DROP = [/^\.btn[\s{:.[]/, /^\.qb[\s{:.[]/, /^code\{/, /^\.mono\{/, /^textarea,input\[type=text\]/];
const REPL = [['#c9510c', 'var(--acc)'], ['#a8420a', 'var(--acc2)'], ['#d85a12', 'var(--acc2)'], ['#2b3a55', 'var(--line)'], ['#0e1728', 'var(--surf2)'], ['var(--surf2,var(--surf2))', 'var(--surf2)'], ['var(--surf2,#0e1728)', 'var(--surf2)'], ['#dbe6ff', 'var(--ink)']];
for (const f of process.argv.slice(2)) {
  let s = fs.readFileSync(f, 'utf8');
  s = s.replace(/<link rel="stylesheet" href="design\.css[^>]*>(<link rel="stylesheet" href="components\.css[^>]*>)?/, '');
  s = s.replace(/<style>([\s\S]*?)<\/style>/, (m, css) => {
    const keep = css.split('\n').filter(l => !OLD.has(l) && !/^:root\{--navy/.test(l) && !DROP.some(r => r.test(l)));
    let own = keep.join('\n').replace(/\n{2,}/g, '\n').trim();
    for (const [a, b] of REPL) own = own.split(a).join(b);
    return designLink() + (own ? '<style>' + own + '</style>' : '');
  });
  // A page with no <style> block gave the design link nowhere to go: the insertion above happens inside
  // the style replacement, so the page shipped with no design.css at all and rendered as unstyled HTML.
  if (!/<link rel="stylesheet" href="design\.css/.test(s)) s = s.replace('</head>', designLink() + '</head>');
  // Replace any skip links already in front of the nav together with the nav, so re-running this
  // script cannot stack a second one (navHtml emits exactly one).
  s = s.replace(/(?:<a class="skip" href="#main">[\s\S]*?<\/a>)*\s*<nav>[\s\S]*?<\/nav>/, navHtml(f));
  // The footer is the shared sitemap footer from nav.js, so a page that adds a link never keeps a stale copy.
  s = s.replace(/<footer>[\s\S]*?<\/footer>/, footerHtml(f));
  // navHtml() carries the menu and file-label scripts. A page that kept its own copy would run them
  // twice, and a click handler bound twice toggles the panel twice: it never opens. Drop repeats.
  const seen = new Set();
  s = s.replace(/<script>([\s\S]*?)<\/script>/g, (m, body) => { if (seen.has(body)) return ''; seen.add(body); return m; });
  fs.writeFileSync(f, s);
  console.log('design applied to', f);
}
