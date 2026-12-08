// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The menu, the sitemap and the language pairing of the pages that are not on the language layer.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const ROOT = path.join(__dirname, '..');
const { GROUPS } = require('../nav.js');
const { PAGES } = require('../scripts/check-pages.js');

const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const withoutScripts = s => s.replace(/<script[\s\S]*?<\/script>/g, '');
// 404.html is deliberately absent from the menu: it is what GitHub Pages serves for a missing page,
// and it carries noindex.
const NOT_IN_MENU = ['404.html'];

test('every published page has a place in the menu', () => {
  const inMenu = new Set(GROUPS.flatMap(g => g[2].map(x => x[0])));
  const missing = PAGES.filter(f => !inMenu.has(f) && !NOT_IN_MENU.includes(f));
  assert.deepEqual(missing, [], 'published but not in any menu group: ' + missing.join(', '));
});

test('every menu entry points at a page that exists', () => {
  const gone = GROUPS.flatMap(g => g[2].map(x => x[0])).filter(href => !fs.existsSync(path.join(ROOT, href.replace(/\/$/, '/index.html'))));
  assert.deepEqual(gone, [], 'menu entries with no file: ' + gone.join(', '));
});

test('every published page is in sitemap.xml', () => {
  const xml = read('sitemap.xml');
  const listed = new Set((xml.match(/<loc>[^<]+<\/loc>/g) || []).map(l => l.replace(/<\/?loc>/g, '').replace(/^https:\/\/[^/]+\/tahsin\//, '')));
  const missing = PAGES.filter(f => !listed.has(f) && !NOT_IN_MENU.includes(f));
  assert.deepEqual(missing, [], 'published but not in sitemap.xml: ' + missing.join(', '));
});

test('sitemap.xml carries no lastmod at all', () => {
  // A lastmod is a claim about a file, and the only honest source for it is the repository's history,
  // which a cleanroom build does not have: with dates, two isolated builds of one tree wrote different
  // sitemaps. So the field is gone, not guessed. This fails if a bulk stamp or a single hand-added
  // date comes back, and it also holds each entry to the one element a sitemap needs.
  const xml = read('sitemap.xml');
  assert.equal(/<lastmod>/.test(xml), false, 'sitemap.xml carries a lastmod again');
  const bad = (xml.match(/<url>[\s\S]*?<\/url>/g) || []).filter(u => !/^<url><loc>[^<]+<\/loc><\/url>$/.test(u));
  assert.deepEqual(bad, [], 'url entries with more than a loc: ' + bad.slice(0, 3).join(' '));
});

test('no page carries a duplicate id', () => {
  // index.html is generated from tpl-main.html, and the duplicated block that used to put 56 ids in it
  // four times over is gone; tests/index-structure.test.js holds that fix in place. No page is exempt.
  const bad = [];
  for (const f of PAGES) {
    const ids = (withoutScripts(read(f)).match(/\sid="([^"]+)"/g) || []).map(x => x.slice(5, -1));
    const seen = new Set(), dup = new Set();
    for (const i of ids) { if (seen.has(i)) dup.add(i); seen.add(i); }
    if (dup.size) bad.push(f + ': ' + [...dup].join(', '));
  }
  assert.deepEqual(bad, [], 'duplicate ids: ' + bad.join(' | '));
});

test('every Arabic span on a hand-written page has its English sibling, and the reverse', () => {
  const bad = [];
  for (const f of PAGES) {
    const body = withoutScripts(read(f));
    const spans = [];
    const re = /<span([^>]*)>|<\/span>/g;
    let m;
    const open = [];
    while ((m = re.exec(body))) {
      if (m[0] === '<\/span>') {
        const top = open.pop();
        if (top) spans.push(top);
        continue;
      }
      const attrs = m[1];
      if (/\sdata-i18n(-ph|-tip|-title)?=/.test(attrs)) { open.push(null); continue; }
      const clsM = /\sclass="([^"]*)"/.exec(attrs);
      const cls = (clsM ? clsM[1] : '').split(/\s+/);
      open.push({ lang: cls.includes('ar') ? 'ar' : cls.includes('en') ? 'en' : null, depth: open.length });
    }
    const real = spans.filter(Boolean);
    for (let i = 0; i < real.length; i++) {
      const s = real[i];
      if (!s.lang) continue;
      const other = s.lang === 'ar' ? 'en' : 'ar';
      const nxt = real[i + 1], prv = real[i - 1];
      const ok = s.lang === 'ar'
        ? (nxt && nxt.lang === other && nxt.depth === s.depth)
        : (prv && prv.lang === other && prv.depth === s.depth);
      if (!ok) bad.push(f + ': ' + s.lang + ' span with no ' + other + ' sibling');
    }
  }
  const uniq = [...new Set(bad)];
  assert.deepEqual(uniq, [], 'unpaired language spans: ' + uniq.join(' | '));
});

test('contact.html states the Cairo offsets the time zone database gives, winter and summer', () => {
  const page = read('contact.html');
  assert.ok(page.includes('Africa/Cairo'), 'the page names no time zone, so a fixed offset is all it can mean');
  const offset = iso => {
    const d = new Date(iso), p = {};
    for (const x of new Intl.DateTimeFormat('en-US', { timeZone: 'Africa/Cairo', hour12: false, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit' }).formatToParts(d)) p[x.type] = x.value;
    return (Date.UTC(+p.year, +p.month - 1, +p.day, +p.hour % 24, +p.minute) - d.getTime()) / 3600000;
  };
  const winter = offset('2026-01-15T12:00:00Z'), summer = offset('2026-07-15T12:00:00Z');
  assert.equal(winter, 2, 'Cairo is not UTC+2 in January');
  assert.equal(summer, 3, 'Cairo is not UTC+3 in July');
  assert.ok(page.includes('UTC+2') && page.includes('UTC+3'), 'the page states one offset only, so it is wrong for part of the year');
});

// The sentence on security.html about the signed set is a fact about proof/manifest.json: how many
// files it lists and whether this page is one of them. Typed by hand it said 230 files and "one of
// the listed files" while the manifest listed 221 and did not list the page. gen-pages.js now writes
// it from the manifest, so the check is that the page still agrees with the manifest it ships beside.
test('security.html states the signed manifest\'s own file count and listing', () => {
  const man = JSON.parse(read('proof/manifest.json'));
  const n = man.files.length;
  const listed = man.files.some(f => f.path === 'security.html');
  const m = /<!--manifest-facts-->([\s\S]*?)<!--\/manifest-facts-->/.exec(read('security.html'));
  assert.ok(m, 'security.html has no manifest-facts region for the signed-set sentence');
  // The sentence goes through the language layer, so the page carries the Arabic inline and names a
  // key; the English half is read from the language file the key points at.
  const arM = /<span class="ar"[^>]*data-i18n="(k[A-Za-z0-9_-]+)"[^>]*>([\s\S]*?)<\/span>/.exec(m[1]);
  assert.ok(arM, 'the manifest-facts sentence names no language-layer key');
  const ar = arM[2];
  const en = JSON.parse(read('i18n/en.json')).strings[arM[1]];
  assert.ok(en, 'i18n/en.json has no English for the manifest-facts key ' + arM[1]);
  assert.ok(ar.startsWith(n + ' ملفًا في مجموعة الإصدار'), 'the Arabic sentence does not state the manifest count ' + n + ': ' + ar.slice(0, 40));
  assert.ok(en.startsWith(n + ' files in the release set'), 'the English sentence does not state the manifest count ' + n + ': ' + en.slice(0, 40));
  const claim = listed ? 'one of the listed files' : 'not one of the listed files';
  assert.ok(en.includes(claim), 'the English sentence disagrees with the manifest about whether this page is listed');
  assert.ok(ar.includes(listed ? 'واحدة من الملفات المدرجة' : 'ليست من الملفات المدرجة'), 'the Arabic sentence disagrees with the manifest about whether this page is listed');
  // Both wordings must come from the generator, so a re-signing flips them with no edit to the page.
  const gen = read('gen-pages.js');
  assert.ok(gen.includes("واحدة من الملفات المدرجة") && gen.includes("one of the listed files"), 'gen-pages.js no longer carries the listed wording');
  assert.ok(gen.includes("ليست من الملفات المدرجة في هذا الإصدار") && gen.includes("not one of the listed files in this release"), 'gen-pages.js no longer carries the not-listed wording');
});
