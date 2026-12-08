// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
/* Tahsin language layer, build half. Runs at page-generation time (no server, no service):
   every page this site publishes passes through i18nify(), which
     1. finds the hand-written bilingual patterns the pages used to carry
           <span class="ar">…</span><span class="en">…</span>      (any tag, extra classes allowed)
           data-ph-ar="…" data-ph-en="…"                           (input placeholders)
           data-ar="…" data-en="…"                                 (tooltip buttons)
        and replaces each with one element that names a key: data-i18n / data-i18n-ph / data-i18n-tip.
     2. merges the strings into i18n/en.json and i18n/ar.json (one key per string, shared site-wide).
        A key already in the JSON keeps the JSON's text: the JSON files are the source of truth,
        the page's inline Arabic is only the no-JavaScript default and is re-synced from ar.json.
     3. injects the runtime (i18n-runtime.js, inlined in <head>) and refreshes i18n/languages.json.
   The injector is idempotent: a page that already carries data-i18n keys passes through unchanged,
   so scripts/apply-design.js and the CSP re-stampers can run it again without doubling anything.

   CLI:
     node i18n-lib.js page.html …   apply the pass to hand-maintained pages in place
     node i18n-lib.js --prune       drop JSON keys no published page references any more
*/
const fs = require('fs'), crypto = require('crypto'), path = require('path');
const ROOT = __dirname, DIR = path.join(ROOT, 'i18n');

const DECODE = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", '#39': "'" };
const unescapeAttr = s => s.replace(/&(#39|amp|lt|gt|quot|apos);/g, (m, e) => DECODE[e]);

function readLang(code) {
  const f = path.join(DIR, code + '.json');
  if (!fs.existsSync(f)) return null;
  return JSON.parse(fs.readFileSync(f, 'utf8'));
}
function writeLang(code, data) {
  fs.mkdirSync(DIR, { recursive: true });
  const strings = {};
  for (const k of Object.keys(data.strings).sort()) strings[k] = data.strings[k];
  fs.writeFileSync(path.join(DIR, code + '.json'), JSON.stringify({ meta: data.meta, strings }, null, 2) + '\n');
}
function store() {
  // Loaded once per process, written back after each merge. en/ar are always present: the pages
  // ship with both complete, and en is the fallback every other language falls back to.
  if (!store._s) {
    const en = readLang('en') || { meta: { code: 'en', name: 'English', dir: 'ltr', locale: 'en' }, strings: {} };
    const ar = readLang('ar') || { meta: { code: 'ar', name: 'عربي', dir: 'rtl', locale: 'ar-u-nu-latn' }, strings: {} };
    store._s = { en, ar };
  }
  return store._s;
}
function keyFor(enText) {
  // The key comes from the English text, so an Arabic edit never re-keys a string. A collision
  // (same prefix, different text) lengthens the digest; it has never happened in practice.
  const digest = crypto.createHash('sha256').update(enText, 'utf8').digest('base64url');
  const { en } = store();
  for (let n = 12; n <= digest.length; n += 4) {
    const k = 'k' + digest.slice(0, n);
    if (en.strings[k] == null || en.strings[k] === enText) return k;
  }
  throw new Error('i18n key collision that even the full digest cannot separate');
}
function addPair(arText, enText) {
  const { en, ar } = store();
  const k = keyFor(enText);
  if (en.strings[k] == null) en.strings[k] = enText;
  if (ar.strings[k] == null) ar.strings[k] = arText;
  return k;
}
function flush() {
  const { en, ar } = store();
  writeLang('en', en); writeLang('ar', ar);
  writeManifest();
}
function writeManifest() {
  fs.mkdirSync(DIR, { recursive: true });
  // A language with meta.test is a test language: it is refused at runtime unless ?testlang=1, so it is
  // not offered in the manifest a visitor reads. Keeping it out here is what stops a test language
  // appearing in a production site's list of languages.
  const languages = fs.readdirSync(DIR).filter(f => /^[a-z]{2,3}\.json$/.test(f)).sort()
    .map(f => (JSON.parse(fs.readFileSync(path.join(DIR, f), 'utf8')).meta || { code: f.slice(0, -5) }))
    .filter(m => !m.test);
  fs.writeFileSync(path.join(DIR, 'languages.json'), JSON.stringify({ languages }, null, 2) + '\n');
  return languages;
}

// A marker no page text can contain by accident: the pages themselves mention window.TahsinI18n.
const RUNTIME_MARK = '/* tahsin-i18n-runtime */';
function runtimeTag() {
  return '<script>' + fs.readFileSync(path.join(ROOT, 'i18n-runtime.js'), 'utf8') + '</script>';
}

// --- the bilingual-span pass -----------------------------------------------------------------
// A scanner, not one regex: inner content can hold nested spans, so pairing has to count depth.
function extractSpans(html) {
  const tagRe = /<([a-zA-Z][a-zA-Z0-9]*)((?:"[^"]*"|'[^']*'|[^>"'])*?)>/g;
  let out = '', last = 0, m;
  const changed = { count: 0 };
  while ((m = tagRe.exec(html))) {
    const cls = /class="([^"]*)"/.exec(m[2]);
    if (!cls || !/(^|\s)ar(\s|$)/.test(cls[1])) continue;
    const tag = m[1];
    // capture the element's inner HTML with depth counting over same-named tags
    let depth = 1, i = tagRe.lastIndex, inner = null, closeRe = new RegExp('<(\\/?)' + tag + '(?:"[^"]*"|\'[^\']*\'|[^>"\'])*?>', 'g');
    closeRe.lastIndex = i;
    let cm;
    while ((cm = closeRe.exec(html))) {
      if (cm[1]) { depth--; if (!depth) { inner = html.slice(i, cm.index); closeRe.lastIndex = cm.index + cm[0].length; break; } }
      else if (!/\/>$/.test(cm[0])) depth++;
    }
    if (inner == null) continue;
    // the very next thing must be the matching .en sibling of the same tag
    const rest = html.slice(closeRe.lastIndex);
    const sib = new RegExp('^(\\s*)<' + tag + '((?:"[^"]*"|\'[^\']*\'|[^>"\'])*?)>').exec(rest);
    if (!sib) continue;
    const cls2 = /class="([^"]*)"/.exec(sib[2]);
    if (!cls2 || !/(^|\s)en(\s|$)/.test(cls2[1])) continue;
    let depth2 = 1, j = closeRe.lastIndex + sib[0].length, inner2 = null;
    const closeRe2 = new RegExp('<(\\/?)' + tag + '(?:"[^"]*"|\'[^\']*\'|[^>"\'])*?>', 'g');
    closeRe2.lastIndex = j;
    let cm2;
    while ((cm2 = closeRe2.exec(html))) {
      if (cm2[1]) { depth2--; if (!depth2) { inner2 = html.slice(j, cm2.index); closeRe2.lastIndex = cm2.index + cm2[0].length; break; } }
      else if (!/\/>$/.test(cm2[0])) depth2++;
    }
    if (inner2 == null) continue;
    // A pair can hold another pair (a link inside a table cell, say). The inner one is keyed first,
    // so both the stored text and the markup the page ships carry the inner key rather than a second
    // copy of the bilingual pair.
    const ri = extractSpans(inner), re = extractSpans(inner2);
    inner = ri.html; inner2 = re.html;
    const key = addPair(inner, inner2);
    // keep the element's other attributes and non-language classes; the Arabic stays inline as
    // the default a browser without JavaScript renders, re-synced from ar.json so the JSON wins
    // The language class stays on the element: with no JavaScript, the page still shows exactly one
    // language (the CSS hides .en when the body is not English). The runtime drops the class the
    // moment it writes dictionary text into the element, so the CSS cannot hide the text it just set.
    const keepCls = cls[1].trim();
    const attrs = m[2].replace(/\s*class="[^"]*"/, '');
    out += html.slice(last, m.index) +
      '<' + tag + (keepCls ? ' class="' + keepCls + '"' : '') + ' data-i18n="' + key + '"' + attrs + '>' + store().ar.strings[key] + '</' + tag + '>';
    changed.count++;
    last = closeRe2.lastIndex;
    tagRe.lastIndex = closeRe2.lastIndex;
  }
  return { html: out + html.slice(last), count: changed.count };
}

// --- the page title --------------------------------------------------------------------------
// <body data-t-ar="…" data-t-en="…"> is how every page carried its browser-tab title. It becomes one
// more keyed string, so a new language translates the title by translating the same file.
function extractTitle(html) {
  const m = /<body([^>]*?)data-t-ar="([^"]*)" data-t-en="([^"]*)"/.exec(html);
  if (!m) return { html, count: 0 };
  const k = addPair(unescapeAttr(m[2]), unescapeAttr(m[3]));
  // Idempotent: the key is derived from the English title, so a page that already carries it gets the
  // same one, and a page whose key was pruned gets it back.
  const stripped = html.replace(/ data-i18n-title="[^"]*"/, '');
  const m2 = /<body([^>]*?)data-t-ar="([^"]*)" data-t-en="([^"]*)"/.exec(stripped);
  if (!m2) return { html, count: 0 };
  return { html: stripped.replace(m2[0], '<body' + m2[1] + 'data-t-ar="' + m2[2] + '" data-t-en="' + m2[3] + '" data-i18n-title="' + k + '"'), count: 1 };
}

// --- the attribute passes ----------------------------------------------------------------------
function extractAttrs(html) {
  let n = 0;
  // input placeholders written as data-ph-ar / data-ph-en
  html = html.replace(/ data-ph-ar="((?:[^"&]|&(?!quot;))*)" data-ph-en="([^"]*)"/g, (m, a, e) => {
    n++; return ' data-i18n-ph="' + addPair(unescapeAttr(a), unescapeAttr(e)) + '" placeholder="' + a + '"';
  });
  // tooltip buttons written as data-ar / data-en (the .tip helper)
  html = html.replace(/ data-ar="((?:[^"&]|&(?!quot;))*)" data-en="([^"]*)"/g, (m, a, e) => {
    n++; return ' data-i18n-tip="' + addPair(unescapeAttr(a), unescapeAttr(e)) + '"';
  });
  return { html, count: n };
}

// The per-page language snippet the old pages carried between </footer> and the page scripts.
// The runtime in <head> replaces it. Only the known shape is removed, anything else is left alone.
const OLD_SNIPPET = /<script>\(function\(\)\{var l='ar';try\{var v=localStorage\.getItem\('tahsin\.lang'\);[\s\S]*?\.lang button'[\s\S]*?\}\)\(\);<\/script>/g;

// Markup inside a <script> is a JavaScript string, not page text: a helper that builds
// '<span class="ar">' + ar + '</span>' must survive the pass untouched. So every pass runs on the
// page outside its script blocks, and the script blocks are put back exactly as they were.
function outsideScripts(html, fn) {
  return html.split(/(<script[\s\S]*?<\/script>)/i).map((part, i) => (i % 2 ? part : fn(part))).join('');
}
// A region the generator owns and the layer must not key: <!--i18n-keep--> … <!--/i18n-keep--> ships
// both languages inline in the page. It exists for text that cannot go through the key files: on
// /verify the two sections about the offline verifier carry their English in the page, and keying
// them would write new strings into i18n/*.json, which is inside the signed set, every time the proof
// job rebuilds the page after signing. The marker is the generator's, never a way to keep an old
// copy of a page: the text itself lives in the generator, and the region is passed through verbatim.
const KEEP_REGION = /(<!--i18n-keep-->[\s\S]*?<!--\/i18n-keep-->)/g;
function convert(html) {
  return html.split(KEEP_REGION).map((part, i) => i % 2 ? part : outsideScripts(part, p => extractAttrs(extractTitle(extractSpans(p).html).html).html)).join('');
}

function i18nFragment(html, opts) {
  // For the shared nav/footer in nav.js: convert the bilingual spans without touching scripts.
  // A test that compares a page against the engine's own output asks for { write: false } so the
  // comparison cannot rewrite i18n/*.json.
  const out = convert(html);
  if (!opts || opts.write !== false) flush();
  return out;
}

// Hand-maintained pages already carry a CSP meta tag: after the pass changed their inline script
// set, recompute the sha256 list in place, keeping 'self', the sha384 pins and any per-page extras.
function stampCsp(html) {
  const m = /Content-Security-Policy" content="([^"]*)"/.exec(html);
  if (!m) return html;
  const hashes = [];
  html.replace(/<script(?![^>]*\ssrc=)(?:\s[^>]*)?>([\s\S]*?)<\/script>/g, (mm, body) => {
    const h = "'sha256-" + crypto.createHash('sha256').update(body, 'utf8').digest('base64') + "'";
    if (!hashes.includes(h)) hashes.push(h);
    return mm;
  });
  let csp = m[1].replace(/script-src ([^;"]*)/, (mm, list) => {
    const keep = list.split(/\s+/).filter(t => t && !t.startsWith("'sha256-"));
    return 'script-src ' + keep.concat(hashes).join(' ');
  });
  if (!/connect-src [^;"]*'self'/.test(csp)) csp = csp.replace(/connect-src ([^;"]*)/, (mm, list) => list.trim() === "'none'" ? "connect-src 'self'" : "connect-src 'self' " + list.trim());
  return html.replace(m[1], () => csp);
}

function i18nify(html, opts) {
  opts = opts || {};
  html = convert(html).replace(OLD_SNIPPET, '');
  if (!html.includes(RUNTIME_MARK)) html = html.replace('</title>', '</title>' + runtimeTag());
  flush();
  return stampCsp(html);
}

// Every page the layer keys: the generated and hand-written pages at the root, plus a hand-written
// page that lives in its own directory (island/index.html) and carries the runtime. A tool page with
// no runtime of its own is not in this list: it never named a key.
function pagesWithKeys() {
  const out = fs.readdirSync(ROOT).filter(f => f.endsWith('.html') && f !== 'tpl-main.html');
  for (const d of fs.readdirSync(ROOT, { withFileTypes: true })) {
    if (!d.isDirectory() || d.name.startsWith('.') || d.name === 'node_modules') continue;
    const f = path.join(d.name, 'index.html');
    if (fs.existsSync(path.join(ROOT, f)) && fs.readFileSync(path.join(ROOT, f), 'utf8').includes('window.TahsinI18n')) out.push(f);
  }
  return out;
}
// A page that renders its own blocks names its keys in the #kmap JSON block it reads at runtime, so
// the strings are in use even though no element carries data-i18n for them.
function keysInPage(html) {
  const keys = new Set();
  for (const m of html.matchAll(/data-i18n(?:-ph|-tip|-title)?="(k[A-Za-z0-9_-]+)"/g)) keys.add(m[1]);
  const km = /<script type="application\/json" id="kmap">([\s\S]*?)<\/script>/.exec(html);
  if (km) for (const m of km[1].matchAll(/:"(k[A-Za-z0-9_-]{12,})"/g)) keys.add(m[1]);
  return keys;
}

function prune() {
  const { en, ar } = store();
  const used = new Set();
  for (const f of pagesWithKeys()) {
    const html = fs.readFileSync(path.join(ROOT, f), 'utf8');
    for (const k of keysInPage(html)) used.add(k);
  }
  let dropped = 0;
  for (const k of Object.keys(en.strings)) if (!used.has(k)) { delete en.strings[k]; delete ar.strings[k]; dropped++; }
  flush();
  console.log('pruned ' + dropped + ' unreferenced keys, ' + used.size + ' in use');
  return dropped;
}

if (require.main === module) {
  const args = process.argv.slice(2);
  if (args[0] === '--prune') { prune(); }
  else {
    for (const f of args) {
      const before = fs.readFileSync(f, 'utf8');
      fs.writeFileSync(f, i18nify(before));
      console.log('i18n pass applied to', f);
    }
  }
}

module.exports = { i18nify, i18nFragment, stampCsp, prune, writeManifest, addPair, keyFor, store, flush, pagesWithKeys, keysInPage };
