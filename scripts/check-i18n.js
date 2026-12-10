// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Build check for the language layer. Fails the build instead of shipping a page that quietly lost
// its translations. Run after the generators: node scripts/check-i18n.js
//
// What it refuses, and why each one is a real defect rather than tidiness:
// - a published page with no language runtime: every string on it would be frozen in Arabic.
// - a page still carrying the old hand-written bilingual markup (a <span class="ar"> next to its
//   <span class="en"> sibling, or a data-ph-ar/data-ar attribute pair) outside a script: that string
//   never reached the JSON files, so no new language can translate it. This is the check that makes
//   the layer hold for pages added later: a page written the old way fails here.
// - a key a page names that is missing from en.json or ar.json: the page would render its shipped
//   Arabic and never change, or fall back silently.
// - en.json and ar.json disagreeing on their key set: one of the two complete languages is not
//   complete.
// - a language listed in i18n/languages.json with no i18n/<code>.json file.
//
// A string the JavaScript builds at runtime is not covered by this check; i18n.html says so and says
// which files those are.
const fs = require('fs'), path = require('path');
const ROOT = path.join(__dirname, '..');
const problems = [];

const pages = fs.readdirSync(ROOT).filter(f => f.endsWith('.html') && f !== 'tpl-main.html').sort()
  // A hand-written page in its own directory that opts into the layer is checked like any other page.
  // A tool page that carries no runtime of its own is not: it names no key, and the layer never
  // claims it.
  .concat(fs.readdirSync(ROOT, { withFileTypes: true })
    .filter(d => d.isDirectory() && !d.name.startsWith('.') && d.name !== 'node_modules')
    .map(d => d.name + '/index.html')
    .filter(f => fs.existsSync(path.join(ROOT, f)) && fs.readFileSync(path.join(ROOT, f), 'utf8').includes('window.TahsinI18n')));
const en = JSON.parse(fs.readFileSync(path.join(ROOT, 'i18n/en.json'), 'utf8')).strings;
const ar = JSON.parse(fs.readFileSync(path.join(ROOT, 'i18n/ar.json'), 'utf8')).strings;

// Script bodies are not page text: they build markup at runtime, and what they build is the
// documented gap. Strip them before looking for leftover bilingual markup.
const withoutScripts = html => html.replace(/<script[\s\S]*?<\/script>/gi, '<script></script>');

const PAIR = /class="[^"]*\bar\b[^"]*"[^>]*>(?:[^<]|<(?!\/span>))*<\/span>\s*<span class="[^"]*\ben\b[^"]*"/g;
const PH = /\sdata-ph-ar="/g;
const TIP = /\sdata-ar="[^"]*"\s+data-en="/g;
// The generator's own regions are exempt here for the same reason the language layer exempts them: a
// sentence that changes at the signature (verify.html's list of files the last signature does not cover
// yet) cannot live in the JSON files the signature covers, so it ships as a bilingual pair the language
// CSS switches. Everything outside those markers still has to go through the layer.
const KEEP = /<!--i18n-keep-->[\s\S]*?<!--\/i18n-keep-->/g;

const used = new Set();
for (const f of pages) {
  const html = fs.readFileSync(path.join(ROOT, f), 'utf8');
  const body = withoutScripts(html).replace(KEEP, '');
  if (!html.includes('window.TahsinI18n')) problems.push(f + ': no language runtime in the page');
  const pairs = body.match(PAIR);
  if (pairs) problems.push(f + ': ' + pairs.length + ' hand-written ar/en pair(s) outside a script; write them through the layer so the text reaches i18n/*.json');
  const ph = body.match(PH);
  if (ph) problems.push(f + ': ' + ph.length + ' data-ph-ar attribute(s) left; they belong in the language file');
  const tip = body.match(TIP);
  if (tip) problems.push(f + ': ' + tip.length + ' data-ar/data-en attribute pair(s) left; they belong in the language file');
  for (const m of html.matchAll(/data-i18n(?:-ph|-tip|-title)?="(k[A-Za-z0-9_-]+)"/g)) {
    used.add(m[1]);
    if (en[m[1]] == null) problems.push(f + ': key ' + m[1] + ' is missing from i18n/en.json');
    if (ar[m[1]] == null) problems.push(f + ': key ' + m[1] + ' is missing from i18n/ar.json');
  }
  // A page that renders its own blocks names its keys in the #kmap block it reads at runtime.
  const kmap = /<script type="application\/json" id="kmap">([\s\S]*?)<\/script>/.exec(html);
  if (kmap) for (const m of kmap[1].matchAll(/:"(k[A-Za-z0-9_-]{12,})"/g)) {
    used.add(m[1]);
    if (en[m[1]] == null) problems.push(f + ': key ' + m[1] + ' (from #kmap) is missing from i18n/en.json');
    if (ar[m[1]] == null) problems.push(f + ': key ' + m[1] + ' (from #kmap) is missing from i18n/ar.json');
  }
}

const enKeys = Object.keys(en).sort(), arKeys = Object.keys(ar).sort();
const onlyEn = enKeys.filter(k => ar[k] == null), onlyAr = arKeys.filter(k => en[k] == null);
if (onlyEn.length) problems.push(onlyEn.length + ' key(s) in en.json with no Arabic, for example ' + onlyEn.slice(0, 3).join(', '));
if (onlyAr.length) problems.push(onlyAr.length + ' key(s) in ar.json with no English, for example ' + onlyAr.slice(0, 3).join(', '));

const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'i18n/languages.json'), 'utf8')).languages;
for (const l of manifest) {
  if (!fs.existsSync(path.join(ROOT, 'i18n', l.code + '.json'))) problems.push('i18n/languages.json lists ' + l.code + ' but i18n/' + l.code + '.json does not exist');
  if (!l.name || !l.dir) problems.push('i18n/languages.json entry ' + l.code + ' needs a name and a dir');
}

if (problems.length) {
  console.error('language layer: ' + problems.length + ' problem(s)');
  for (const p of problems) console.error('  - ' + p);
  process.exit(1);
}
const unused = enKeys.filter(k => !used.has(k));
console.log('language layer ok: ' + pages.length + ' pages keyed, ' + used.size + ' keys in use, ' +
  enKeys.length + ' strings in en/ar, ' + manifest.length + ' language(s)' + (unused.length ? ', ' + unused.length + ' key(s) no page names (run node i18n-lib.js --prune)' : ''));
