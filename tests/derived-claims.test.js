// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// A number on a signed page that is typed goes stale without anyone touching the page. These checks
// compare what the pages say with the data the pages are built from, so a data change that was not
// followed by a regeneration fails here instead of shipping inside a signature.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

const REG = require('../src/index.js').regs.REG;
const countryOf = r => String(r.id).slice(0, 2);
const JUR_N = new Set(REG.map(countryOf)).size;
const VER_N = new Set(REG.filter(r => r.st === 'verified').map(countryOf)).size;

test('the home page counts jurisdictions from the register, not from a typed number', () => {
  const home = read('index.html');
  assert.ok(home.includes('<b>' + JUR_N + '</b><span class="ar"'),
    'the facts row does not carry the register count ' + JUR_N);
  const en = JSON.parse(read('i18n/en.json')).strings;
  assert.ok(Object.values(en).includes(JUR_N + ' jurisdictions, ' + VER_N + ' verified'),
    'the chip does not carry ' + JUR_N + ' jurisdictions, ' + VER_N + ' verified');
});

test('the FAQ states the same two numbers as the home page', () => {
  const en = JSON.parse(read('i18n/en.json')).strings;
  assert.ok(Object.values(en).some(s => s.includes('lists ' + JUR_N + ' jurisdictions, ' + VER_N + ' of them verified')),
    'the FAQ does not carry ' + JUR_N + ' jurisdictions, ' + VER_N + ' verified');
});

test('no page carries a typed jurisdiction count that disagrees with the register', () => {
  // The pattern a typed sentence leaves behind: "<digits> jurisdictions, <digits> verified".
  const bad = [];
  for (const f of fs.readdirSync(root).filter(f => f.endsWith('.html'))) {
    const text = read(f);
    for (const m of text.matchAll(/(\d+) jurisdictions?, (\d+) (?:of them )?verified/g)) {
      if (Number(m[1]) !== JUR_N || Number(m[2]) !== VER_N) bad.push(f + ': ' + m[0]);
    }
  }
  assert.deepEqual(bad, [], 'a page states a jurisdiction count the register does not support: ' + JSON.stringify(bad));
});

test('the measurement page and its English strings count leaf certificates from the CSV', () => {
  const csv = read('data/gulf-aggregate-2026-12-04.csv').split('\n');
  const head = csv[0].split(',');
  const total = csv.slice(1).find(l => l.startsWith('total,')).split(',');
  const N = Number(total[head.indexOf('endpoints_measured')]);
  const PQ = Number(total[head.indexOf('cert_pq_signed')]);
  assert.ok(N > 0, 'the CSV total row has no endpoints_measured');
  assert.ok(read('measurement.html').includes(PQ + ' من ' + N + ' شهادة موقّعة'),
    'measurement.html does not carry ' + PQ + ' of ' + N + ' from the CSV: regenerate the page');
  const en = JSON.parse(read('i18n/en.json')).strings;
  assert.ok(Object.values(en).some(s => s.includes(PQ + ' of ' + N + ' leaf certificates')),
    'no English string carries ' + PQ + ' of ' + N + ' leaf certificates: regenerate the pages and i18n');
});

// The macOS sentence: a release that carries a macOS binary must never meet a page saying there is none,
// and a page that points at the last macOS build must take that version from data, not from a constant.
const CLI_LISTED = () => read('SHA256SUMS-cli.txt').split('\n').filter(l => l && !l.startsWith('#'))
  .map(l => l.trim().split(/\s+/).pop());
const MACOS_ASSET = () => CLI_LISTED().filter(n => /macos|darwin/i.test(n))[0] || null;
const LAST_MACOS_BUILD = () => JSON.parse(read('data/cli-last-macos.json'));
const TREE_RELEASE = () => JSON.parse(read('proof/manifest.json')).release.replace(/^v/, '');
const PAGE_STRINGS = () => Object.values(JSON.parse(read('i18n/en.json')).strings).join('\n') + '\n' +
  Object.values(JSON.parse(read('i18n/ar.json')).strings).join('\n');

test('the macOS sentence follows the release record, not a typed version', () => {
  const asset = MACOS_ASSET(), last = LAST_MACOS_BUILD(), release = TREE_RELEASE(), text = PAGE_STRINGS();
  if (asset) {
    assert.ok(text.includes(asset), 'the release carries ' + asset + ' and no page names it');
    assert.ok(!/no macOS file in this release|لا يوجد ملف ماك في هذا الإصدار/i.test(text),
      'the release carries ' + asset + ' and a page still says there is no macOS file');
    assert.ok(text.includes('at release v' + release) || text.includes('بالإصدار v' + release),
      'the page does not say which release the macOS build belongs to');
  } else {
    assert.ok(text.includes(last.tag), 'no page points at the last published macOS build ' + last.tag);
    assert.ok(text.includes(last.published), 'the page does not date the last macOS build ' + last.published);
  }
});

test('no page links a macOS build that is neither this release nor the recorded last one', () => {
  const text = PAGE_STRINGS(), asset = MACOS_ASSET(), last = LAST_MACOS_BUILD(), release = TREE_RELEASE();
  const links = [...text.matchAll(/releases\/download\/(v[\d.]+)\/pqcheck-macos[^"]*/g)].map(m => m[1]);
  for (const tag of links) {
    const ok = (asset && tag === 'v' + release) || tag === last.tag;
    assert.ok(ok, 'a page links macOS build ' + tag + ', which is neither this release nor ' + last.tag);
  }
});

// A negative claim about work a run can complete is the one kind of sentence that a green run falsifies
// without anyone editing the page. What a macOS run proved lives in data/macos-run.json, and the page must
// follow it in both languages.
const MACOS_RUN = () => JSON.parse(read('data/macos-run.json'));

test('the macOS run sentence follows its record, in both languages', () => {
  const run = MACOS_RUN();
  const en = Object.values(JSON.parse(read('i18n/en.json')).strings).join('\n');
  const ar = Object.values(JSON.parse(read('i18n/ar.json')).strings).join('\n');
  if (run && run.run_id && run.proved && run.proved.length) {
    for (const [lang, text] of [['en', en], ['ar', ar]]) {
      assert.ok(text.includes(String(run.run_id)), 'the ' + lang + ' page does not name run ' + run.run_id);
      assert.ok(text.includes(run.date), 'the ' + lang + ' page does not date run ' + run.run_id);
    }
    assert.ok(!/We have not run any of this on a Mac|لم نشغّل شيئًا من هذا على جهاز ماك/i.test(en + ar),
      'a successful macOS run is recorded and a page still says none was run');
  }
});

// The trust page says how widely the tool has been tested. Those counts are a record in this repository
// (tests/corpus/cbom/corpus.json), so the sentence is read from it: add a file there and the sentence
// moves. This fails if the page and the record disagree, if the retired sentence that said no real
// scanner output had been tested comes back, or if the README's stale twin of it returns.
const CORPUS_FILES = () => JSON.parse(read('tests/corpus/cbom/corpus.json')).files;

test('the trust page counts the CBOM corpus from its record, and does not say real scanner output is untested', () => {
  const files = CORPUS_FILES(), real = files.filter(f => !f.built);
  const sources = new Set(real.map(f => f.source)).size;
  const text = PAGE_STRINGS();
  assert.ok(text.includes(files.length + ' documents, ' + real.length + ' of them real scanner output published by ' + sources + ' open-source projects'),
    'the trust page does not carry the corpus counts ' + files.length + ', ' + real.length + ', ' + sources + ': regenerate the pages');
  assert.ok(text.includes(files.length + ' \u0645\u0644\u0641\u064b\u0627\u060c ' + real.length + ' \u0645\u0646\u0647\u0627'),
    'the Arabic sentence does not carry the same two counts');
  assert.ok(!/Real scanner output has not been tested yet|\u0645\u062f\u062e\u0644\u0627\u062a \u0645\u0627\u0633\u062d\u0627\u062a \u062d\u0642\u064a\u0642\u064a\u0629 \u0644\u0645 \u062a\u064f\u062e\u062a\u0628\u0631 \u0628\u0639\u062f/.test(text),
    'a page still says real scanner output has not been tested, and the corpus is real scanner output');
  assert.ok(!/Not tested on real-world CBOM files from many scanners yet/.test(read('README.md')),
    'README still carries the sentence that contradicts its own known-limits list');
});
