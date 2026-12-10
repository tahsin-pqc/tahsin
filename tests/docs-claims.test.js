// Documentation must describe artifacts that exist today. Two defects came from these pages: an
// install command naming a .deb no release carries, and a route pointing at a verifier that no
// published release contains, next to a count that had drifted. These checks hold both.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const manifest = JSON.parse(read('proof/manifest.json'));
const release = String(manifest.release || '').replace(/^v/, '');
// The tree version, for the sentences a page writes about the release it is building. The signed
// release and the tree are two different numbers between a bump and a re-signing.
const treeVersion = JSON.parse(read('package.json')).version;

test('the signed release names a version, and the install docs use that package name', () => {
  assert.match(release, /^\d+\.\d+\.\d+$/, 'proof/manifest.json must name its release');
  for (const f of ['docs/INSTALL.md', 'cli/INSTALL.md', 'cli/README.md']) {
    const doc = read(f);
    assert.ok(!/pqcheck_<version>_all\.deb/.test(doc),
      f + ' still uses a .deb placeholder: a reader cannot install a placeholder');
    assert.ok(doc.includes('pqcheck_' + release + '_all.deb'),
      f + ' must name pqcheck_' + release + '_all.deb, the package the signed release carries');
  }
});

// The README quoted "236 files verified", "138 entries", "2075 keys in use" and "858 tests with 858
// passing" while the tree it shipped in ran 890. A count in a document is stale the moment the next
// commit lands, so the document states the shape and leaves the numbers to the command that prints them.
test('the README does not quote counts that move with every commit', () => {
  const doc = read('README.md');
  for (const [re, what] of [
    [/\b\d+ tests with \d+ passing\b/, 'a test count'],
    [/\breports \d+ files verified\b/, 'a verified-file count'],
    [/\b\d+ keys in use\b/, 'an i18n key count'],
    [/\ball \d+ published files\b/, 'a published-file count'],
    [/\blog chain of \d+ entries\b/, 'a log-entry count'],
  ]) {
    assert.ok(!re.test(doc), 'README.md quotes ' + what + ': the command prints it, the document must not');
  }
});

// The installer one-liner is the first command a reader runs, and for three releases it named v1.29.33
// and v1.29.37 while the .deb lines beside it were rewritten. The documented command installed 1.29.32 -
// eleven releases old - and its checksum passed, because the stale installer bakes its own version and
// says so honestly. scripts/sync-install-docs.mjs now rewrites every release-asset URL to the release
// being published; this fails when a document names another one.
test('every release-asset URL in the install docs names the release being published', () => {
  for (const f of ['docs/INSTALL.md', 'cli/INSTALL.md', 'cli/README.md']) {
    const doc = read(f);
    const named = [...doc.matchAll(/releases\/download\/v(\d+\.\d+\.\d+)\//g)].map(m => m[1]);
    assert.ok(named.length > 0, f + ' names no release asset at all: a reader has nothing to download');
    const wrong = [...new Set(named)].filter(v => v !== release);
    assert.deepEqual(wrong, [], f + ' sends a reader to v' + wrong.join(', v') + ' while the release being published is v' + release);
    for (const m of doc.matchAll(/No macOS file in v(\d+\.\d+\.\d+)|v(\d+\.\d+\.\d+) carries no macOS file/g)) {
      const v = m[1] || m[2];
      assert.equal(v, release, f + ' says the macOS build is missing from v' + v + ', but the release being published is v' + release);
    }
  }
});

// v1.29.33 shipped a signed SHA256SUMS-cli.txt that named the previous release's .deb, because the list
// was written by a build that ran after the signing and could only describe the build before it. The
// release job now attaches the bytes the list describes, refuses a digest that disagrees, and refuses a
// tag whose version and .deb line disagree. This is the tree-side half: the list must name a package the
// release it ships with actually carries.
//
// The tree says which of two states it is in. Between releases the list describes the signed release in
// proof/manifest.json, and the tree builds a newer package than any release carries, so the list must not
// name the tree's package yet. When cli/release-build.json names this tree's version, the prepared bytes
// are in and this is the commit that gets signed: the list must name this tree's package, and a list
// naming anything else fails here instead of at the release.
test('the committed CLI checksum list names the package its release carries', () => {
  const record = fs.existsSync(path.join(ROOT, 'cli/release-build.json'))
    ? JSON.parse(read('cli/release-build.json')) : null;
  let expected = release;
  if (record) {
    assert.match(String(record.run_id || ''), /^\d+$/, 'cli/release-build.json must name the run that built the bytes');
    assert.match(String(record.version || ''), /^\d+\.\d+\.\d+$/, 'cli/release-build.json must name its version');
    if (record.version === treeVersion) {
      expected = treeVersion; // prepared for this tree: the list must describe this tree's package
    } else {
      assert.equal(record.version, release,
        'cli/release-build.json names ' + record.version + ', which is neither this tree (' + treeVersion +
        ') nor the published release (' + release + ')');
    }
  }
  const lines = read('SHA256SUMS-cli.txt').trim().split('\n');
  assert.ok(lines.length >= 6, 'the list should name every CLI artifact, found ' + lines.length);
  for (const line of lines) {
    assert.match(line, /^[0-9a-f]{64}  [A-Za-z0-9._-]+$/, 'not a sha256sum line: ' + line);
  }
  const names = lines.map(l => l.slice(66));
  const debs = names.filter(n => n.endsWith('.deb'));
  assert.equal(debs.length, 1, 'exactly one .deb belongs in the list: ' + debs.join(', '));
  assert.equal(debs[0], 'pqcheck_' + expected + '_all.deb',
    'the list names ' + debs[0] + ' but it must name pqcheck_' + expected + '_all.deb: ' +
    (expected === treeVersion
      ? "cli/release-build.json prepares this tree for release, so the list must describe this tree's package"
      : 'it must describe the release that is published, not a build of this tree'));
});

test('VERIFY.md leaves the mismatch count to the tool instead of typing one', () => {
  const doc = read('docs/VERIFY.md');
  assert.ok(!/\b\d+ mismatched\b/.test(doc),
    'the mismatched count changes with every commit, so the document must not quote one');
  assert.match(doc, /<n> mismatched, <m> missing of <count>/, 'the example must keep the shape the tool prints');
  assert.ok(!/file \S+ — bytes do not match the manifest/.test(doc),
    'the verifier prints no line per file: the manifest-files line carries the count');
  assert.match(doc, /<n> file\(s\) the manifest does not list/,
    'the unrecorded-file line the tool prints is not the one the example shows');
});

test('VERIFY.md says which releases carry the offline verifier', () => {
  const doc = read('docs/VERIFY.md');
  assert.match(doc, /in every release since v1\.29\.32/i,
    'route 2 must name the releases that carry the verifier, and the one release that does not');
  assert.match(doc, /--allow-extra/, 'the source-checkout recipe needs the flag that makes it run');
});

test('every verify-offline path VERIFY.md names exists in this tree', () => {
  const doc = read('docs/VERIFY.md');
  const named = [...new Set(doc.match(/verify-offline\/[A-Za-z0-9._-]+/g) || [])];
  assert.ok(named.length >= 3, 'the document should name the verifier, its dependency list and an anchor');
  for (const p of named) {
    assert.ok(fs.existsSync(path.join(ROOT, p)), p + ' is named in docs/VERIFY.md and does not exist');
  }
});

test('the /verify page names the releases that carry the five verifier files', () => {
  const html = read('verify.html');
  assert.match(html, /These five files live under verify-offline\/ in the repository/i,
    'the page must say where the five verifier files live');
  assert.match(html, /in the source archive GitHub builds for each tag/i,
    'the page must say the source archive carries them');
  assert.match(html, /The v1\.29\.34 release assets do not include them/i,
    'the page must say which release assets do not carry them');
  assert.match(html, /--allow-extra/, 'the page must show the flag a source checkout needs');
});

const en = JSON.parse(read('i18n/en.json')).strings;
const ar = JSON.parse(read('i18n/ar.json')).strings;
const SURFACES = ['learn-pages.js', 'trust.html', 'i18n/en.json', 'i18n/ar.json'];

test('no page links to the SBOM under releases/latest/download', () => {
  // The file was never published there: the link answered 404 under a claim that every release had it.
  const bad = SURFACES.filter(f => read(f).includes('releases/latest/download/tahsin.cdx.json'));
  assert.deepEqual(bad, [], 'dead SBOM link is back in: ' + bad.join(', '));
});

test('nothing claims the SBOM is attached to every release', () => {
  const claims = ['attached to every release', 'مرفق بكل إصدار', 'from the newest release', 'من أحدث إصدار'];
  const bad = [];
  for (const f of SURFACES) {
    const text = read(f);
    for (const c of claims) if (text.includes(c)) bad.push(f + ': ' + c);
  }
  assert.deepEqual(bad, [], bad.join(' | '));
});

test('the SBOM sentence says what is true today, in both languages', () => {
  const key = Object.keys(en).find(k => en[k].startsWith('<b>CycloneDX 1.6 SBOM</b>'));
  assert.ok(key, 'the SBOM sentence is missing from en.json');
  assert.ok(ar[key], 'the SBOM sentence has no Arabic');
  for (const [lang, text] of [['en', en[key]], ['ar', ar[key]]]) {
    // v1.29.35 is a published release whose assets carry tahsin.cdx.json (36,819 bytes, release API,
    // 2026-12-09), and that release's provenance bundle covers the file. The link must stay pinned to a
    // published release, never "latest".
    assert.match(text, /v1\.29\.35/, lang + ': the release whose asset carries the SBOM is not named');
    assert.match(text, /36,819/, lang + ': the published SBOM size is not named');
    assert.match(text, /make-sbom\.mjs/, lang + ': the generator is not named');
  }
  // The only release link is one that exists; it is pinned to v1.29.35, never to "latest".
  const links = [...en[key].matchAll(/releases\/([^"]+)"/g)].map(m => m[1]);
  assert.deepEqual(links, ['download/v1.29.35/tahsin.cdx.json'], 'the SBOM link is not the pinned, published asset');
});

test('the SLSA sentence names the published bundles and what each one covers', () => {
  // v1.29.35 publishes cli.intoto.jsonl (7 CLI subjects) and tahsin-v1.29.35.intoto.jsonl (index.html,
  // tahsin.cdx.json, tahsin.mjs), and the attestations API answers 200 with one attestation for the
  // digest of each of those ten files (release API and attestations API, 2026-12-09). The sentence must
  // describe that release, not the 404 the API gave for the release before it.
  const key = Object.keys(en).find(k => en[k].startsWith('<b>SLSA build provenance</b>'));
  assert.ok(key && ar[key], 'the SLSA sentence is missing from en.json or ar.json');
  for (const [lang, text] of [['en', en[key]], ['ar', ar[key]]]) {
    assert.match(text, /cli\.intoto\.jsonl/, lang + ': the CLI bundle is not named');
    assert.match(text, /tahsin-v1\.29\.35\.intoto\.jsonl/, lang + ': the site bundle is not named');
    assert.match(text, /pqcheck\.js/, lang + ': the covered CLI file is not named');
    assert.match(text, /200/, lang + ': the answer the API gives is not stated');
    assert.ok(!/404/.test(text), lang + ': the sentence still reports the old 404');
  }
});

test('the corrected sentences are the ones the page carries', () => {
  // A key is derived from its English text, so a stale key means a page still shows the old sentence.
  const trust = read('trust.html');
  const sbomKey = Object.keys(en).find(k => en[k].startsWith('<b>CycloneDX 1.6 SBOM</b>'));
  const slsaKey = Object.keys(en).find(k => en[k].startsWith('<b>SLSA build provenance</b>'));
  assert.ok(trust.includes('data-i18n="' + sbomKey + '"'), 'trust.html does not carry the corrected SBOM key');
  assert.ok(trust.includes('data-i18n="' + slsaKey + '"'), 'trust.html does not carry the corrected SLSA key');
});

test('no page says every release carries an SBOM or a build attestation', () => {
  // The Scorecard paragraph said it two paragraphs below the corrected text on the same page: the page
  // said the current release carries no SBOM, and then that every release carries one. Either language,
  // anywhere on the site, is a failure: the release page is the evidence, and it disagrees.
  const claims = ['every release carries', 'all releases carry', 'every release has a CycloneDX', 'كل إصدار يحمل', 'كل الإصدارات تحمل', 'كل إصدار فيه SBOM'];
  const surfaces = fs.readdirSync(ROOT).filter(f => f.endsWith('.html')).concat(['learn-pages.js', 'gen-pages.js', 'i18n/en.json', 'i18n/ar.json']);
  const bad = [];
  for (const f of surfaces) {
    const text = read(f);
    for (const c of claims) if (text.includes(c)) bad.push(f + ': ' + c);
  }
  assert.deepEqual(bad, [], bad.join(' | '));
});
