// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// tahsin.cdx.json is a claim about this tree: these components, these files, these bytes. These tests
// hold it to the tree, so the file cannot describe code the repository does not ship or a hash the
// files no longer have.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), crypto = require('crypto'), os = require('os'), cp = require('child_process');
const ROOT = path.join(__dirname, '..');
const BOM = JSON.parse(fs.readFileSync(path.join(ROOT, 'tahsin.cdx.json'), 'utf8'));
const sha256 = f => crypto.createHash('sha256').update(fs.readFileSync(path.join(ROOT, f))).digest('hex');

test('tahsin.cdx.json declares CycloneDX 1.6', () => {
  assert.equal(BOM.bomFormat, 'CycloneDX');
  assert.equal(BOM.specVersion, '1.6');
  assert.match(BOM.serialNumber, /^urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-a[0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.equal(BOM.metadata.component.name, 'tahsin');
  assert.equal(BOM.metadata.component.version, JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version);
});

test('every hash in tahsin.cdx.json is the hash of the file the tree ships', () => {
  const bad = [];
  for (const c of BOM.components) {
    const paths = c.properties.filter(p => p.name === 'tahsin:path').map(p => p.value);
    assert.equal(paths.length, c.hashes.length, c.name + ': one path per hash');
    paths.forEach((p, i) => {
      if (!fs.existsSync(path.join(ROOT, p))) return bad.push(c.name + ': ' + p + ' is listed and missing');
      if (sha256(p) !== c.hashes[i].content) bad.push(c.name + ': ' + p + ' does not match its hash');
    });
  }
  assert.deepEqual(bad, [], bad.join(' | '));
});

test('every third-party file in the tree is in tahsin.cdx.json', () => {
  // The bill of materials is only worth something if it is complete: a vendored file the list omits is
  // code that ships with no entry. The three exemptions are the vendoring metadata and the bundle this
  // repository builds from the vendored sources, none of which is a separate upstream component.
  const NOT_A_COMPONENT = ['vendor/noble/MANIFEST.json', 'vendor/noble/package.json', 'vendor/noble/tahsin-dsa.bundle.js'];
  const listed = new Set(BOM.components.flatMap(c => c.properties.filter(p => p.name === 'tahsin:path').map(p => p.value)));
  const shipped = [];
  const walk = dir => {
    for (const f of fs.readdirSync(path.join(ROOT, dir))) {
      const rel = dir + '/' + f;
      if (fs.statSync(path.join(ROOT, rel)).isDirectory()) walk(rel); else shipped.push(rel);
    }
  };
  walk('vendor');
  for (const f of fs.readdirSync(path.join(ROOT, 'fonts'))) if (f.endsWith('.woff2')) shipped.push('fonts/' + f);
  const missing = shipped.filter(f => !listed.has(f) && !NOT_A_COMPONENT.includes(f));
  assert.deepEqual(missing, [], 'ships without a bill-of-materials entry: ' + missing.join(', '));
});

test('tahsin.cdx.json is what scripts/make-sbom.mjs writes for this tree', () => {
  // A hand edit to the file would pass every check above; this one fails unless the generator produces
  // these exact bytes. SBOM_OUT points the generator at a temporary file, so the tree is not written.
  const out = path.join(os.tmpdir(), 'sbom-check-' + process.pid + '.json');
  try {
    cp.execFileSync(process.execPath, ['scripts/make-sbom.mjs'], { cwd: ROOT, env: { ...process.env, SBOM_OUT: out }, stdio: ['ignore', 'ignore', 'pipe'] });
    assert.equal(fs.readFileSync(out, 'utf8'), fs.readFileSync(path.join(ROOT, 'tahsin.cdx.json'), 'utf8'), 'tahsin.cdx.json is not what the generator writes: re-run node scripts/make-sbom.mjs');
  } finally {
    if (fs.existsSync(out)) fs.unlinkSync(out);
  }
});

test('the pinned SBOM epoch is the one packaging/build-deb.sh stamps the package with', () => {
  // One release date, two artefacts. If these ever drift, the .deb and the bill of materials would
  // describe the same tree on different days, and each would still look right on its own.
  const sh = fs.readFileSync(path.join(ROOT, 'packaging', 'build-deb.sh'), 'utf8');
  const shM = /SOURCE_DATE_EPOCH:=(\d+)/.exec(sh);
  assert.ok(shM, 'packaging/build-deb.sh no longer pins SOURCE_DATE_EPOCH');
  const gen = fs.readFileSync(path.join(ROOT, 'scripts', 'make-sbom.mjs'), 'utf8');
  const genM = /SOURCE_DATE_EPOCH = (\d+)/.exec(gen);
  assert.ok(genM, 'scripts/make-sbom.mjs no longer pins SOURCE_DATE_EPOCH');
  assert.equal(genM[1], shM[1], 'the bill of materials and the .deb would carry different release dates');
  assert.equal(BOM.metadata.timestamp, new Date(Number(genM[1]) * 1000).toISOString().replace(/\.000Z$/, 'Z'),
    'tahsin.cdx.json does not carry the pinned date');
});

test('the generator writes the committed bytes in a copy with no .git', () => {
  // The failure this measures: the timestamp used to come from `git log -1`, so a copy without .git
  // wrote a different file, and a tree with .git wrote the previous commit's date, which is stale the
  // moment the file is committed. The bill of materials is a claim about files, so it has to be
  // computable from the files alone. This runs the generator in a directory that holds only the
  // inputs it reads, and no version-control metadata at all.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-sbom-nogit-'));
  try {
    for (const p of ['package.json', 'vendor', 'fonts', path.join('scripts', 'make-sbom.mjs')]) {
      fs.cpSync(path.join(ROOT, p), path.join(dir, p), { recursive: true });
    }
    assert.equal(fs.existsSync(path.join(dir, '.git')), false, 'the copy under test has git metadata');
    cp.execFileSync(process.execPath, ['scripts/make-sbom.mjs'], { cwd: dir, stdio: ['ignore', 'ignore', 'pipe'] });
    assert.equal(fs.readFileSync(path.join(dir, 'tahsin.cdx.json'), 'utf8'), fs.readFileSync(path.join(ROOT, 'tahsin.cdx.json'), 'utf8'),
      'the bill of materials is not computable from the files alone: a copy with no .git writes different bytes');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
