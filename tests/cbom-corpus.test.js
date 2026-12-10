// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The public CBOM corpus: twelve real files from six public projects, two written here for the older
// IBM dialect, and the counts this tool produces for each one. Three things are guarded here, and the
// first two were defects found by this corpus:
//   - a parser change that moves any recorded count (the fix is scripts/corpus-cbom.js, deliberately);
//   - a CBOM that reaches the command line and comes back with no assets, because the scope gate treated
//     the file and line a scanner recorded, or the asset's own id, as a host the reader had to declare;
//   - a document that claims the IBM 1.0 dialect and is malformed, coming back as an empty asset list
//     instead of the sentence that names what is wrong with it.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), os = require('os'), path = require('path'), { spawnSync } = require('child_process');
const root = path.join(__dirname, '..'), dir = path.join(__dirname, 'corpus', 'cbom');
const corpus = JSON.parse(fs.readFileSync(path.join(dir, 'corpus.json'), 'utf8')).files;
const { M } = require('./helpers');
const P = M.parsers;
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cbom-corpus-'));

const counts = r => ({ mode: r.mode, items: (r.items || []).length, skipped: (r.items && r.items.skipped) || 0, nonCrypto: r.nonCrypto || 0 });
const doc = f => fs.readFileSync(path.join(dir, f), 'utf8');
const assets = r => (r.items || []).map(i => ({ text: i.text, type: i.type, where: i.where }));

test('every corpus file parses to the counts recorded beside it', () => {
  assert.ok(corpus.length >= 10, 'the corpus shrank to ' + corpus.length + ' files');
  for (const e of corpus) {
    const now = counts(P.parseSource(doc(e.file), { name: e.file }));
    assert.deepEqual(now, e.expected, e.file + ': the parser now produces different counts; if that is intended, run node scripts/corpus-cbom.js and say why in the commit');
  }
});

test('every corpus file names its source and a licence this repository can redistribute', () => {
  for (const e of corpus) {
    assert.match(e.licence, /^(CC0-1\.0|Apache-2\.0|MIT)/, e.file + ' carries ' + e.licence + ', which cannot be redistributed from here');
    assert.ok(e.proves && e.proves.length > 30, e.file + ' does not say what it proves');
    if (e.built) {
      // A file written here has no upstream bytes to point at, so it points at the schema it follows
      // instead, and says in its own words what was written and what was not copied. The two IBM-dialect
      // files are the only entries in this state: the project that generates that dialect is GPL-3.0 and
      // nothing from it is redistributed.
      assert.equal(e.built, true, e.file + ' is marked built with a value other than true');
      assert.match(e.schema, /^https:\/\/github\.com\/IBM\/CBOM\/blob\/[0-9a-f]{40}\/bom-1\.4-cbom-1\.0\.schema\.json$/, e.file + ' does not name the published schema at an exact commit');
      assert.match(e.schemaCommit, /^[0-9a-f]{40}$/, e.file + ' does not name the schema commit it follows');
      assert.ok(e.licenceNote && e.licenceNote.length > 60, e.file + ' does not say what it was built from and what was not copied');
    } else {
      assert.match(e.url, /^https:\/\/github\.com\/[^/]+\/[^/]+\/blob\/[0-9a-f]{40}\//, e.file + ' does not link to the exact file at the exact commit');
      assert.match(e.commit, /^[0-9a-f]{40}$/, e.file + ' does not name the commit it was taken from');
    }
  }
});

test('a CBOM imports with no host declaration, and every asset in it reaches the report', () => {
  const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(tmp, 'key.json'), NO_COLOR: '1' });
  for (const f of ['cbomkit-keycloak.json', 'qtonic-nginx.json', 'ibm-cbom-1.0-examples.json', 'ibm-cbom-1.0-forge-shape.json']) {
    const e = corpus.find(x => x.file === f);
    const out = path.join(tmp, f + '.report.json');
    const r = spawnSync(process.execPath, [path.join(root, 'cli', 'main.js'), 'import', path.join(dir, f), '--out', out], { cwd: tmp, env, encoding: 'utf8' });
    assert.ok([0, 1].includes(r.status), f + ': ' + r.stderr);
    assert.doesNotMatch(r.stderr, /no scope declared/, f + ' still demands a host declaration');
    assert.doesNotMatch(r.stderr, /outside your declaration/, f + ' still drops assets as out of scope');
    assert.match(r.stderr, /read as a CBOM/, f + ' does not say what it assumed');
    const d = JSON.parse(fs.readFileSync(out, 'utf8'));
    assert.equal(d.report.findings.length, e.expected.items, f + ' lost assets between the parser and the report');
    assert.equal(d.report.evidence[0].excluded_out_of_scope, 0, f + ' reports assets as out of scope');
  }
});

// ---- the older IBM dialect (bomFormat CBOM, specVersion 1.4-cbom-1.0) ----------------------------
// It is the dialect Santander's cryptobom-forge writes, and the point of reading it is that an IBM
// document has to come out of the reader the way a CycloneDX one does. That is asserted against a
// CycloneDX document built from the same components, not against a snapshot of today's output.

test('the IBM dialect is read, and the notice says which dialect it was read as', () => {
  const r = P.parseSource(doc('ibm-cbom-1.0-examples.json'));
  assert.equal(r.mode, 'cbom');
  assert.equal(r.dialect, '1.4-cbom-1.0');
  assert.ok(r.warnings.includes('dialect:1.4-cbom-1.0'), JSON.stringify(r.warnings));
  assert.equal(r.items.length, 10);
  assert.equal(r.items.skipped, 1, 'the secret key with no algorithm must be counted, not silently dropped');
  assert.equal(r.nonCrypto, 2);
  assert.equal(M.report.issueText('dialect:1.4-cbom-1.0', 'en'), 'Read as the IBM CBOM dialect 1.4-cbom-1.0 (bomFormat CBOM, not CycloneDX). Its different field names are read as they are: the algorithm from variant, key material from relatedCryptoMaterial, and the location from detectionContext.');
});

test('the same components in the IBM dialect and in CycloneDX produce the same asset list and the same classification', () => {
  // The IBM fixture without its certificate: a CycloneDX certificate carries its two algorithms as
  // separate components and so cannot be component-for-component the same document. The certificate is
  // compared on its own below.
  const ibm = P.parseSource(doc('ibm-cbom-1.0-examples.json'));
  const cdx = {
    bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
    components: [
      { type: 'cryptographic-asset', 'bom-ref': 'aes', name: 'AES-128-GCM', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'ae', mode: 'gcm', cryptoFunctions: ['keygen', 'encrypt', 'decrypt', 'tag'] } }, evidence: { occurrences: [{ location: 'src/crypto/aead.py' }] } },
      { type: 'cryptographic-asset', 'bom-ref': 'dil', name: 'Dilithium-5', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'signature', cryptoFunctions: ['keygen', 'sign', 'verify'] } }, evidence: { occurrences: [{ location: 'src/sign/keys.py' }] } },
      { type: 'cryptographic-asset', 'bom-ref': 'tls', name: 'TLS', cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'tls', version: '1.2', cipherSuites: [
        { name: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384' }, { name: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256' },
        { name: 'TLS_RSA_WITH_AES_256_GCM_SHA384' }, { name: 'TLS_RSA_WITH_AES_128_GCM_SHA256' }] } }, evidence: { occurrences: [{ location: 'deploy/nginx.conf' }] } },
      { type: 'cryptographic-asset', 'bom-ref': 'k1', name: 'key-1', cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key', size: 3608, format: 'PEM' } }, evidence: { occurrences: [{ location: 'deploy/tls/example.org.pub' }] } },
      { type: 'cryptographic-asset', 'bom-ref': 'k2', name: 'key@9f2c4b1e', cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'secret-key', size: 256, format: 'RAW' } }, evidence: { occurrences: [{ location: 'src/crypto/store.py' }] } },
      { type: 'library', 'bom-ref': 'openssl', name: 'openssl', version: '1.1.1q', components: [
        { type: 'cryptographic-asset', 'bom-ref': 'sha3', name: 'SHA3-256', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'hash', cryptoFunctions: ['digest'] } }, evidence: { occurrences: [{ location: 'lib/libcrypto.so' }] } }] },
      { type: 'application', 'bom-ref': 'nginx', name: 'nginx', version: '1.23.2' }
    ]
  };
  const a = P.parseSource(JSON.stringify(cdx));
  assert.equal(a.mode, 'cbom');
  const withoutCert = ibm.items.filter(i => i.type !== 'certificate');
  assert.deepEqual(assets({ items: withoutCert }), assets(a), 'the two dialects name the same components differently');
  assert.equal(ibm.items.skipped, a.items.skipped, 'the skip count differs between the dialects');
  assert.equal(ibm.nonCrypto, a.nonCrypto, 'the non-crypto count differs between the dialects');
  // The classification is what the report shows, so it is compared there and not only in the parse.
  const shown = text => {
    const x = M.analyze.analyze({ sources: [{ label: 'x', text, life: 15 }] });
    return x.list.map(i => [i.text, i.status, i.cls, i.sev]).sort();
  };
  const ibmOnly = shown(doc('ibm-cbom-1.0-examples.json')).filter(r => !/^cert-wikipedia /.test(r[0]));
  assert.deepEqual(ibmOnly, shown(JSON.stringify(cdx)));
});

test('a certificate is composed from the same two algorithms in both dialects', () => {
  const cdx = { bomFormat: 'CycloneDX', specVersion: '1.6', version: 1, components: [
    { type: 'cryptographic-asset', 'bom-ref': 'cert', name: 'cert-example', cryptoProperties: { assetType: 'certificate', certificateProperties: { signatureAlgorithmRef: 'sig', subjectPublicKeyRef: 'pk' } } },
    { type: 'cryptographic-asset', 'bom-ref': 'sig', name: 'sha256WithRSAEncryption', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'signature' } } },
    { type: 'cryptographic-asset', 'bom-ref': 'pk', name: 'prime256v1', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'key-agree' } } }] };
  const ibm = { bomFormat: 'CBOM', specVersion: '1.4-cbom-1.0', version: 1, components: [
    { type: 'crypto-asset', 'bom-ref': 'cert', name: 'cert-example', cryptoProperties: { assetType: 'certificate', certificateProperties: { certificateSignatureAlgorithm: 'sha256WithRSAEncryption', certificateAlgorithm: 'prime256v1' } } }] };
  const fromCdx = P.parseSource(JSON.stringify(cdx)).items.find(i => i.type === 'certificate');
  const fromIbm = P.parseSource(JSON.stringify(ibm)).items.filter(i => i.type === 'certificate');
  assert.equal(fromIbm.length, 1, 'the inline algorithms are part of the certificate, not assets of their own');
  assert.equal(fromIbm[0].text, fromCdx.text);
  assert.equal(fromIbm[0].roleHint, 'sig');
});

test('a document that claims the IBM dialect and is malformed fails by name, never as an empty list', () => {
  const base = { bomFormat: 'CBOM', specVersion: '1.4-cbom-1.0', version: 1 };
  const cases = [
    ['cbom-1.0-version:1.4-cbom-1.1', Object.assign({}, base, { specVersion: '1.4-cbom-1.1', components: [] }), /specVersion is 1\.4-cbom-1\.1/],
    ['cbom-1.0-version:missing', { bomFormat: 'CBOM', version: 1, components: [] }, /specVersion is missing/],
    ['cbom-1.0-malformed:components', Object.assign({}, base, { components: 'nope' }), /components is not a list/],
    ['cbom-1.0-malformed:component', Object.assign({}, base, { components: [42] }), /not an object with a name and a type/],
    ['cbom-1.0-malformed:component', Object.assign({}, base, { components: [{ type: 'crypto-asset' }] }), /not an object with a name and a type/],
    ['cbom-1.0-malformed:crypto-properties', Object.assign({}, base, { components: [{ type: 'crypto-asset', name: 'x' }] }), /has no cryptoProperties/],
    ['cbom-1.0-malformed:asset-type:hash', Object.assign({}, base, { components: [{ type: 'crypto-asset', name: 'x', cryptoProperties: { assetType: 'hash' } }] }), /assetType is outside the four values/],
    ['cbom-1.0-malformed:asset-type:weird', Object.assign({}, base, { components: [{ type: 'library', name: 'l', components: [{ type: 'crypto-asset', name: 'y', cryptoProperties: { assetType: 'weird' } }] }] }), /The value read was weird/]
  ];
  const env = Object.assign({}, process.env, { PQCHECK_KEY: path.join(tmp, 'key.json'), NO_COLOR: '1' });
  for (const [code, d, sentence] of cases) {
    const text = JSON.stringify(d);
    const r = P.parseSource(text);
    assert.equal(r.mode, 'error', code + ' was not refused: ' + JSON.stringify(counts(r)));
    assert.deepEqual(r.errors, [code], code + ': the reason it was refused is not the one recorded');
    assert.equal((r.items || []).length, 0);
    const en = M.report.issueText(code, 'en'), ar = M.report.issueText(code, 'ar');
    assert.match(en, sentence, code + ': the English sentence does not name the fault');
    assert.match(en, /Nothing from this source was analysed/, code + ': the sentence does not say nothing was analysed');
    assert.ok(ar && ar !== code && /[ء-ي]/.test(ar), code + ': no Arabic sentence');
    // and the command line refuses the same document by name, without asking for a host declaration
    const bad = path.join(tmp, 'bad-' + code.replace(/[^a-z0-9.-]/gi, '_') + '.json'), out = path.join(tmp, 'never.json');
    fs.writeFileSync(bad, text);
    const c = spawnSync(process.execPath, [path.join(root, 'cli', 'main.js'), 'import', bad, '--out', out], { cwd: tmp, env, encoding: 'utf8' });
    assert.notEqual(c.status, 0, code + ': the CLI accepted a malformed IBM document');
    assert.match(c.stderr, sentence, code + ': the CLI does not print the sentence that names the fault');
    assert.match(c.stderr, /No report was written/);
    assert.doesNotMatch(c.stderr, /no scope declared/, code + ': the CLI asked for a host declaration instead');
    assert.ok(!fs.existsSync(out), code + ': a refused document still produced a report');
  }
});

test('an IBM document with no version field is read and says so, because its assets are readable', () => {
  const d = { bomFormat: 'CBOM', specVersion: '1.4-cbom-1.0', components: [{ type: 'crypto-asset', name: 'AES', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { variant: 'AES-128-GCM' } } }] };
  const r = P.parseSource(JSON.stringify(d));
  assert.equal(r.mode, 'cbom');
  assert.deepEqual(r.items.map(i => i.text), ['AES-128-GCM']);
  assert.ok(r.warnings.includes('no-doc-version'), JSON.stringify(r.warnings));
  assert.match(M.report.issueText('no-doc-version', 'en'), /no version field/);
});

// The documentation said "CycloneDX CBOM as JSON (1.6 and 1.7)" on three surfaces after the reader
// learned the IBM 1.0 dialect, and the site's own rule is that a page which understates what the tool
// reads is the same defect as one that overstates it. A count of example files goes stale with the next
// corpus change, so the pages name the corpus record instead of a number.
test('the pages that describe accepted inputs name the IBM 1.0 dialect', () => {
  for (const f of ['gen-pages.js', 'learn-pages.js', 'README.md']) {
    const text = fs.readFileSync(path.join(root, f), 'utf8');
    assert.ok(/IBM CBOM 1\.0/.test(text), f + ' lists the CBOM inputs without naming the IBM 1.0 dialect the tool reads');
    assert.ok(!/7 example files from the CycloneDX repository|10 real CBOM files/.test(text),
      f + ' still quotes a corpus count that moves with every corpus change');
  }
  // A key is derived from its English text, so the generated pages carry a sentence only if gen-pages ran.
  for (const lang of ['en', 'ar']) {
    const strings = JSON.parse(fs.readFileSync(path.join(root, 'i18n', lang + '.json'), 'utf8')).strings;
    const hits = Object.values(strings).filter(v => /IBM CBOM 1\.0/.test(v));
    assert.ok(hits.length >= 2, lang + ': the documentation entry and the FAQ answer do not both name the dialect');
    assert.ok(hits.some(v => /cryptobom-forge/.test(v)), lang + ': the pages do not say which generator writes the dialect');
  }
  for (const f of ['docs.html', 'faq.html']) {
    assert.match(fs.readFileSync(path.join(root, f), 'utf8'), /IBM CBOM 1\.0/, f + ' does not carry the sentence: run node gen-pages.js');
  }
});
