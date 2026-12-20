// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The coverage report: what a document answers, what it never mentions, and what each verdict rests on.
// The reference documents are the published PQC TLS Key-Exchange Regression Dataset v2.0.0 (see
// tests/fixtures/cbom-coverage/NOTICE.md). They are a real document that answers three of nine
// questions, which is exactly the case this feature exists for.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path'), { spawnSync } = require('child_process');
const { M, root } = require('./helpers');
const dir = path.join(__dirname, 'fixtures', 'cbom-coverage');
const read = f => fs.readFileSync(path.join(dir, f), 'utf8');
const analyze = text => M.analyze.analyze({ sources: [{ label: 't', text }] });

test('the reference documents answer three of nine, and the build check agrees', () => {
  const r = spawnSync(process.execPath, [path.join(root, 'scripts', 'check-coverage.js')], { encoding: 'utf8' });
  assert.equal(r.status, 0, r.stderr || r.stdout);
  const a = analyze(read('1.7/KX-01.json'));
  assert.equal(a.coverage.answered, 3);
  assert.equal(a.coverage.total, 9);
  assert.equal(a.coverage.verdict, 'partial');
  assert.deepEqual(a.coverage.silent, ['suites', 'certs', 'keys', 'sigs', 'source', 'confidence']);
});

test('the fixture is the published dataset and says so', () => {
  const notice = fs.readFileSync(path.join(dir, 'NOTICE.md'), 'utf8');
  assert.match(notice, /10\.5281\/zenodo\.24372079/, 'the NOTICE must name the DOI the files came from');
  assert.match(notice, /CC BY 4\.0/, 'the NOTICE must name the licence the files are redistributed under');
  assert.match(notice, /Modifications: none/, 'the NOTICE must say whether the files were changed');
});

test('silence is never a pass: a thin document cannot produce a clean verdict', () => {
  const a = analyze(read('1.7/KX-01.json'));
  assert.equal(a.counts.P0 + a.counts.P1 + a.counts.P2 + a.counts.P3, 0, 'the priorities are unchanged: this document lists no risky algorithm');
  const panel = M.coverage.panelHTML(a.coverage, 'en');
  assert.match(panel, /The verdict is partial/);
  for (const id of a.coverage.silent) assert.ok(panel.includes(M.coverage.LABEL(id, 'en')), 'the panel must name ' + id);
  // The asset's own line says what the verdict does not cover, and what to go and get.
  const item = a.list[0];
  const basis = M.coverage.basisFor(item, a.coverage);
  assert.ok(basis.gaps.includes('suites'), 'a protocol verdict that does not know the cipher suites must say so');
  assert.match(M.coverage.changeFor(item, a.coverage, 'en'), /Cipher suites is not in this document/);
});

test('a stated negative is not silence, and the two endpoints do not read the same', () => {
  const neg = analyze(read('1.7/KX-01.json')), pos = analyze(read('1.7/KX-02.json'));
  const kex = a => a.coverage.questions.find(q => q.id === 'kex');
  assert.equal(kex(neg).state, 'stated-absent');
  assert.equal(kex(pos).state, 'answered');
  assert.ok(kex(neg).neg >= 5, 'KX-01 states five groups observed absent');
  assert.match(M.coverage.panelHTML(neg.coverage, 'en'), /states that no post-quantum group is offered/);
  assert.doesNotMatch(M.coverage.panelHTML(pos.coverage, 'en'), /states that no post-quantum group is offered/);
});

test('coverage is read from the document, not asserted: adding a construct answers its question', () => {
  const doc = JSON.parse(read('1.7/KX-01.json'));
  assert.equal(analyze(JSON.stringify(doc)).coverage.questions.find(q => q.id === 'suites').state, 'silent');
  doc.components[1].cryptoProperties.protocolProperties.cipherSuites = [{ name: 'TLS_AES_128_GCM_SHA256' }];
  const after = analyze(JSON.stringify(doc));
  assert.equal(after.coverage.questions.find(q => q.id === 'suites').state, 'answered');
  assert.equal(after.coverage.answered, 4);
});

test('a document that answers every question is complete, and its assets say nothing is missing', () => {
  const full = {
    bomFormat: 'CycloneDX', specVersion: '1.7', version: 1,
    metadata: { component: { type: 'application', name: 'edge.example', 'bom-ref': 'root' }, timestamp: '2026-12-18T00:00:00Z' },
    components: [
      { type: 'cryptographic-asset', 'bom-ref': 'tls', name: 'edge.example:443',
        cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'tls', version: '1.3', cipherSuites: [{ name: 'TLS_AES_128_GCM_SHA256', algorithms: ['aes'] }], cryptoRefArray: ['x25519mlkem768'] } },
        evidence: { confidence: 0.9, occurrences: [{ location: 'edge.example:443' }] } },
      { type: 'cryptographic-asset', 'bom-ref': 'x25519mlkem768', name: 'X25519MLKEM768',
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'kem', parameterSetIdentifier: '768' } } },
      { type: 'cryptographic-asset', 'bom-ref': 'aes', name: 'AES-256-GCM',
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'block-cipher', parameterSetIdentifier: '256' } } },
      { type: 'cryptographic-asset', 'bom-ref': 'cert', name: 'edge.example cert',
        cryptoProperties: { assetType: 'certificate', certificateProperties: { subjectName: 'edge.example', signatureAlgorithmRef: 'sig', subjectPublicKeyRef: 'key' } } },
      { type: 'cryptographic-asset', 'bom-ref': 'sig', name: 'ECDSA-P256',
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'signature', parameterSetIdentifier: 'P-256' } } },
      { type: 'cryptographic-asset', 'bom-ref': 'key', name: 'ECDSA public key',
        cryptoProperties: { assetType: 'related-crypto-material', relatedCryptoMaterialProperties: { type: 'public-key', size: 256 } } }
    ]
  };
  const a = analyze(JSON.stringify(full));
  assert.equal(a.coverage.answered, 9, 'answered: ' + a.coverage.questions.filter(q => q.state === 'silent').map(q => q.id).join(','));
  assert.equal(a.coverage.verdict, 'complete');
  assert.match(M.coverage.panelHTML(a.coverage, 'en'), /The verdict is complete/);
  const proto = a.list.find(i => i.type === 'protocol');
  assert.deepEqual(M.coverage.basisFor(proto, a.coverage).gaps, []);
  assert.match(M.coverage.changeFor(proto, a.coverage, 'en'), /Nothing missing for this verdict/);
});

test('a plain scanner export names what it cannot answer', () => {
  const a = analyze(fs.readFileSync(path.join(root, 'sample-scan.txt'), 'utf8'));
  assert.equal(a.coverage.verdict, 'partial');
  assert.ok(a.coverage.silent.includes('source'), 'a pasted scan does not say which system it came from');
  assert.ok(a.coverage.silent.includes('confidence'));
  assert.ok(!a.coverage.silent.includes('kex'), 'the sample scan states a key-exchange group');
  assert.match(M.coverage.panelHTML(a.coverage, 'ar'), /الحكم جزئي/);
});

test('completeness: every field is counted, and an unmodelled one is named', () => {
  const ref = analyze(read('1.7/KX-01.json'));
  assert.equal(ref.coverage.fields.total, 27, 'KX-01 carries 27 leaf fields');
  assert.equal(ref.coverage.fields.understood, 27);
  assert.equal(ref.coverage.fields.unknown.length, 0);
  const scanner = analyze(fs.readFileSync(path.join(root, 'tests/corpus/cbom/qtonic-nginx.json'), 'utf8'));
  assert.equal(scanner.coverage.fields.total, 150);
  assert.equal(scanner.coverage.fields.unknown.length, 27);
  const paths = scanner.coverage.fields.unknown.map(u => u.path);
  assert.ok(paths.includes('/metadata/tools/components/0/type'), 'an unread field is named by its own path');
  const panel = M.coverage.panelHTML(scanner.coverage, 'en');
  assert.match(panel, /This document has <b>150<\/b> fields\. The reader understood <b>123<\/b> and did not understand <b>27<\/b>/);
  assert.ok(panel.includes('/metadata/tools/components/0/type'), 'the panel prints the path a reader can open');
});

test('provenance: every answer cites the path it came from, and a negative cites the field that states it', () => {
  const a = analyze(read('1.7/KX-01.json'));
  for (const q of a.coverage.questions) if (q.state !== 'silent') assert.ok(a.coverage.at[q.id], q.id + ' has no path');
  assert.equal(a.coverage.at.kex, '/components/1/properties/0', 'the negative cites the property that states it');
  assert.equal(a.coverage.at.protocol, '/components/0/cryptoProperties/protocolProperties/version');
  const panel = M.coverage.panelHTML(a.coverage, 'en');
  assert.ok(panel.includes('/components/1/properties/0'));
});

test('fingerprint: the input digest is the file\'s own SHA-256, and the body digest is carried', () => {
  const crypto = require('crypto');
  const text = read('1.7/KX-01.json');
  const a = analyze(text);
  const want = crypto.createHash('sha256').update(text, 'utf8').digest('hex');
  assert.equal(a.coverage.fingerprint.alg, 'SHA-256');
  assert.equal(a.coverage.fingerprint.inputs[0].digest, want, 'the reader\'s digest must equal node crypto over the same bytes');
  assert.match(a.coverage.fingerprint.body, /^[0-9a-f]{64}$/);
  assert.match(M.coverage.panelHTML(a.coverage, 'en'), /BLOCKED in this working copy/);
});
