// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The accuracy gate for the CBOM reader, beside the stability gate in cbom-corpus.test.js.
//
// corpus.json records what this tool produces for each file; it fails when a parser change moves a
// number, and it can never notice that a number was wrong to begin with, because the tool measured
// it. ground-truth.json records what each document says, counted from the document before the tool
// was run: how many cryptographic assets it holds and of which type. This file holds the parser to
// that record, and names every asset that was missed or invented.
//
// The last four tests were written as todo against the defects this verification found (see
// docs/verification/independent-verification-2026-12-15.md, sections 3.1 to 3.3): a name that repeated
// the parameter size it already contains, a protocol whose version was printed twice, a certificate
// whose SHA-512 signature was read as a 512-bit RSA key and ranked P0 "broken today", and a MAC shown
// as a signature. The fix is in this branch, so they are now regression tests: if one of those defects
// comes back, the suite goes red.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const dir = path.join(__dirname, 'corpus', 'cbom');
const { M } = require('./helpers');
const P = M.parsers;
const corpus = JSON.parse(fs.readFileSync(path.join(dir, 'corpus.json'), 'utf8')).files;
const truth = JSON.parse(fs.readFileSync(path.join(dir, 'ground-truth.json'), 'utf8')).files;
const doc = f => fs.readFileSync(path.join(dir, f), 'utf8');
const TYPES = ['algorithm', 'protocol', 'cipher suite', 'certificate', 'key'];
const counts = r => {
  const items = r.items || [], t = {};
  TYPES.forEach(k => t[k] = 0);
  items.forEach(i => t[i.type] = (t[i.type] || 0) + 1);
  return { total: items.length, types: t, skipped: items.skipped || 0, nonCrypto: r.nonCrypto || 0 };
};
// Greedy, type-aware matching: an expected asset is found when an actual item of the same type has
// its name in its text. Each actual item can satisfy one expectation.
function diff(expected, actual) {
  const used = new Set(), missed = [];
  for (const a of expected) {
    const want = String(a.name).toLowerCase();
    const i = actual.findIndex((it, k) => !used.has(k) && it.type === a.type && String(it.text).toLowerCase().includes(want));
    if (i < 0) missed.push(a.type + ': ' + a.name); else used.add(i);
  }
  const invented = actual.filter((it, k) => !used.has(k)).map(it => it.type + ': ' + it.text);
  return { missed, invented };
}

test('every corpus file has a ground-truth record, and every record a file', () => {
  const a = corpus.map(e => e.file).sort(), b = truth.map(e => e.file).sort();
  assert.deepEqual(b, a, 'ground-truth.json and corpus.json list different files: a file added to the corpus needs its counts recorded from the document first');
  assert.ok(truth.length >= 15, 'the ground truth covers only ' + truth.length + ' documents');
});

test('the ground truth is recorded from the documents, not from the tool', () => {
  const t = JSON.parse(fs.readFileSync(path.join(dir, 'ground-truth.json'), 'utf8'));
  assert.ok(t.method && t.method.length >= 5, 'ground-truth.json does not state the rules it was counted by');
  assert.match(t.recorded, /^\d{4}-\d{2}-\d{2}$/, 'ground-truth.json does not carry the date it was recorded');
  for (const e of t.files) {
    assert.ok(e.assets && e.assets.length === e.expected.total, e.file + ': the asset list and the recorded total disagree');
    for (const k of TYPES) assert.equal(typeof e.expected.types[k], 'number', e.file + ' does not record a count for ' + k);
    assert.equal(TYPES.reduce((s, k) => s + e.expected.types[k], 0), e.expected.total, e.file + ': the per-type counts do not add up to the total');
  }
});

const fits = (now, e) => now.total === e.total && now.skipped === e.skipped && now.nonCrypto === e.nonCrypto &&
  TYPES.every(k => (now.types[k] || 0) === e.types[k]);

test('every document imports with the asset count and the asset types the document holds', () => {
  const bad = [];
  for (const e of truth) {
    const now = counts(P.parseSource(doc(e.file), { name: e.file }));
    // A record may name a second reading it accepts: the IBM example's public key with no algorithm
    // can be counted as unclassifiable (this record's reading) or shown for review (the tool's).
    if (!fits(now, e.expected) && !(e.acceptedAlternative && fits(now, e.acceptedAlternative))) {
      bad.push(e.file + ': the document holds ' + JSON.stringify(e.expected) + ', the reader produced ' + JSON.stringify(now));
    }
  }
  assert.deepEqual(bad, [], 'a document imported with the wrong number of assets');
});

test('no asset in a document is missed, and none is invented', () => {
  const bad = [];
  for (const e of truth) {
    const items = P.parseSource(doc(e.file), { name: e.file }).items || [];
    const { missed, invented } = diff(e.assets, items);
    // A file may record a second reading it accepts (see acceptedAlternative in ground-truth.json):
    // the public key in the IBM example can be reported for review instead of skipped.
    const alt = e.acceptedAlternative ? diff(e.assets, items) : null;
    if (missed.length) bad.push(e.file + ' missed: ' + missed.join(' | '));
    const allowed = e.acceptedAlternative && invented.length === 1 && /^key: /.test(invented[0]);
    if (invented.length && !allowed) bad.push(e.file + ' invented: ' + invented.join(' | '));
    void alt;
  }
  assert.deepEqual(bad, [], 'an asset was missed or invented');
});

test('every asset the tool ranks carries a rule whose published source is recorded', () => {
  const missing = [];
  for (const e of truth) {
    const r = P.parseSource(doc(e.file), { name: e.file });
    for (const i of r.items || []) {
      const c = M.core.classify(i.cname || i.text);
      if (c.status === 'review') continue; // an unclassified asset makes no claim and says so
      for (const rule of c.rules || []) {
        const meta = M.core.META[rule.id];
        if (!meta || !meta[2] || meta[2].length < 20) missing.push(e.file + ' ' + i.text + ' rule ' + rule.id + ' has no recorded source');
      }
    }
  }
  assert.deepEqual(missing, [], 'a finding cites no source');
});

// ---- open defects, recorded as todo -------------------------------------------------------------

test('a parameter size the name already contains is not appended to it again', () => {
  const items = P.parseSource(doc('cyclonedx-certificate.json')).items.map(i => i.text);
  assert.ok(!items.some(t => /SHA512withRSA 512/.test(t)), 'the signature algorithm name repeats its own size: ' + items.join(' | '));
  assert.ok(!items.some(t => /RSA-2048 2048/.test(t)), 'the key name repeats its own size: ' + items.join(' | '));
});

test('a protocol whose name already carries the version does not print it twice', () => {
  const items = P.parseSource(doc('cdxgen-tracebom-chain.json')).items.filter(i => i.type === 'protocol').map(i => i.text);
  assert.deepEqual(items.sort(), ['TLSv1.2', 'TLSv1.3']);
});

test('a SHA-512 signature over an RSA-2048 key is not ranked as a 512-bit RSA key', () => {
  const a = M.analyze.analyze({ sources: [{ label: 'cyclonedx-certificate.json', text: doc('cyclonedx-certificate.json') }] });
  const cert = a.list.find(x => x.type === 'certificate');
  assert.ok(cert, 'no certificate in the report');
  assert.notEqual(cert.status, 'weak', 'the certificate is reported as broken today: ' + cert.text);
  assert.notEqual(cert.pr, 'P0', 'the certificate is ranked P0: ' + cert.text);
});

test('a MAC is not shown to the reader as a signature', () => {
  const a = M.analyze.analyze({ sources: [{ label: 'qtonic-node-app.json', text: doc('qtonic-node-app.json') }] });
  const hmac = a.list.find(x => /HMAC/i.test(x.text));
  assert.ok(hmac, 'no HMAC asset in the report');
  assert.notEqual(hmac.role, 'sig', 'the HMAC asset is presented as a signature: ' + hmac.text);
});
