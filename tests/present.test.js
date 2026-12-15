// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The presenter dashboard core: signed-report parsing, ML-DSA-65 verification against real pqcheck
// samples, the fingerprint the schema fixes, summary numbers, chain ordering, the diff, and the
// passphrase seal. A report is data: nothing here evaluates it.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs'), path = require('path'), vm = require('node:vm'), crypto = require('node:crypto');

const repo = path.join(__dirname, '..');
const bundlePath = path.join(repo, 'vendor', 'noble', 'tahsin-dsa.bundle.js');
const pqPath = path.join(repo, 'pqsign.js');
const corePath = path.join(repo, 'present-core.js');
const hasBundle = fs.existsSync(bundlePath);
const fixtures = path.join(__dirname, 'fixtures');

// Load the three files the way presenter.html does: bundle defines TAHSIN_DSA, pqsign reads it,
// present-core reads both plus WebCrypto.
function load() {
  const ctx = vm.createContext({ TextEncoder, TextDecoder, Uint8Array, console,
    crypto: require('node:crypto').webcrypto,
    btoa: s => Buffer.from(s, 'binary').toString('base64'), atob: s => Buffer.from(s, 'base64').toString('binary') });
  vm.runInContext(fs.readFileSync(bundlePath, 'utf8'), ctx);
  ctx.module = { exports: {} };
  vm.runInContext(fs.readFileSync(pqPath, 'utf8'), ctx);
  // In a page pqsign.js sets window.TahsinPQ; with a module object in scope it exports instead, so the
  // global has to be put back before present-core looks for it.
  ctx.TahsinPQ = ctx.module.exports;
  ctx.module = { exports: {} };
  vm.runInContext(fs.readFileSync(corePath, 'utf8'), ctx);
  return ctx.module.exports;
}

// Under their own folder: tests/real.test.js parses every file directly under fixtures/ as a scan
// input, and a signed report is not one.
const PUBLIC = path.join(fixtures, 'present', 'public-view.json');
const DEEP = path.join(fixtures, 'present', 'deep-mode.json');
const hasSamples = fs.existsSync(PUBLIC) && fs.existsSync(DEEP);

function sample(file) { return fs.readFileSync(file, 'utf8'); }

test('present-core: the module loads with no network and no storage', () => {
  const src = fs.readFileSync(corePath, 'utf8');
  assert.ok(!/fetch\s*\(/.test(src), 'no fetch');
  assert.ok(!/XMLHttpRequest/.test(src), 'no XHR');
  assert.ok(!/localStorage|sessionStorage|indexedDB/.test(src), 'no storage');
  assert.ok(!/innerHTML|outerHTML|document\./.test(src), 'no DOM writes: the page renders it, the core never does');
  const P = load();
  for (const k of ['canon', 'fingerprint', 'parse', 'verify', 'tier', 'summarize', 'chain', 'diff', 'seal', 'open', 'validEmail']) {
    assert.equal(typeof P[k], 'function', k);
  }
});

test('present-core: parse refuses anything that is not this schema', () => {
  const P = load();
  assert.equal(P.parse('not json').error, 'not-json');
  assert.equal(P.parse('[]').error, 'not-a-report');
  assert.equal(P.parse(JSON.stringify({ format: 'pqcheck-report/1', report: {} })).error, 'unknown-format');
  assert.equal(P.parse(JSON.stringify({ format: P.WRAP })).error, 'no-report');
  // Both report versions are read; a version this page does not know is refused by name. The
  // expectation used to be that tahsin-report/2 was refused, which is exactly what would have broken
  // the page for every new report once the format moved.
  assert.equal(P.parse(JSON.stringify({ format: P.WRAP, report: { format: 'tahsin-report/1' } })).ok, true);
  assert.equal(P.parse(JSON.stringify({ format: P.WRAP, report: { format: 'tahsin-report/2' } })).ok, true);
  assert.equal(P.parse(JSON.stringify({ format: P.WRAP, report: { format: 'tahsin-report/9' } })).error, 'unknown-version');
  const big = JSON.stringify({ format: P.WRAP, report: {}, pad: 'x'.repeat(9 * 1024 * 1024) });
  assert.equal(P.parse(big).error, 'too-large');
  const ok = P.parse(JSON.stringify({ format: P.WRAP, report: { format: P.BODY } }));
  assert.equal(ok.ok, true);
});

test('present-core: both real samples verify and carry the fingerprint the schema fixes', { skip: !hasBundle || !hasSamples }, async () => {
  const P = load();
  const want = {
    [PUBLIC]: 'f34fe5d66042663c0bd6c70576fcd342140141911dbf8eecbd3db8f09fe3d44f',
    [DEEP]: '0c8643212122355e66f2ba92fae08969d33964871db27a055b8f3a42c6db515a'
  };
  for (const file of [PUBLIC, DEEP]) {
    const p = P.parse(sample(file));
    assert.equal(p.ok, true, path.basename(file));
    const v = await P.verify(p.doc);
    assert.equal(v.state, 'verified', path.basename(file));
    assert.equal(v.key_id, p.doc.signature.key_id, 'the key id in the file is the SHA-256 of its own SPKI');
    assert.equal(await P.fingerprint(p.doc.report), want[file], 'fingerprint = SHA-256 of the canonical report');
  }
});

test('present-core: a report edited after signing fails, and so does a swapped key id', { skip: !hasBundle || !hasSamples }, async () => {
  const P = load();
  const doc = P.parse(sample(PUBLIC)).doc;

  const edited = JSON.parse(JSON.stringify(doc));
  edited.report.summary.readiness_percent = 99;
  assert.equal((await P.verify(edited)).state, 'invalid');

  const moved = JSON.parse(JSON.stringify(doc));
  moved.report.generated_at = '2020-01-01T00:00:00.000Z';
  assert.equal((await P.verify(moved)).state, 'invalid');

  const relabelled = JSON.parse(JSON.stringify(doc));
  relabelled.signature.key_id = '0'.repeat(64);
  const v = await P.verify(relabelled);
  assert.equal(v.state, 'invalid');
  assert.equal(v.why, 'key-id-mismatch');

  const unsigned = JSON.parse(JSON.stringify(doc));
  delete unsigned.signature;
  assert.equal((await P.verify(unsigned)).state, 'unsigned');

  const other = JSON.parse(JSON.stringify(doc));
  other.signature.alg = 'SLH-DSA-128s';
  assert.equal((await P.verify(other)).state, 'unsupported');
});

test('present-core: tier comes from the assessment field, never from the file name', { skip: !hasSamples }, () => {
  const P = load();
  assert.equal(P.tier(JSON.parse(sample(PUBLIC)).report), 'public-view');
  assert.equal(P.tier(JSON.parse(sample(DEEP)).report), 'declared');
  assert.equal(P.tier({ assessment: 'public-view', authorised: true }), 'declared', 'authorised:true is not the public view');
  assert.equal(P.tier({}), 'declared');
});

test('present-core: summarize reads the numbers, it does not invent them', { skip: !hasSamples }, () => {
  const P = load();
  const pub = P.summarize(JSON.parse(sample(PUBLIC)).report);
  assert.deepEqual(pub.byPri, { P0: 0, P1: 0, P2: 4, P3: 4, other: 4 });
  assert.deepEqual(pub.bySev, { high: 0, medium: 2, low: 2, info: 1 });
  assert.deepEqual(pub.rc, { ok: 9, finding: 0, 'not-assessed': 2 });
  assert.deepEqual(pub.entries, ['tahsin-pqc.github.io']);
  assert.equal(pub.exposure.length, 1);
  const h = pub.exposure[0];
  assert.equal(h.X, 10); assert.equal(h.Y, 5);
  assert.deepEqual(h.scenarios.map(s => [s.id, s.Z, s.exposed]), [['optimistic', 25, false], ['central', 15, false], ['conservative', 10, true]]);
  assert.ok(pub.notCovered.length > 0, 'the not-covered list is carried through');
  assert.equal(pub.supersedes, null);

  const deep = P.summarize(JSON.parse(sample(DEEP)).report);
  assert.equal(deep.tier, 'declared');
  assert.equal(deep.byPri.P2, 22);
  assert.equal(deep.missing.length, 5, 'evidence_missing is carried through');
});

test('present-core: summarize is bounded and string-only', { skip: !hasSamples }, () => {
  const P = load();
  const s = P.summarize(JSON.parse(sample(DEEP)).report);
  for (const f of s.findings) {
    assert.equal(typeof f.asset, 'string');
    assert.ok(f.asset.length <= 160);
    assert.ok(Array.isArray(f.where));
  }
  for (const r of s.risks) { assert.equal(typeof r.line, 'string'); assert.equal(typeof r.evidence, 'string'); }
  // hostile values never come through as objects or functions
  const t = P.summarize({ findings: [{ asset: { toString: () => 'x' }, priority: 'P9', count: 'many' }], web: { findings: [{ severity: 'critical' }] } });
  assert.equal(t.findings[0].asset, '', 'a non-string asset is dropped, not stringified');
  assert.equal(t.findings[0].priority, 'P9', 'the row keeps what the report said');
  assert.deepEqual(t.byPri, { P0: 0, P1: 0, P2: 0, P3: 0, other: 1 }, 'and is counted as outside P0-P3');
  assert.equal(t.findings[0].count, 1);
  assert.deepEqual(t.bySev, { high: 0, medium: 0, low: 0, info: 0 }, 'an unknown severity is not counted as one of ours');
});

test('present-core: chain orders by time and names every link state', async () => {
  const P = load();
  const mk = (at, sup) => ({ doc: { report: { format: P.BODY, generated_at: at, supersedes: sup || undefined } } });
  const a = mk('2026-01-01T00:00:00.000Z');
  const b = mk('2026-02-01T00:00:00.000Z');
  const fpA = await P.fingerprint(a.doc.report);
  b.doc.report.supersedes = fpA;
  const c = mk('2026-03-01T00:00:00.000Z', 'f'.repeat(64));
  const d = mk('2026-04-01T00:00:00.000Z');
  const out = await P.chain([c, d, b, a]); // given out of order on purpose
  assert.deepEqual(out.map(x => x.at.slice(5, 7)), ['01', '02', '03', '04']);
  assert.deepEqual(out.map(x => x.link), ['first', 'intact', 'broken', 'unlinked']);
  const lone = await P.chain([mk('2026-01-01T00:00:00.000Z', 'e'.repeat(64))]);
  assert.equal(lone[0].link, 'refers-to-missing');
});

test('present-core: diff reports what appeared, what went, and what changed rank', () => {
  const P = load();
  const f = (asset, where, type, priority, status) => ({ asset, where: [where], type, priority, status, cls: '', family: '', count: 1 });
  const a = { findings: [f('a.example', '/x', 'tls', 'P2', 'vulnerable'), f('b.example', '/y', 'tls', 'P3', 'review')] };
  const b = { findings: [f('a.example', '/x', 'tls', 'P0', 'vulnerable'), f('c.example', '/z', 'tls', 'P3', 'weak')] };
  const d = P.diff(a, b);
  assert.equal(d.changed.length, 1);
  assert.equal(d.changed[0].from.priority, 'P2');
  assert.equal(d.changed[0].to.priority, 'P0');
  assert.deepEqual(d.added.map(x => x.asset), ['c.example']);
  assert.deepEqual(d.removed.map(x => x.asset), ['b.example']);
  assert.deepEqual(P.diff(a, a), { added: [], removed: [], changed: [] });
});

test('present-core: the seal round-trips, and a wrong passphrase or an edited blob does not open', async () => {
  const P = load();
  const payload = { reports: [{ format: P.WRAP, report: { format: P.BODY, note: 'سري' } }], consent: [] };
  const blob = await P.seal(payload, 'a-long-enough-passphrase', 100000);
  assert.equal(blob.format, P.SEAL);
  assert.equal(blob.kdf, 'PBKDF2-SHA-256');
  assert.equal(blob.iterations, 100000);
  assert.ok(!JSON.stringify(blob).includes('سري'), 'the payload is not in the clear');
  assert.deepEqual(await P.open(JSON.parse(JSON.stringify(blob)), 'a-long-enough-passphrase'), payload);

  await assert.rejects(() => P.open(blob, 'a-different-passphrase'), /wrong-passphrase-or-edited/);

  const edited = JSON.parse(JSON.stringify(blob));
  const ct = Buffer.from(edited.ct, 'base64'); ct[10] ^= 1; edited.ct = ct.toString('base64');
  await assert.rejects(() => P.open(edited, 'a-long-enough-passphrase'), /wrong-passphrase-or-edited/);

  const weak = JSON.parse(JSON.stringify(blob));
  weak.iterations = 1000;
  await assert.rejects(() => P.open(weak, 'a-long-enough-passphrase'), /bad-iterations/);
  await assert.rejects(() => P.open({ format: 'other' }, 'a-long-enough-passphrase'), /unknown-seal-format/);
});

test('present-core: a short passphrase is refused before anything is written', async () => {
  const P = load();
  await assert.rejects(() => P.seal({}, 'short', 100000), /passphrase-too-short/);
  await assert.rejects(() => P.seal({}, '           ', 100000), /passphrase-too-short/, 'eleven spaces is still eleven characters');
  const eleven = 'abcdefghijk';
  assert.equal(eleven.length, P.MIN_PASS - 1);
  await assert.rejects(() => P.seal({}, eleven, 100000), /passphrase-too-short/);
  const twelve = 'abcdefghijkl';
  const blob = await P.seal({}, twelve, 100000);
  assert.deepEqual(await P.open(blob, twelve), {});
});

test('present-core: the passphrase is normalised, so a composed and a decomposed form are one passphrase', async () => {
  const P = load();
  // e with an acute accent has a composed and a decomposed form; a phone keyboard and a laptop can
  // produce either for what a person typed as one passphrase.
  const composed = 'caf\u00e9-passphrase-2026';
  const decomposed = composed.normalize('NFD');
  assert.notEqual(composed, decomposed);
  const blob = await P.seal({ ok: 1 }, composed, 100000);
  assert.deepEqual(await P.open(blob, decomposed), { ok: 1 });
});

test('present-core: the consent panel accepts a name and an email, and little else', () => {
  const P = load();
  assert.equal(P.validEmail('a@b.co'), true);
  assert.equal(P.validEmail('first.last+tag@sub.example.org'), true);
  assert.equal(P.validEmail(''), false);
  assert.equal(P.validEmail('no-at-sign'), false);
  assert.equal(P.validEmail('a@b'), false);
  assert.equal(P.validEmail('a b@c.de'), false);
  assert.equal(P.validEmail('<script>@x.y'), false);
  assert.equal(P.validEmail('a@b.c'.padEnd(200, 'd')), false);
});

test('present-core: canon matches the rule pqcheck signs over', () => {
  const P = load();
  assert.equal(P.canon({ b: 1, a: [2, null] }), '{"a":[2,null],"b":1}');
  assert.equal(P.canon({ a: undefined, b: 1 }), '{"b":1}');
  assert.equal(P.canon('\u00e9'), JSON.stringify('\u00e9'));
});
