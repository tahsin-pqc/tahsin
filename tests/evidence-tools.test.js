// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tests for the pure logic shipped inside evidence-pack.html and readiness-badge.html.
// The pages keep their logic inline (single-file, no external scripts), so these tests
// extract the code between the /*PURE-BEGIN*/ and /*PURE-END*/ markers from the exact
// shipped HTML and run it against Node's WebCrypto. A change that breaks the page breaks
// these tests, and a seal produced here is verified by the page's own verifier code.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path'), vm = require('vm');
const { webcrypto } = require('node:crypto');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

function pureOf(file) {
  const h = read(file);
  const m = /\/\*PURE-BEGIN\*\/([\s\S]*?)\/\*PURE-END\*\//.exec(h);
  assert.ok(m, file + ' has no PURE block');
  const ctx = vm.createContext({ crypto: webcrypto, TextEncoder, atob, btoa, Uint8Array, JSON, Promise, Object, Array, String, Math, RegExp, console });
  vm.runInContext(m[1], ctx);
  return ctx;
}
const EP = pureOf('evidence-pack.html');
const BD = pureOf('readiness-badge.html');

const REG = [
  { id: 'KW', st: 'verified', name: ['الكويت', 'Kuwait'], body: ['بنك الكويت المركزي', 'CBK'], doc: ['d', 'd'], clause: ['c', 'c'], urls: ['https://x'] },
  { id: 'SA', st: 'partial', name: ['السعودية', 'Saudi Arabia'], body: ['b', 'b'], doc: ['d', 'd'], clause: ['c', 'c'], urls: ['https://y'] }
];
const ST = { verified: ['قُرأ', 'Read'], partial: ['جزء', 'Partly'], unverified: ['لا', 'Not'] };
const STATE = { exposed: ['معرّض', 'Exposed'], migrating: ['مهاجر', 'Migrating'], scheduled: ['مجدول', 'Scheduled'], done: ['اكتمل', 'Done'], unassessed: ['غير مقيَّم', 'Unassessed'] };
const regById = id => REG.find(r => r.id === id) || null;

function core(over) {
  return EP.buildCore(Object.assign({
    assets: [
      { name: 'swift-gw-01', alg: 'SHA1-RSA', prio: 'P1', state: 'exposed', reg: 'SA', sample: false, source: 'manual' },
      { name: 'hsm-02', alg: 'RSA-2048', prio: 'P1', state: 'migrating', reg: 'KW', sample: true, source: 'sample' },
      { name: 'legacy-x', alg: 'AES-128', prio: 'P2', state: 'unassessed', reg: 'none', sample: false, source: 'import' }
    ],
    regById, stateMap: STATE, stMap: ST, checked: '2026-11-30', prevFp: null, nowIso: '2026-12-03T00:00:00.000Z',
    disclaimers: ['a', 'b', 'c'], sampleNotice: 'sample notice'
  }, over || {}));
}

async function seal(packCore) {
  const enc = new TextEncoder(), text = JSON.stringify(packCore);
  const d = await webcrypto.subtle.digest('SHA-256', enc.encode(text));
  const kp = await webcrypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const jwk = await webcrypto.subtle.exportKey('jwk', kp.publicKey);
  const sig = await webcrypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, enc.encode(text));
  return { pack: packCore, canonical: text, seal: { algorithm: 'SHA-256', fingerprint: EP.hex(d), signature: { type: 'ECDSA P-256 / SHA-256', value: EP.b64(sig), public_key_jwk: jwk } } };
}

test('pack core is format v2 with a verification block and honest per-asset provenance', () => {
  const c = core({ prevFp: 'ab'.repeat(32) });
  assert.equal(c.tool, 'tahsin-evidence-pack');
  assert.equal(c.version, 2);
  assert.equal(c.supersedes, 'ab'.repeat(32));
  assert.ok(c.verification && /canonical/i.test(c.verification.canonical) && /SHA-256/.test(c.verification.fingerprint) && /ECDSA P-256/.test(c.verification.signature));
  assert.equal(c.assets[0].source, 'manual');
  assert.equal(c.assets[1].source, 'sample');
  assert.equal(c.assets[2].source, 'import');
  assert.equal(c.assets[2].cited, null, 'no regulation means no citation, not a guess');
  assert.equal(c.assets[2].state_label[1], 'Unassessed');
  assert.equal(c.assets[0].cited.id, 'SA');
  assert.equal(c.assets[0].sample, false);
  assert.equal(c.assets[1].sample, true);
});

test('a pack sealed the way the page seals it verifies with the page verifier', async () => {
  const sealed = await seal(core());
  const r = await EP.verifyPackObject(sealed, webcrypto.subtle);
  assert.equal(r.ok, true, r.reason);
  assert.equal(r.count, 3);
  assert.equal(r.created, '2026-12-03T00:00:00.000Z');
  assert.equal(r.fingerprint, sealed.seal.fingerprint);
  const enc = new TextEncoder();
  const kd = EP.hex(await webcrypto.subtle.digest('SHA-256', enc.encode(JSON.stringify(sealed.seal.signature.public_key_jwk))));
  assert.equal(r.keyfp, kd, 'the seal key fingerprint shown to the user is the hash of the JWK');
});

test('tampering with the content is caught before any crypto runs', async () => {
  const sealed = await seal(core());
  sealed.pack.assets[0].state = 'done';
  const r = await EP.verifyPackObject(sealed, webcrypto.subtle);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'changed');
});

test('a resealed fingerprint with the original signature does not pass', async () => {
  const sealed = await seal(core());
  sealed.seal.fingerprint = '00'.repeat(32);
  const r = await EP.verifyPackObject(sealed, webcrypto.subtle);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'fingerprint');
});

test('a modified signature does not pass', async () => {
  const sealed = await seal(core());
  const v = sealed.seal.signature.value;
  sealed.seal.signature.value = v.slice(0, 10) + (v[10] === 'A' ? 'B' : 'A') + v.slice(11);
  const r = await EP.verifyPackObject(sealed, webcrypto.subtle);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'signature');
});

test('a downgraded seal metadata label is refused, not trusted', async () => {
  const sealed = await seal(core());
  sealed.seal.algorithm = 'MD5';
  const r = await EP.verifyPackObject(sealed, webcrypto.subtle);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'metadata');
});

test('an unsealed pack reports that it has no seal', async () => {
  const c = core();
  const r = await EP.verifyPackObject({ pack: c, canonical: JSON.stringify(c), seal: { algorithm: 'SHA-256', fingerprint: null, signature: null } }, webcrypto.subtle);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'unsealed');
});

test('CSV import: headers, quoted fields, duplicates and nameless rows', () => {
  const csv = 'asset,algorithm,priority,state,regulation\n' +
    'swift-gw-01,SHA1-RSA,P1,exposed,SA\n' +
    '"hsm,core-02",RSA-2048,P0,done,KW\n' +
    'swift-gw-01,RSA-2048,P2,done,KW\n' +
    ',AES-128,P2,exposed,SA\n' +
    'legacy-vpn,3DES,,,\n';
  const r = EP.parseAssetImport(csv);
  assert.equal(r.error, null);
  assert.equal(r.format, 'csv');
  assert.equal(r.list.length, 3);
  assert.equal(r.skippedDup, 1);
  assert.equal(r.skippedNoName, 1);
  assert.equal(r.list[1].name, 'hsm,core-02', 'quoted commas survive');
  assert.equal(r.list[1].prio, 'P0');
  assert.equal(r.list[1].state, 'done');
  assert.equal(r.list[0].source, 'import');
  assert.equal(r.list[0].sample, false);
  assert.equal(r.list[0].reg, 'SA');
  const vpn = r.list.find(x => x.name === 'legacy-vpn');
  assert.equal(vpn.state, 'unassessed', 'a missing state is unassessed, not invented');
  assert.equal(vpn.prio, 'P2');
  assert.equal(vpn.reg, '');
});

test('CSV without an asset column is refused with a stated reason', () => {
  const r = EP.parseAssetImport('algorithm,priority\nRSA-2048,P1\n');
  assert.equal(r.error, 'csv-header');
  assert.equal(r.list.length, 0);
});

test('a JSON array of asset objects imports', () => {
  const r = EP.parseAssetImport(JSON.stringify([{ name: 'a1', algorithm: 'RSA-1024', priority: 'p1', state: 'Exposed', regulation: 'KW' }]));
  assert.equal(r.format, 'json');
  assert.equal(r.list[0].name, 'a1');
  assert.equal(r.list[0].prio, 'P1', 'priority is normalised');
  assert.equal(r.list[0].state, 'exposed', 'state is normalised case-insensitively');
});

test('a CycloneDX CBOM maps location to asset and component name to algorithm', () => {
  const cbom = read('sample-cbom.json');
  const r = EP.parseAssetImport(cbom);
  assert.equal(r.format, 'cbom');
  assert.ok(r.list.length >= 8, 'the sample CBOM has at least 8 components, got ' + r.list.length);
  const jwt = r.list.find(x => x.name === 'core-banking/auth/jwt.java');
  assert.ok(jwt, 'a component location becomes the asset name');
  assert.equal(jwt.alg, 'RSA-2048');
  assert.equal(jwt.state, 'unassessed');
  const noLoc = r.list.find(x => x.name === 'AES-256-GCM');
  assert.ok(noLoc, 'a component without a location falls back to its own name');
});

test('bad import input is refused with a stated reason, never half-read', () => {
  assert.equal(EP.parseAssetImport('').error, 'empty');
  assert.equal(EP.parseAssetImport('{oops').error, 'json');
  assert.equal(EP.parseAssetImport('{"components":[]}').error, 'json-shape');
});

test('diff: added, removed and field changes between two packs', () => {
  const a = core();
  const b = core({ assets: [
    { name: 'swift-gw-01', alg: 'ML-KEM-768', prio: 'P1', state: 'done', reg: 'SA', sample: false, source: 'manual' },
    { name: 'hsm-02', alg: 'RSA-2048', prio: 'P1', state: 'migrating', reg: 'KW', sample: true, source: 'sample' },
    { name: 'new-mtls', alg: 'ECDHE-P256', prio: 'P2', state: 'scheduled', reg: 'KW', sample: false, source: 'import' }
  ] });
  const d = EP.diffPacks(a, b);
  assert.deepEqual(d.added.map(x => x.asset), ['new-mtls']);
  assert.deepEqual(d.removed.map(x => x.asset), ['legacy-x']);
  const sw = d.changed.find(c => c.asset === 'swift-gw-01');
  assert.deepEqual(sw.fields.algorithm, ['SHA1-RSA', 'ML-KEM-768']);
  assert.deepEqual(sw.fields.state, ['exposed', 'done']);
  assert.equal(d.from.count, 3);
  assert.equal(d.to.count, 3);
});

test('diff: identical packs produce no differences', () => {
  const d = EP.diffPacks(core(), core());
  assert.equal(d.added.length + d.removed.length + d.changed.length, 0);
});

test('diff: a regulation change is reported even when the label differs', () => {
  const a = core();
  const b = core({ assets: [
    { name: 'swift-gw-01', alg: 'SHA1-RSA', prio: 'P1', state: 'exposed', reg: 'KW', sample: false, source: 'manual' },
    { name: 'hsm-02', alg: 'RSA-2048', prio: 'P1', state: 'migrating', reg: 'KW', sample: true, source: 'sample' },
    { name: 'legacy-x', alg: 'AES-128', prio: 'P2', state: 'unassessed', reg: 'none', sample: false, source: 'import' }
  ] });
  const d = EP.diffPacks(a, b);
  assert.deepEqual(d.changed.find(c => c.asset === 'swift-gw-01').fields.regulation, ['SA', 'KW']);
});

test('badge SVG carries the full fingerprint, the mode and an honest label', () => {
  const full = 'ab'.repeat(32);
  const svg = BD.badgeSvg({ date: '2026-12-01', count: 42, hash10: full.slice(0, 10), fullHash: full, mode: 'pack' });
  assert.ok(svg.includes('data-sha256="' + full + '"'), 'full fingerprint survives in the SVG');
  assert.ok(svg.includes('<metadata>'), 'machine-readable metadata present');
  const meta = JSON.parse(/<metadata>([^<]*)<\/metadata>/.exec(svg)[1].replace(/&quot;/g, '"').replace(/&amp;/g, '&'));
  assert.equal(meta.sha256, full);
  assert.equal(meta.mode, 'pack');
  assert.equal(meta.assets, 42);
  assert.ok(svg.includes('SEALED EVIDENCE PACK'));
  assert.ok(svg.includes('SELF-SEALED'));
  const manual = BD.badgeSvg({ date: '2026-12-01', count: 3, hash10: 'a1b2c3d4e5', fullHash: null, mode: 'manual' });
  assert.ok(manual.includes('SELF-REPORTED'));
  assert.ok(!manual.includes('data-sha256="a1b2'));
  const sample = BD.badgeSvg({ date: '2026-12-01', count: 0, hash10: 'a1b2c3d4e5', fullHash: null, mode: 'sample' });
  assert.ok(sample.includes('SAMPLE'));
});

test('badge values come from a verified pack, not from the visitor', async () => {
  const sealed = await seal(core());
  const r = await BD.verifyPackObject(sealed, webcrypto.subtle);
  assert.equal(r.ok, true, r.reason);
  const v = BD.packBadgeValues(sealed);
  assert.equal(v.date, '2026-12-03');
  assert.equal(v.count, 3);
  assert.equal(v.hash, sealed.seal.fingerprint);
  assert.equal(v.hash.length, 64);
});

test('the badge page refuses a pack whose seal does not hold', async () => {
  const sealed = await seal(core());
  sealed.pack.assets.push({ asset: 'injected', algorithm: 'X', priority: 'P1', state: 'done' });
  const r = await BD.verifyPackObject(sealed, webcrypto.subtle);
  assert.equal(r.ok, false);
  assert.equal(r.reason, 'changed');
});

test('both pages keep a CSP whose script hashes match their inline scripts', () => {
  const crypto = require('crypto');
  for (const f of ['evidence-pack.html', 'readiness-badge.html']) {
    const h = read(f);
    const m = /Content-Security-Policy" content="([^"]*)"/.exec(h);
    assert.ok(m, f + ' has no CSP');
    assert.ok(/connect-src 'self'(;|$)/.test(m[1]), f + ' may fetch only its own language files');
    for (const s of h.matchAll(/<script(?:\s[^>]*)?>([\s\S]*?)<\/script>/g)) {
      assert.ok(m[1].includes("'sha256-" + crypto.createHash('sha256').update(s[1], 'utf8').digest('base64') + "'"), f + ' script hash missing');
    }
  }
});

// ---- a badge must never describe a sample pack as a real assessment ----
// A sample pack seals exactly like a real one, so its seal verifies and the badge used to say
// "SEALED EVIDENCE PACK · SELF-SEALED" with nothing marking it as a sample. The badge image is
// what gets screenshotted and pasted into a slide, so the word has to be on the image.
test('a badge built from a sample pack is stamped SAMPLE in the SVG and its metadata', () => {
  const samplePack = {
    pack: { created: '2026-12-01', assets: [{ sample: true }, { sample: true }, { sample: true }] },
    seal: { fingerprint: 'a'.repeat(64) }, sample_notice: 'this pack was built from the sample set'
  };
  const v = BD.packBadgeValues(samplePack);
  assert.strictEqual(v.mode, 'sample-pack');
  const svg = BD.badgeSvg({ date: v.date, count: v.count, hash10: v.hash.slice(0, 10), fullHash: v.hash, mode: v.mode });
  assert.ok(/SAMPLE/.test(svg), 'the badge text names the sample');
  assert.ok(/NOT AN ASSESSMENT/.test(svg), 'the badge text does not call a sample an assessment');
  assert.ok(!/SELF-SEALED/.test(svg), 'a sample pack is not described as a self-sealed evidence pack');
  const raw = /<metadata>([\s\S]*?)<\/metadata>/.exec(svg)[1];
  const meta = JSON.parse(raw.replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'));
  assert.strictEqual(meta.sample, true);
  assert.strictEqual(meta.mode, 'sample-pack');
  assert.ok(/sample pack, not an assessment/.test(/aria-label="([^"]*)"/.exec(svg)[1]), 'the accessible name says sample too');
});

test('a real pack still reads as a sealed evidence pack, and a per-asset sample flag alone is enough', () => {
  const real = { pack: { created: '2026-12-01', assets: [{ sample: false }] }, seal: { fingerprint: 'b'.repeat(64) } };
  assert.strictEqual(BD.packBadgeValues(real).mode, 'pack');
  assert.ok(/SEALED EVIDENCE PACK/.test(BD.badgeSvg({ date: '2026-12-01', count: 1, hash10: 'b'.repeat(10), fullHash: 'b'.repeat(64), mode: 'pack' })));
  // no sample_notice, but every asset is a sample row: still a sample pack
  const implied = { pack: { created: '2026-12-01', assets: [{ sample: true }, { sample: true }] }, seal: { fingerprint: 'c'.repeat(64) } };
  assert.strictEqual(BD.packBadgeValues(implied).mode, 'sample-pack');
});

test('the badge headline does not call a self-reported number an assessment', () => {
  const svg = BD.badgeSvg({ date: '2026-12-01', count: 38, hash10: 'd'.repeat(10), fullHash: null, mode: 'manual' });
  assert.ok(/SELF-REPORTED/.test(svg));
  assert.ok(!/ASSESSMENT/.test(svg), 'a hand-typed count is not an assessment');
});

test('a typed report hash reaches the badge metadata whole, not as null', () => {
  const svg = BD.badgeSvg({ date: '2026-12-01', count: 38, hash10: 'e'.repeat(10), fullHash: 'e'.repeat(64), mode: 'manual' });
  const meta = JSON.parse(/<metadata>([\s\S]*?)<\/metadata>/.exec(svg)[1].replace(/&quot;/g, '"').replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&'));
  assert.strictEqual(meta.sha256, 'e'.repeat(64));
  assert.ok(/data-sha256="e{64}"/.test(svg));
});
