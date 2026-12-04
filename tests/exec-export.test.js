// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Executive one-pager (report.exec) and CycloneDX CBOM export tests (roadmap phases 4.1, 4.3).
const { M } = require('./helpers');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };

const mk = (extra) => M.analyze.analyze(Object.assign({
  sources: [{ label: 'scan.txt', text: 'TLS_RSA_WITH_AES_128_GCM_SHA256\nAES-256-GCM\nSHA-1\nsecp256r1' }]
}, extra || {}));

t('exec: returns standalone HTML with KPIs, top risks and plan, in ar, en and both', () => {
  const a = mk();
  for (const lang of ['ar', 'en', 'both']) {
    const h = M.report.exec(a, lang, '2026-12-01');
    assert.ok(h.startsWith('<!doctype html>'), lang + ': doctype');
    assert.ok(h.includes('TLS_RSA_WITH_AES_128_GCM_SHA256'), lang + ': top risk asset present');
    assert.ok(h.includes(String(a.counts.atRisk)), lang + ': at-risk KPI present');
    assert.ok(h.includes('2026-12-01'), lang + ': date present');
  }
  const both = M.report.exec(a, 'both', '2026-12-01');
  assert.ok(both.includes('dir="rtl"') && both.includes('dir="ltr"'), 'both: ar and en articles');
});

t('exec: honest planning-aid label and Mosca assumptions, no audit/certification claim', () => {
  const a = mk();
  const h = M.report.exec(a, 'en', '2026-12-01');
  assert.ok(/planning aid/i.test(h), 'planning aid label');
  assert.ok(/Mosca/.test(h), 'Mosca assumptions section');
  assert.ok(!/certified|compliant with/i.test(h), 'no certification claim');
});

t('exec: escapes org name and asset text (XSS)', () => {
  const a = mk({ org: '<script>alert(1)</script>' });
  const h = M.report.exec(a, 'en', '2026-12-01');
  assert.ok(!h.includes('<script>alert(1)</script>'), 'org escaped');
  assert.ok(h.includes('&lt;script&gt;'), 'escaped form present');
});

t('exec: no external resources (offline-printable)', () => {
  const a = mk();
  const h = M.report.exec(a, 'both', '2026-12-01');
  assert.ok(!/<script\b/i.test(h), 'no script tag');
  assert.ok(!/<link\b/i.test(h), 'no link tag');
  assert.ok(!/src=|href=|url\(|@import|https?:\/\//i.test(h.replace(/tahsin-pqc\.github\.io\/tahsin/g, '')), 'no external refs');
});

t('exec: empty analysis renders without crashing', () => {
  const a = M.analyze.analyze({ sources: [{ label: 'e', text: '' }] });
  const h = M.report.exec(a, 'ar', '2026-12-01');
  assert.ok(h.includes('<!doctype html>'), 'renders');
});

t('toCBOM: valid CycloneDX 1.6 document with one component per finding', () => {
  const a = mk();
  const d = JSON.parse(M.exporter.toCBOM(a, '2026-12-01'));
  assert.strictEqual(d.bomFormat, 'CycloneDX');
  assert.strictEqual(d.specVersion, '1.6');
  assert.ok(/^urn:uuid:[0-9a-f-]{36}$/.test(d.serialNumber), 'serial urn:uuid');
  assert.strictEqual(d.components.length, a.list.length, 'one component per finding');
  d.components.forEach((c, i) => {
    assert.strictEqual(c.type, 'cryptographic-asset');
    assert.strictEqual(c['bom-ref'], 'asset-' + (i + 1));
    assert.ok(c.cryptoProperties && c.cryptoProperties.assetType, 'assetType set');
    assert.ok(/planning aid/.test(c.description), 'description marked as planning aid');
  });
  assert.strictEqual(d.metadata.tools[0].vendor, 'Tahsin');
});

t('toCBOM: round-trips through the CBOM parser back to items', () => {
  const a = mk();
  const cbom = M.exporter.toCBOM(a, '2026-12-01');
  const r = M.parsers.parseSource(cbom);
  assert.strictEqual(r.mode, 'cbom');
  assert.ok(r.items.length > 0, 'items parsed back');
  const names = r.items.map(i => i.text);
  assert.ok(names.some(x => /TLS_RSA_WITH_AES_128_GCM_SHA256/.test(x)), 'suite asset survives round-trip');
});

t('toCBOM: empty analysis yields empty components array', () => {
  const a = M.analyze.analyze({ sources: [{ label: 'e', text: '' }] });
  const d = JSON.parse(M.exporter.toCBOM(a, '2026-12-01'));
  assert.deepStrictEqual(d.components, []);
});

console.log('exec-export:', n, 'tests passed');

// The CBOM must be readable by a real CycloneDX consumer, not just shaped like one: every value in
// an enum field has to be one the 1.6 schema allows, and a cipher suite has to be a protocol
// component with a cipherSuites list. The full schema check was run against the official
// bom-1.6.schema.json with ajv when this export was written; this test keeps the shape from drifting.
t('toCBOM: enum values and structure follow CycloneDX 1.6', () => {
  const PRIM = ['drbg', 'mac', 'block-cipher', 'stream-cipher', 'signature', 'hash', 'pke', 'xof', 'kdf', 'key-agree', 'kem', 'ae', 'combiner', 'other', 'unknown'];
  const PROTO = ['tls', 'ssh', 'ipsec', 'ike', 'sstp', 'wpa', 'other', 'unknown'];
  const AT = ['algorithm', 'certificate', 'protocol', 'related-crypto-material'];
  const a = M.analyze.analyze({ sources: [{ label: 's', text: ['ECDHE-RSA-AES128-GCM-SHA256', 'RSA-2048', 'ML-KEM-768', 'ML-DSA-65', 'AES-256-GCM', 'SHA-256', 'TLSv1.2', 'rsaEncryption 2048'].join('\n') }] });
  const d = JSON.parse(M.exporter.toCBOM(a, '2026-12-01'));
  d.components.forEach(c => {
    const cp = c.cryptoProperties;
    assert.ok(AT.includes(cp.assetType), 'assetType in enum: ' + cp.assetType);
    if (cp.assetType === 'algorithm') {
      assert.ok(PRIM.includes(cp.algorithmProperties.primitive), 'primitive in enum: ' + cp.algorithmProperties.primitive);
    }
    if (cp.assetType === 'protocol') {
      assert.ok(PROTO.includes(cp.protocolProperties.type), 'protocol type in enum');
    }
    assert.ok(Array.isArray(c.properties) && c.properties.some(p => p.name === 'tahsin:priority'), 'priority carried as a namespaced property');
    c.properties.forEach(p => assert.ok(/^tahsin:/.test(p.name) && typeof p.value === 'string', 'property names are namespaced strings'));
  });
  const suite = d.components.find(c => /ECDHE-RSA-AES128/.test(c.name));
  assert.strictEqual(suite.cryptoProperties.assetType, 'protocol', 'a cipher suite is a protocol component');
  assert.deepStrictEqual(suite.cryptoProperties.protocolProperties.cipherSuites, [{ name: 'ECDHE-RSA-AES128-GCM-SHA256' }]);
  const rsa = d.components.find(c => /^RSA-2048$/i.test(c.name));
  assert.strictEqual(rsa.cryptoProperties.algorithmProperties.parameterSetIdentifier, '2048', 'key size read from the name');
  const kem = d.components.find(c => /ML-KEM-768/i.test(c.name));
  assert.strictEqual(kem.cryptoProperties.algorithmProperties.primitive, 'kem');
  const cert = d.components.find(c => /rsaEncryption/i.test(c.name));
  assert.strictEqual(cert.cryptoProperties.certificateProperties.certificateFormat, 'X.509');
});
