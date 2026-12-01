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
