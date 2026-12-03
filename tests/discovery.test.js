const test = require('node:test'), assert = require('node:assert');
const { M } = require('./helpers');
const D = M.discovery;

// A fake fetch: routes by URL substring, returns the smallest useful bodies. No network in tests.
function fakeFetch(routes) {
  const calls = [];
  const f = async (url) => {
    calls.push(url);
    for (const [needle, resp] of routes) {
      if (url.includes(needle)) {
        const body = typeof resp === 'function' ? resp(url) : resp;
        if (body === null) throw new TypeError('Failed to fetch');
        return { ok: body.status == null || body.status < 400, status: body.status || 200, text: async () => (typeof body.text === 'string' ? body.text : JSON.stringify(body.json)) };
      }
    }
    throw new TypeError('Failed to fetch');
  };
  f.calls = calls;
  return f;
}

test('cleanDomain accepts a domain and refuses a URL, a bare word and junk', () => {
  assert.equal(D.cleanDomain('Example.COM'), 'example.com');
  assert.equal(D.cleanDomain('https://example.com/path?q=1'), 'example.com');
  assert.equal(D.cleanDomain('example.com:443'), 'example.com');
  assert.equal(D.cleanDomain('localhost'), '');
  assert.equal(D.cleanDomain('exa mple.com'), '');
  assert.equal(D.cleanDomain('-bad.com'), '');
  assert.equal(D.cleanDomain(''), '');
  assert.equal(D.cleanDomain('sub.example.co.uk'), 'sub.example.co.uk');
});

test('crt.sh names are collected, deduplicated and capped', async () => {
  const f = fakeFetch([['crt.sh', { json: [
    { name_value: 'a.example.com\nb.example.com', issuer_name: 'CA one', not_before: '2026-01-01T00:00:00', not_after: '2027-01-01T00:00:00' },
    { name_value: 'b.example.com', issuer_name: 'CA one', not_before: '2025-01-01T00:00:00', not_after: '2026-06-01T00:00:00' },
    { name_value: 'not a name!!', issuer_name: 'CA two', not_before: '', not_after: '' }
  ] }]]);
  const r = await D.crtNames('example.com', { fetch: f });
  assert.equal(r.ok, true);
  assert.deepEqual(r.names, ['a.example.com', 'b.example.com']);
  assert.deepEqual(r.issuers, ['CA one', 'CA two']);
  assert.equal(r.entries, 3);
  assert.equal(r.latest, Date.parse('2027-01-01T00:00:00'));
});

test('a crt.sh failure is reported, not turned into an empty success', async () => {
  const f = fakeFetch([['crt.sh', { status: 503, text: 'busy' }]]);
  const r = await D.crtNames('example.com', { fetch: f });
  assert.equal(r.ok, false);
  assert.equal(r.error, 'http-503');
  assert.deepEqual(r.names, []);
});

test('a network refusal is reported as network, not as an empty answer', async () => {
  const f = fakeFetch([]);
  const r = await D.doh('example.com', 'CAA', { fetch: f });
  assert.equal(r.ok, false);
  assert.equal(r.error, 'network');
  assert.deepEqual(r.answers, []);
});

test('DoH CAA and TLSA answers are read as text', async () => {
  const f = fakeFetch([['dns.google', { json: { Status: 0, Answer: [{ data: '0 issue "letsencrypt.org"' }, { data: '"ca.example"' }] } }]]);
  const r = await D.doh('example.com', 'CAA', { fetch: f });
  assert.equal(r.ok, true);
  assert.deepEqual(r.answers, ['0 issue "letsencrypt.org"', '"ca.example"']);
});

test('certificates from CT become grouped assets through the X.509 parser', () => {
  const pem = require('fs').readFileSync(require('path').join(__dirname, 'fixtures', 'certs', 'rsa2048.crt'), 'utf8');
  const a = D.assetsFromCerts([{ pem, dns: ['a.example.com'] }, { pem, dns: ['b.example.com'] }], Date.parse('2026-06-01T00:00:00Z'));
  assert.ok(a.items.length >= 2, JSON.stringify(a.items));
  const sig = a.items.find(i => /sha256WithRSAEncryption/.test(i.text));
  assert.ok(sig, JSON.stringify(a.items.map(i => i.text)));
  assert.ok(a.items.some(i => /rsaEncryption 2048/.test(i.text)), JSON.stringify(a.items.map(i => i.text)));
  assert.equal(a.groups.length, 1);
  assert.equal(a.groups[0].count, 2);
  assert.deepEqual(a.groups[0].hosts, ['a.example.com', 'b.example.com']);
  assert.ok(/CT · 2 certificates/.test(sig.where));
});

test('a discover run reports each source separately and never invents assets', async () => {
  const pem = require('fs').readFileSync(require('path').join(__dirname, 'fixtures', 'certs', 'rsa2048.crt'), 'utf8');
  const f = fakeFetch([
    ['crt.sh', { json: [{ name_value: 'example.com', issuer_name: 'CA', not_before: '2026-01-01T00:00:00', not_after: '2027-01-01T00:00:00' }] }],
    ['certspotter', { json: [{ cert: { type: 'cert', data: pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '') }, dns_names: ['example.com'], not_before: '2026-01-01T00:00:00', not_after: '2027-01-01T00:00:00' }] }],
    ['dns.google', { json: { Status: 0, Answer: [] } }]
  ]);
  const r = await D.discover('example.com', { fetch: f, now: Date.parse('2026-06-01T00:00:00Z') });
  assert.equal(r.ok, true);
  assert.equal(r.sources.length, 4);
  assert.equal(r.sources.every(s => s.ok), true);
  assert.deepEqual(r.names, ['example.com']);
  assert.ok(r.items.length >= 2);
  assert.ok(r.items.some(i => /rsaEncryption 2048/.test(i.text)));
});

test('when CT is unreachable discover says so and returns no assets', async () => {
  const f = fakeFetch([['crt.sh', { status: 502, text: 'bad gateway' }], ['certspotter', { status: 429, text: 'rate limited' }], ['dns.google', { json: { Status: 0 } }]]);
  const r = await D.discover('example.com', { fetch: f });
  assert.equal(r.items.length, 0);
  assert.equal(r.names.length, 0);
  assert.ok(r.notes.includes('crt-failed:http-502'), JSON.stringify(r.notes));
  assert.ok(r.notes.includes('ct-failed:http-429'), JSON.stringify(r.notes));
  assert.equal(r.sources.find(s => s.name === 'Cert Spotter').ok, false);
});

test('an invalid domain makes no request at all', async () => {
  const f = fakeFetch([]);
  const r = await D.discover('not a domain', { fetch: f });
  assert.equal(r.ok, false);
  assert.deepEqual(r.notes, ['bad-domain']);
  assert.equal(f.calls.length, 0);
});

test('discovered assets classify like any other source', () => {
  const pem = require('fs').readFileSync(require('path').join(__dirname, 'fixtures', 'certs', 'rsa2048.crt'), 'utf8');
  const a = D.assetsFromCerts([{ pem, dns: ['example.com'] }], Date.parse('2026-06-01T00:00:00Z'));
  const res = M.analyze.analyze({ sources: [{ label: 'CT: example.com', items: a.items, mode: 'ct', life: 5 }] });
  assert.ok(res.counts.total >= 2, JSON.stringify(res.counts));
  assert.equal(res.issues.filter(i => i.code === 'no-assets').length, 0);
});

test('discovery only ever talks to the four allow-listed origins', () => {
  const allowed = ['https://crt.sh', 'https://api.certspotter.com', 'https://dns.google', 'https://cloudflare-dns.com'];
  for (const url of Object.values(D.SRC)) assert.ok(allowed.some(a => url.startsWith(a)), url);
  const csp = /Content-Security-Policy" content="([^"]*)"/.exec(require('fs').readFileSync(require('path').join(__dirname, '..', 'index.html'), 'utf8'));
  for (const a of allowed) assert.ok(csp[1].includes(a), 'CSP must allow ' + a);
});

test('pemOf accepts base64 DER in an object, a PEM string, and refuses junk', () => {
  const b64 = 'MIIB' + 'A'.repeat(200);
  assert.ok(D.pemOf({ type: 'cert', data: b64 }).startsWith('-----BEGIN CERTIFICATE-----'));
  assert.equal(D.pemOf({ type: 'cert', data: 'not base64 !!' }), '');
  assert.equal(D.pemOf('-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----').includes('BEGIN CERTIFICATE'), true);
  assert.equal(D.pemOf({ type: 'spki', data: b64 }), '');
  assert.equal(D.pemOf(null), '');
});

test('spotterCerts reads the object shape Cert Spotter actually returns', async () => {
  const pem = require('fs').readFileSync(require('path').join(__dirname, 'fixtures', 'certs', 'rsa2048.crt'), 'utf8');
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const f = fakeFetch([['certspotter', { json: [{ cert: { type: 'cert', data: b64 }, dns_names: ['example.com'], not_before: '2026-01-01T00:00:00', not_after: '2027-01-01T00:00:00' }] }]]);
  const r = await D.spotterCerts('example.com', { fetch: f });
  assert.equal(r.ok, true);
  assert.equal(r.certs.length, 1);
  const a = D.assetsFromCerts(r.certs, Date.parse('2026-06-01T00:00:00Z'));
  assert.ok(a.items.some(i => /sha256WithRSAEncryption/.test(i.text)), JSON.stringify(a.items.map(i => i.text)));
});

test('an expiring certificate becomes one count, never a raw code with a hostname', () => {
  const pem = require('fs').readFileSync(require('path').join(__dirname, 'fixtures', 'certs', 'rsa2048.crt'), 'utf8');
  const notAfter = M.x509.parsePemAll(pem, 0).certs[0].notAfter;
  const soon = D.assetsFromCerts([{ pem, dns: ['a.example.com'] }], notAfter - 20 * 86400000);
  assert.deepEqual(soon.warnings, ['cert-expiring-count:1']);
  const far = D.assetsFromCerts([{ pem, dns: ['a.example.com'] }], notAfter - 200 * 86400000);
  assert.deepEqual(far.warnings, []);
  const expired = D.assetsFromCerts([{ pem, dns: ['a.example.com'] }], notAfter + 86400000);
  assert.deepEqual(expired.warnings, []);
});

test('every discovery note is a bare id, so the UI never prints an internal payload', async () => {
  const pem = require('fs').readFileSync(require('path').join(__dirname, 'fixtures', 'certs', 'rsa2048.crt'), 'utf8');
  const notAfter = M.x509.parsePemAll(pem, 0).certs[0].notAfter;
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const f = fakeFetch([
    ['crt.sh', { json: [{ name_value: 'example.com', issuer_name: 'CA', not_before: '2026-01-01T00:00:00', not_after: '2027-01-01T00:00:00' }] }],
    ['certspotter', { json: [{ cert: { type: 'cert', data: b64 }, dns_names: ['example.com'], not_before: '2026-01-01T00:00:00', not_after: '2027-01-01T00:00:00' }] }],
    ['dns.google', { json: { Status: 0, Answer: [] } }]
  ]);
  const r = await D.discover('example.com', { fetch: f, now: notAfter - 10 * 86400000 });
  assert.ok(r.notes.includes('cert-expiring-count:1'), JSON.stringify(r.notes));
  for (const n of r.notes) assert.match(n, /^[a-z-]+(:[a-z0-9-]+)?$/, JSON.stringify(r.notes));
});

test('a domain crt.sh names but Cert Spotter has no certificate for is not reported as having no certificate', async () => {
  const f = fakeFetch([
    ['crt.sh', { json: [{ name_value: 'www.example.com', issuer_name: 'X' }] }],
    ['certspotter', { json: [] }],
    ['dns', { json: { Status: 0, Answer: [] } }]
  ]);
  const r = await D.discover('https://www.example.com/ar?utm=1', { fetch: f });
  assert.equal(r.domain, 'www.example.com');
  assert.ok(r.names.length > 0, 'crt.sh names were not kept');
  assert.ok(!r.notes.includes('ct-no-certificates'), 'contradicting note present: ' + r.notes);
  assert.ok(r.notes.includes('ct-names-only'), r.notes.join());
});

test('a www host with no certificates also queries the name without www and says so', async () => {
  const f = fakeFetch([
    ['crt.sh', { json: [{ name_value: 'www.example.com' }] }],
    ['domain=www.example.com', { json: [] }],
    ['dns', { json: { Status: 0, Answer: [] } }]
  ]);
  const r = await D.discover('www.example.com', { fetch: f });
  assert.deepEqual(r.queried, ['www.example.com', 'example.com']);
  assert.ok(f.calls.some(u => u.includes('domain=example.com&')), 'parent was not queried');
  assert.ok(r.notes.includes('ct-names-only'), r.notes.join());
});
