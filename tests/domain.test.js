// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..');
require(path.join(root, 'src/x509.js'));
require(path.join(root, 'src/equations.js'));
require(path.join(root, 'domain-core.js'));
const D = globalThis.PQCM.domain;
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

// A fake fetch: routes by URL substring. No network in tests.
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

// A real certificate from the fixtures, handed over the way Cert Spotter hands one back.
function spotterRow(file, dns, notBefore, notAfter) {
  const pem = read('tests/fixtures/certs/' + file);
  const data = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  return { id: '1', dns_names: dns, not_before: notBefore, not_after: notAfter, cert: { type: 'cert', data: data } };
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

test('SPF: the all qualifier is read, and only +all / ?all / no all is weak', () => {
  const at = s => D.readSpf([{ data: s }]);
  assert.equal(at('"v=spf1 include:_spf.example.com -all"').all, '-all');
  assert.equal(at('"v=spf1 include:_spf.example.com -all"').weak, false);
  assert.equal(at('"v=spf1 ip4:192.0.2.1 ~all"').all, '~all');
  assert.equal(at('"v=spf1 ip4:192.0.2.1 ~all"').weak, false);
  assert.equal(at('"v=spf1 +all"').weak, true);
  assert.equal(at('"v=spf1 include:example.com"').weak, true);
  assert.equal(at('"v=spf1 include:example.com"').all, '');
  assert.equal(D.readSpf([{ data: '"some-other-txt"' }]).state, 'missing');
  assert.equal(D.readSpf([]).state, 'missing');
});

test('DMARC: p=none is present but weak, p=reject is not, a record with no p is weak', () => {
  assert.equal(D.readDmarc([{ data: '"v=DMARC1; p=reject; rua=mailto:a@example.com"' }]).policy, 'reject');
  assert.equal(D.readDmarc([{ data: '"v=DMARC1; p=reject"' }]).weak, false);
  assert.equal(D.readDmarc([{ data: '"v=DMARC1; p=none"' }]).weak, true);
  assert.equal(D.readDmarc([{ data: '"v=DMARC1; p=quarantine; sp=none"' }]).subdomainPolicy, 'none');
  assert.equal(D.readDmarc([{ data: '"v=DMARC1; rua=mailto:a@example.com"' }]).policy, '');
  assert.equal(D.readDmarc([]).state, 'missing');
});

test('MX: the null MX is kept as a fact, not dropped as empty', () => {
  assert.deepEqual(D.readMx([{ data: '0 .' }]), ['0 .']);
  assert.deepEqual(D.readMx([{ data: '10 mail.example.com.' }]), ['10 mail.example.com']);
  assert.deepEqual(D.readMx([{ data: '10 mail.example.com.' }, { data: '10 mail.example.com.' }]), ['10 mail.example.com']);
  assert.deepEqual(D.readMx([]), []);
});

test('a broken algorithm in a published certificate is P0, and a classical one is P1', async () => {
  const f = fakeFetch([
    ['api.certspotter.com', { json: [
      spotterRow('sha1rsa1024.crt', ['example.com'], '2020-01-01T00:00:00Z', '2030-01-01T00:00:00Z'),
      spotterRow('rsa2048.crt', ['example.com'], '2025-01-01T00:00:00Z', '2026-06-01T00:00:00Z')
    ] }],
    ['cloudflare-dns.com', { json: { Status: 0, Answer: [{ type: 5, data: '10 mail.example.com.' }] } }]
  ]);
  const r = await D.check('example.com', { fetch: f, now: Date.parse('2026-03-01T00:00:00Z') });
  assert.equal(r.ok, true);
  assert.equal(r.certs.ok, true);
  assert.equal(r.certs.total, 2);
  assert.ok(r.certs.sha1 >= 1, 'the SHA-1 certificate is counted');
  assert.ok(r.certs.weakRsa >= 1, 'the RSA-1024 certificate is counted');
  assert.ok(r.findings.some(x => x.id === 'cert-sha1' && x.pr === 'P0'));
  assert.ok(r.findings.some(x => x.id === 'cert-rsa-small' && x.pr === 'P0'));
  assert.ok(r.findings.some(x => x.id === 'cert-classical' && x.pr === 'P1'));
  assert.equal(r.level, 'critical');
  assert.ok(r.certs.issuers.length >= 1, 'the issuer CN comes out of the certificate itself');
});

test('a rate-limited Cert Spotter is reported as such and invents no certificate finding', async () => {
  const f = fakeFetch([
    ['api.certspotter.com', { status: 429, text: '{"code":"rate_limited"}' }],
    ['cloudflare-dns.com', { json: { Status: 0, Answer: [] } }]
  ]);
  const r = await D.check('example.com', { fetch: f });
  const ct = r.sources.find(s => /Cert Spotter/.test(s.name));
  assert.equal(ct.ok, false);
  assert.equal(ct.error, 'rate-limited');
  assert.ok(r.notes.includes('ct-failed:rate-limited'));
  assert.equal(r.findings.filter(x => /^cert-/.test(x.id)).length, 0);
  assert.equal(r.certs.ok, false);
});

test('an empty Certificate Transparency answer is a note, never a clean bill of health', async () => {
  const f = fakeFetch([
    ['api.certspotter.com', { json: [] }],
    ['cloudflare-dns.com', { json: { Status: 0, Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }] } }]
  ]);
  const r = await D.check('tahsin-pqc.github.io', { fetch: f });
  assert.ok(r.notes.includes('ct-empty'));
  assert.equal(r.certs.total, 0);
  assert.equal(r.findings.filter(x => /^cert-/.test(x.id)).length, 0, 'no certificate finding is made from an empty answer');
  assert.ok(r.dns.caa.length === 1);
});

test('when Cloudflare does not answer, Google answers and the page says which resolver did', async () => {
  const f = fakeFetch([
    ['cloudflare-dns.com', null],
    ['dns.google', { json: { Status: 0, AD: true, Answer: [{ type: 43, data: '12345 8 2 ABCDEF' }] } }]
  ]);
  const r = await D.doh('example.com', 'DS', { fetch: f });
  assert.equal(r.ok, true);
  assert.equal(r.resolver, 'Google DoH');
  assert.equal(r.ad, true);
  assert.equal(r.answers.length, 1);
});

test('when neither resolver answers, the failure is the answer, not an empty record', async () => {
  const f = fakeFetch([['dns.google', null], ['cloudflare-dns.com', null]]);
  const r = await D.doh('example.com', 'MX', { fetch: f });
  assert.equal(r.ok, false);
  assert.deepEqual(r.answers, []);
  assert.equal(r.attempts.length, 2);
});

test('DNSSEC is only called off when a resolver actually answered', async () => {
  const f = fakeFetch([
    ['api.certspotter.com', { json: [] }],
    ['cloudflare-dns.com', null],
    ['dns.google', null]
  ]);
  const r = await D.check('example.com', { fetch: f });
  assert.equal(r.dns.dnssec.answered, false);
  assert.equal(r.findings.some(x => x.id === 'dnssec-off'), false, 'no DNSSEC finding without an answer');
});

test('the Mosca window uses the visitor\'s numbers, and marks the ones it assumed', () => {
  const def = D.moscaWindow(null, {});
  assert.equal(def.Y, 5);
  assert.equal(def.Z, 15);
  assert.equal(def.X, 10);
  assert.equal(def.sum, 15);
  assert.equal(def.margin, 0);
  assert.equal(def.exposed, false, 'x + y = z is not exposed: the inequality is strict');
  assert.equal(def.assumed.x, true);
  const own = D.moscaWindow({ x: 2, y: 1, z: 15 }, {});
  assert.equal(own.sum, 3);
  assert.equal(own.exposed, false);
  assert.equal(own.assumed.x, false);
  assert.ok(/Mosca/.test(own.src) && /eprint\.iacr\.org/.test(own.src), 'the source travels with the number');
  assert.equal(D.moscaWindow({ x: -1, y: 5, z: 15 }, {}).X, 10, 'a nonsense number falls back to the default');
});

test('every request the page makes goes to one of the three named hosts', async () => {
  const f = fakeFetch([
    ['api.certspotter.com', { json: [] }],
    ['cloudflare-dns.com', { json: { Status: 0, Answer: [] } }]
  ]);
  await D.check('example.com', { fetch: f });
  const hosts = new Set(f.calls.map(u => new URL(u).host));
  assert.deepEqual([...hosts].sort(), ['api.certspotter.com', 'cloudflare-dns.com']);
  for (const u of f.calls) assert.ok(!/example\.com/.test(new URL(u).host), 'nothing is sent to the domain itself');
});

test('when Cert Spotter refuses, crt.sh fills the log and the page says it has no key type', async () => {
  const f = fakeFetch([
    ['api.certspotter.com', { status: 429, text: '{}' }],
    ['crt.sh', { json: [
      { name_value: 'example.com\nwww.example.com', issuer_name: 'CA one', not_before: '2026-01-01T00:00:00', not_after: '2026-06-01T00:00:00' },
      { name_value: 'example.com', issuer_name: 'CA two', not_before: '2025-01-01T00:00:00', not_after: '2027-01-01T00:00:00' }
    ] }],
    ['cloudflare-dns.com', { json: { Status: 0, Answer: [{ type: 257, data: '0 issue "letsencrypt.org"' }] } }]
  ]);
  const r = await D.check('example.com', { fetch: f });
  assert.equal(r.certs.from, 'crt.sh');
  assert.equal(r.certs.read, true, 'the log was read, just from the second source');
  assert.deepEqual(r.failed, ['ct']);
  assert.deepEqual(r.certs.fallback.names, ['example.com', 'www.example.com']);
  assert.deepEqual(r.certs.fallback.issuers, ['CA one', 'CA two']);
  assert.equal(r.certs.fallback.earliest, Date.parse('2025-01-01T00:00:00'));
  assert.equal(r.certs.fallback.latest, Date.parse('2027-01-01T00:00:00'));
  assert.equal(r.certs.fallback.noKeyType, true);
  assert.equal(r.findings.filter(x => /^cert-/.test(x.id)).length, 0, 'no certificate finding without a certificate');
  assert.equal(r.certs.total, 0, 'nothing was classified');
});

test('when both transparency sources refuse, the certificates are unknown and the check says so', async () => {
  const f = fakeFetch([
    ['api.certspotter.com', { status: 429, text: '{}' }],
    ['crt.sh', { status: 503, text: 'busy' }],
    ['cloudflare-dns.com', { json: { Status: 0, Answer: [] } }]
  ]);
  const r = await D.check('example.com', { fetch: f });
  assert.equal(r.certs.read, false);
  assert.equal(r.certs.from, null);
  assert.deepEqual(r.failed, ['ct']);
  assert.ok(r.notes.includes('crt-failed:http-503'));
  assert.equal(r.findings.filter(x => /^cert-/.test(x.id)).length, 0);
});

test('a failing DNS source is listed as a gap, not left out of the verdict', async () => {
  const f = fakeFetch([
    ['api.certspotter.com', { json: [] }],
    ['dns.google', null],
    ['cloudflare-dns.com', (url) => (/_dmarc/.test(url) ? null : { json: { Status: 0, Answer: [] } })]
  ]);
  const r = await D.check('example.com', { fetch: f });
  assert.ok(r.failed.indexOf('dmarc') >= 0, 'the DMARC source is named as missing');
});
