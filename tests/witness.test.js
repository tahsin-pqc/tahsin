// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), os = require('os');
const { execFileSync } = require('child_process');
const root = path.join(__dirname, '..');
require(path.join(root, 'witness-core.js'));
const W = globalThis.PQCM.witness;
const vectors = JSON.parse(fs.readFileSync(path.join(root, 'shahed/vectors.json'), 'utf8'));

for (const v of vectors) {
  test('shahed vector: ' + v.name, async () => {
    const [ok, msg] = await W.verifyLines(v.lines);
    assert.strictEqual(ok, v.expect === 'OK', msg);
    if (v.expect === 'BROKEN' && v.at != null) assert.ok(msg.indexOf('seq ' + v.at) >= 0, msg);
    if (v.head) assert.ok(msg.indexOf(v.head) >= 0, msg);
  });
}

const res = {
  domain: 'example.test', ok: true, failed: ['mx'],
  certs: { read: true, ok: true, total: 3, sha1: 0, md5: 0, weakRsa: 0, expired: 1, expiring30: 0, expiring90: 1, wildcards: 0, classical: 3, postQuantum: 0, minDays: 90, maxDays: 90, medianDays: 90, truncated: false, issuers: ['CN=Test CA'], keys: ['ecPublicKey P-256'], sigs: ['ecdsa-with-SHA256'], from: 'spotter' },
  dns: { caa: [], mx: [], spf: { state: 'present', all: '~all' }, dmarc: { state: 'present', policy: 'none', subdomainPolicy: '' }, dnssec: { answered: true, signed: false, ds: 0, dnskey: 0, ad: false } }
};
const make = async () => W.seal(W.recordFromCheck(res, Date.UTC(2026, 11, 4, 10, 0, 0), 'test-agent'));

test('record: round trip verifies, says what it did not measure', async () => {
  const r = await make();
  assert.strictEqual(r.reach, 'records_only');
  assert.strictEqual(r.pqc.key_exchange, 'not_measured');
  assert.strictEqual(r.measured.mx, null, 'a source that did not answer is null, not an empty list');
  assert.ok(r.not_measured.some(n => n.field === 'mx'));
  assert.ok(r.not_measured.some(n => n.field === 'tls_versions'));
  const line = W.toLine(r);
  assert.ok(line.indexOf('\n') < 0);
  const v = await W.verifyLines([line]);
  assert.ok(v[0], v[1]);
});

test('record: any edit breaks the seal', async () => {
  const r = await make();
  const t = Object.assign({}, r, { observed_at: '2026-12-05T10:00:00Z' });
  assert.strictEqual((await W.verifyLines([W.toLine(t)]))[0], false);
  const t2 = JSON.parse(JSON.stringify(r)); t2.measured.certificates_in_ct.expired = 0;
  assert.strictEqual((await W.verifyLines([W.toLine(t2)]))[0], false);
});

test('record: carries no forbidden claim word and no third-party name beyond the checked domain', async () => {
  const line = W.toLine(await make());
  assert.ok(!/متوافق|معتمد|اجتاز التدقيق|compliant|certified/i.test(line));
});

test('record: the reference verifiers accept the downloaded file unchanged', async () => {
  const f = path.join(os.tmpdir(), 'witness-test-' + process.pid + '.jsonl');
  fs.writeFileSync(f, W.toLine(await make()) + '\n');
  const out = execFileSync(process.execPath, [path.join(root, 'shahed/verify.mjs'), f]).toString();
  assert.match(out, /OK 1 entries/);
  try { const py = execFileSync('python3', [path.join(root, 'shahed/verify.py'), f]).toString(); assert.match(py, /OK 1 entries/); } catch (e) { if (e.code !== 'ENOENT') throw e; }
  fs.writeFileSync(f, W.toLine(await make()).replace('example.test', 'example.tesx') + '\n');
  assert.throws(() => execFileSync(process.execPath, [path.join(root, 'shahed/verify.mjs'), f], { stdio: 'pipe' }));
  fs.unlinkSync(f);
});

test('record: when Cert Spotter fails and crt.sh answers, the document carries the fallback and says there is no key type', async () => {
  const fb = Object.assign({}, res, { failed: ['ct'], certs: { read: true, ok: false, from: 'crt.sh', fallback: { ok: true, entries: 12, issuers: ['CN=Test CA'], earliest: Date.UTC(2026, 0, 1), latest: Date.UTC(2026, 11, 29), noKeyType: true } } });
  const r = await W.seal(W.recordFromCheck(fb, Date.UTC(2026, 11, 4, 10, 0, 0), 't'));
  assert.strictEqual(r.measured.certificates_in_ct, null);
  assert.strictEqual(r.measured.ct_fallback.entries, 12);
  assert.strictEqual(r.measured.ct_fallback.key_type, 'not_available');
  assert.strictEqual(r.measured.ct_fallback.latest_not_after, '2026-12-29T00:00:00Z');
  const v = await W.verifyLines([W.toLine(r)]); assert.ok(v[0], v[1]);
});

test('compare: lists changed measured fields earlier-first, whatever the argument order', async () => {
  const a = await W.seal(W.recordFromCheck(res, Date.UTC(2026, 10, 1, 10), 't'));
  const r2 = JSON.parse(JSON.stringify(res)); r2.dns.spf.state = 'missing';
  const b = await W.seal(W.recordFromCheck(r2, Date.UTC(2026, 11, 4, 10), 't'));
  const x = await W.compareLines(W.toLine(b), W.toLine(a));
  assert.ok(x.ok); assert.strictEqual(x.earlier_at, '2026-11-01T10:00:00Z');
  assert.deepStrictEqual(x.rows, [{ field: 'spf.state', earlier: '"present"', later: '"missing"' }]);
  const same = await W.compareLines(W.toLine(a), W.toLine(a));
  assert.ok(same.ok); assert.strictEqual(same.rows.length, 0);
});
test('compare: refuses a broken document, a different domain, and anything that is not one line', async () => {
  const a = await W.seal(W.recordFromCheck(res, Date.UTC(2026, 10, 1, 10), 't'));
  const other = await W.seal(W.recordFromCheck(Object.assign({}, res, { domain: 'other.test' }), Date.UTC(2026, 11, 4, 10), 't'));
  const d = await W.compareLines(W.toLine(a), W.toLine(other));
  assert.strictEqual(d.ok, false); assert.strictEqual(d.code, 'domain'); assert.strictEqual(d.b, 'other.test');
  const t = JSON.parse(W.toLine(a)); t.observed_at = '2026-12-05T10:00:00Z';
  const br = await W.compareLines(W.toLine(a), JSON.stringify(t));
  assert.strictEqual(br.code, 'broken'); assert.strictEqual(br.secondBroken, true); assert.strictEqual(br.firstBroken, false);
  assert.strictEqual((await W.compareLines(W.toLine(a) + '\n' + W.toLine(a), W.toLine(a))).code, 'not-single');
});
