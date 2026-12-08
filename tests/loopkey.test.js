// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The loopback identity the TLS probe uses: made at run time, never reused across runs, a real
// certificate for localhost, and a client that verifies the peer instead of trusting anything.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), tls = require('tls'), crypto = require('crypto');
const { spawnSync, execFileSync } = require('child_process');
const root = path.join(__dirname, '..');
const hyg = require('../cli/lib/hygiene');
const loopcert = require('../cli/lib/loopcert');

const withServer = (kp, version, fn) => new Promise((resolve, reject) => {
  const srv = tls.createServer(hyg.serverOptions(kp, version), s => { s.on('error', () => {}); s.end(); });
  srv.on('error', reject);
  srv.listen(0, '127.0.0.1', async () => {
    try { resolve(await fn(srv.address().port)); } catch (e) { reject(e); } finally { srv.close(); }
  });
});
const dial = (options) => new Promise(res => {
  const c = tls.connect(options, () => { c.destroy(); res('ok'); });
  c.on('error', e => res(e.code || e.message));
});

test('the identity is generated at run time: no key or certificate is stored in the source', () => {
  for (const f of fs.readdirSync(path.join(root, 'cli/lib'))) {
    const text = fs.readFileSync(path.join(root, 'cli/lib', f), 'utf8');
    assert.ok(!/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(text), f + ' carries a private key');
    assert.ok(!/-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=]{40,}/.test(text), f + ' carries a certificate');
  }
  const kp = loopcert.loopKeyPair();
  assert.match(kp.cert, /^-----BEGIN CERTIFICATE-----/);
  assert.match(kp.key, /^-----BEGIN PRIVATE KEY-----/);
});

test('one process reuses one identity, and two processes never share one', () => {
  const a = loopcert.loopKeyPair(), b = loopcert.loopKeyPair();
  assert.equal(a.fingerprint, b.fingerprint);
  const code = 'process.stdout.write(require(' + JSON.stringify(path.join(root, 'cli/lib/loopcert')) + ').loopKeyPair().fingerprint)';
  const one = spawnSync(process.execPath, ['-e', code], { encoding: 'utf8' });
  const two = spawnSync(process.execPath, ['-e', code], { encoding: 'utf8' });
  assert.equal(one.status, 0, one.stderr);
  assert.equal(two.status, 0, two.stderr);
  assert.match(one.stdout, /^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
  assert.notEqual(one.stdout, two.stdout, 'two runs generated the same certificate');
  assert.notEqual(one.stdout, a.fingerprint, 'a second process reused this process certificate');
});

test('the certificate is a valid v3 server certificate for localhost with the right dates', () => {
  const kp = loopcert.loopKeyPair();
  const x = new crypto.X509Certificate(kp.cert);
  assert.equal(x.subject, 'CN=localhost');
  assert.equal(x.issuer, 'CN=localhost');
  assert.match(x.subjectAltName, /DNS:localhost/);
  assert.match(x.subjectAltName, /IP Address:127\.0\.0\.1/);
  assert.equal(x.ca, false);
  const from = Date.parse(x.validFrom), to = Date.parse(x.validTo), now = Date.now();
  assert.ok(from < now && now < to, 'the certificate is not valid right now');
  assert.ok(to - from <= 2 * 24 * 3600 * 1000, 'the certificate lives longer than two days');
  // The key and the certificate are one pair: the same public key on both sides.
  const a = crypto.createPublicKey(kp.key).export({ type: 'spki', format: 'der' });
  const b = x.publicKey.export({ type: 'spki', format: 'der' });
  assert.deepEqual(a, b);
});

test('openssl accepts the certificate: chain, hostname, IP and dates', (t) => {
  const kp = loopcert.loopKeyPair();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-loopcert-'));
  const cert = path.join(dir, 'cert.pem'), key = path.join(dir, 'key.pem');
  fs.writeFileSync(cert, kp.cert);
  fs.writeFileSync(key, kp.key);
  const openssl = (args) => spawnSync('openssl', args, { encoding: 'utf8' });
  const probe = openssl(['version']);
  if (probe.error || probe.status !== 0) { t.skip('openssl is not installed on this machine'); return; }
  const chain = openssl(['verify', '-CAfile', cert, cert]);
  assert.equal(chain.status, 0, chain.stdout + chain.stderr);
  const host = openssl(['verify', '-CAfile', cert, '-verify_hostname', 'localhost', cert]);
  assert.equal(host.status, 0, host.stdout + host.stderr);
  const ip = openssl(['verify', '-CAfile', cert, '-verify_ip', '127.0.0.1', cert]);
  assert.equal(ip.status, 0, ip.stdout + ip.stderr);
  const text = execFileSync('openssl', ['x509', '-in', cert, '-noout', '-text'], { encoding: 'utf8' });
  assert.match(text, /Version: 3 \(0x2\)/);
  assert.match(text, /Signature Algorithm: sha256WithRSAEncryption/);
  // Compare the distinguished-name value, not the spacing openssl happens to print. OpenSSL 3 here
  // prints "CN = localhost"; the openssl on a GitHub runner prints "CN=localhost". Both are the same
  // name, and a wrong name still fails.
  const dn = (label) => {
    const m = text.match(new RegExp('^\\s*' + label + ':[ \\t]*(.+)$', 'm'));
    return m ? m[1].trim().replace(/\s*=\s*/g, '=') : '';
  };
  assert.equal(dn('Issuer'), 'CN=localhost', 'openssl reads the issuer as something else');
  assert.equal(dn('Subject'), 'CN=localhost', 'openssl reads the subject as something else');
  assert.match(text, /CA:FALSE/);
  assert.match(text, /DNS:localhost,\s*IP Address:127\.0\.0\.1/);
  const dates = text.match(/Not Before: (.+)\n\s+Not After : (.+)/);
  assert.ok(dates, text);
  assert.ok(Date.parse(dates[1]) < Date.now() && Date.now() < Date.parse(dates[2]), 'openssl dates do not bracket now');
  // The private key is the one the certificate was issued for.
  const fromCert = execFileSync('openssl', ['x509', '-in', cert, '-noout', '-pubkey'], { encoding: 'utf8' });
  const fromKey = execFileSync('openssl', ['pkey', '-in', key, '-pubout'], { encoding: 'utf8' });
  assert.equal(fromCert.trim(), fromKey.trim());
});

test('the probe client verifies the peer: its own certificate connects, a different one is refused', async () => {
  const kp = loopcert.loopKeyPair();
  const other = loopcert.newPair();
  const options = hyg.clientOptions(kp, 'TLSv1.2', 1);
  assert.equal(options.rejectUnauthorized, true, 'the probe client turned certificate verification off');
  assert.equal(options.ca, kp.cert);
  assert.equal(await withServer(kp, 'TLSv1.2', port => dial(hyg.clientOptions(kp, 'TLSv1.2', port))), 'ok');
  const refused = await withServer(other, 'TLSv1.2', port => dial(hyg.clientOptions(kp, 'TLSv1.2', port)));
  assert.notEqual(refused, 'ok', 'the probe accepted a certificate it did not generate');
  assert.match(refused, /SELF_SIGNED|CERT|VERIFY|EPROTO/);
});

test('the probe reports every protocol version it is asked about, with verification on', async () => {
  for (const v of ['TLSv1.2', 'TLSv1.3']) assert.equal(await hyg.clientCanSpeak(v), true, v);
});

test('every request under cli/ that turns verification off says why, and the probe verifies', () => {
  const walk = dir => fs.readdirSync(dir, { withFileTypes: true }).flatMap(e => e.isDirectory() ? walk(path.join(dir, e.name)) : [path.join(dir, e.name)]);
  const files = walk(path.join(root, 'cli')).filter(f => f.endsWith('.js'));
  const offenders = [];
  for (const f of files) {
    const lines = fs.readFileSync(f, 'utf8').split('\n');
    lines.forEach((line, i) => {
      if (!/rejectUnauthorized\s*:\s*false/.test(line) || /^\s*\/\//.test(line)) return;
      // Each one carries its reason in a tls-noverify comment just above it, so a new one cannot slip in
      // silently: it has to say, in the code, why verification is off for that request.
      const above = lines.slice(Math.max(0, i - 6), i).join('\n');
      if (!/tls-noverify:/.test(above)) offenders.push(path.relative(root, f) + ':' + (i + 1));
    });
  }
  assert.deepEqual(offenders, []);
  // The probe's own client is the one that must verify, and it says so where it is defined.
  const hyg = fs.readFileSync(path.join(root, 'cli/lib/hygiene.js'), 'utf8');
  assert.match(hyg, /rejectUnauthorized: true/);
  // The HSTS request reads a header a browser would only see from a validated chain, so it verifies too and
  // has no bypass left to count. tests/tls-noverify.test.js owns the full list of remaining handshake sites.
  assert.equal((hyg.match(/rejectUnauthorized:\s*false/g) || []).length, 0, 'the HSTS request turned verification off');
});
