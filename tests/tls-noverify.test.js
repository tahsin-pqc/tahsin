// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Certificate verification is on everywhere a response is read, and the few places that turn it off are
// handshakes that trust nothing. This file holds that line: an unmarked site fails, a site that is not on
// the list fails even when it carries a marker, the files that read a response stay closed, and the one
// remaining handshake probe is shown to send no request and to record the certificate verdict.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), https = require('https');
const root = path.join(__dirname, '..');

// Every file in the product that may turn peer verification off, with the reason it is allowed to. The
// reason is written in the code too, in a tls-noverify comment, so a reader meets it where it matters.
const ALLOWED = [
  'cli/lib/probe.js',                    // TLS handshake probe: measures the peer, sends no request, records the verdict
  'worker/handshake.js',                 // Cloudflare Worker handshake probe: one handshake, no request
  'worker/vercel/api/handshake.js',      // Vercel handshake function: one handshake per version, no request
];
// Files that read a response. None of them may turn verification off: a header, a cookie or a page read
// over an unverified connection is not what a browser sees, so it is not evidence about the site.
const CLOSED = ['cli/lib/web.js', 'cli/lib/look.js', 'cli/lib/hygiene.js', 'worker/vercel/api/headers.js'];

const walk = dir => fs.readdirSync(dir, { withFileTypes: true }).flatMap(e => e.isDirectory()
  ? (e.name === 'node_modules' || e.name === '.git' ? [] : walk(path.join(dir, e.name)))
  : [path.join(dir, e.name)]);

test('every place that turns verification off is on the list, marked in the code, and says why', () => {
  const files = ['cli', 'worker'].flatMap(d => walk(path.join(root, d))).filter(f => /\.(m?js)$/.test(f));
  const found = [];
  for (const f of files) {
    const lines = fs.readFileSync(f, 'utf8').split('\n');
    lines.forEach((line, i) => {
      if (!/rejectUnauthorized\s*:\s*false/.test(line) || /^\s*\/\//.test(line)) return;
      const rel = path.relative(root, f);
      found.push(rel);
      const above = lines.slice(Math.max(0, i - 6), i).join('\n');
      assert.match(above, /tls-noverify:/, rel + ':' + (i + 1) + ' turns certificate verification off with no tls-noverify reason in the six lines above it');
    });
  }
  assert.deepEqual([...new Set(found)].sort(), ALLOWED.slice().sort(), 'the set of files that turn verification off changed: add the reason in the code and this list, or keep verification on');
});

test('a response is never read over an unverified connection', () => {
  for (const rel of CLOSED) {
    const text = fs.readFileSync(path.join(root, rel), 'utf8');
    assert.ok(!/rejectUnauthorized\s*:\s*false/.test(text), rel + ' reads a response with certificate verification off');
    assert.match(text, /rejectUnauthorized:\s*true/, rel + ' does not say that it verifies the peer');
  }
  // The probe reads no response at all, so it cannot report one: it must not carry an HTTP client.
  const probe = fs.readFileSync(path.join(root, 'cli/lib/probe.js'), 'utf8');
  assert.ok(!/require\(['"](node:)?https?['"]\)/.test(probe), 'the handshake probe imported an HTTP client');
  assert.ok(!/\bhttps?\.(request|get)\(/.test(probe), 'the handshake probe sent an HTTP request');
});

// A real TLS server with a certificate no trust store knows, made for this test only.
const loopcert = require('../cli/lib/loopcert');
const withTls = (fn) => new Promise((resolve, reject) => {
  const kp = loopcert.loopKeyPair();
  const srv = https.createServer({ key: kp.key, cert: kp.cert }, (q, r) => { r.setHeader('content-type', 'text/html'); r.end('<html><body>ok</body></html>'); });
  srv.on('error', reject);
  srv.listen(0, '127.0.0.1', async () => { try { resolve(await fn(srv.address().port, kp)); } finally { srv.close(); } });
});

test('an untrusted chain is refused, not read: the web request and the HSTS check report it and read nothing', async () => {
  const W = require('../cli/lib/web'), H = require('../cli/lib/hygiene');
  await withTls(async (port, kp) => {
    const url = 'https://127.0.0.1:' + port + '/';
    const refused = await W.req(url, { timeout: 3000 });
    assert.ok(refused.error, 'the request did not fail');
    assert.equal(refused.certError, true, 'a certificate failure was not recognised as one: ' + refused.error);
    assert.equal(refused.body, undefined, 'a body was read over an unverified connection');
    const h = await H.hsts('127.0.0.1', port, 3000);
    assert.equal(h.status, 'not-assessed', 'the HSTS check reported a header read over an unverified connection');
    assert.match(h.evidence, /certificate chain did not validate/);
    assert.match(h.evidence, /--ca FILE/);

    // The supported way to scan a host behind a CA this machine does not have: name the CA. Verification
    // stays on; the peer still has to prove its chain.
    const trusted = await W.req(url, { timeout: 3000, ca: kp.cert });
    assert.equal(trusted.status, 200, 'naming the CA did not let the request through: ' + trusted.error);
    assert.match(trusted.body.toString(), /ok/);
    const h2 = await H.hsts('127.0.0.1', port, 3000, { ca: kp.cert });
    assert.equal(h2.status, 'finding', 'a trusted chain with no HSTS header is a finding, not a refusal');
  });
});

test('the handshake probe still measures an untrusted host, sends no request, and records the verdict', async () => {
  const P = require('../cli/lib/probe');
  await withTls(async (port) => {
    const r = await P.hs('127.0.0.1', port, { minVersion: 'TLSv1.2', maxVersion: 'TLSv1.2' }, 3000);
    assert.ok(r && r.protocol, 'the handshake did not complete');
    assert.ok(r.cert && r.cert.raw, 'the peer certificate was not read');
    assert.match(String(r.authError), /SELF_SIGNED|DEPTH_ZERO|CERT|VERIFY/, 'the certificate verdict was not recorded: ' + r.authError);
    assert.equal(r.body, undefined, 'the handshake probe returned a response body');
    assert.equal(r.headers, undefined, 'the handshake probe returned response headers');
  });
});
