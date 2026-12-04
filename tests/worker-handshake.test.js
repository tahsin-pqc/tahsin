// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The handshake worker is deployed by whoever reads the site, so its contract has to hold in the file
// alone: the port is not a parameter, the answer is labelled an external observation, it bounds its own
// work, and it does not pretend to answer questions this runtime cannot answer. Cloudflare's node:tls
// throws on ALPNProtocols and silently drops minVersion/maxVersion (cloudflare/workerd#8605), and it may
// not return a peer certificate at all - so the file must not pin versions, and must say plainly when a
// certificate did not come back instead of returning an empty array that reads like "no chain".
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');

const SRC = fs.readFileSync(path.join(__dirname, '..', 'worker', 'handshake.js'), 'utf8');

// The worker reaches for `caches`, which only exists on the edge; the refusals below happen before any
// probe, so they can be checked here without opening a connection.
globalThis.caches = { default: { match: async () => undefined, put: async () => {} } };

const worker = () => import(path.join(__dirname, '..', 'worker', 'handshake.js')).then((m) => m.default);
const call = async (url, init) => (await worker()).fetch(new Request(url, init));

test('the worker refuses a port, an IP address and a reserved name instead of probing them', async () => {
  let r = await call('https://w.example/handshake?host=example.com&port=22');
  assert.equal(r.status, 400);
  assert.match((await r.json()).error, /port 443 only/);

  r = await call('https://w.example/handshake?host=192.0.2.10');
  assert.equal(r.status, 400);

  r = await call('https://w.example/handshake?host=printer.local');
  assert.equal(r.status, 400);

  r = await call('https://w.example/handshake');
  assert.equal(r.status, 400);
});

test('the worker answers only GET on /handshake, and preflights with the one origin', async () => {
  let r = await call('https://w.example/handshake?host=example.com', { method: 'POST' });
  assert.equal(r.status, 405);

  r = await call('https://w.example/other?host=example.com');
  assert.equal(r.status, 404);

  r = await call('https://w.example/handshake?host=example.com', { method: 'OPTIONS' });
  assert.equal(r.status, 204);
  assert.equal(r.headers.get('access-control-allow-origin'), 'https://tahsin-pqc.github.io');
});

test('the port is a constant, and the answer says handshake rather than scan', () => {
  assert.match(SRC, /const PORT = 443;/);
  assert.doesNotMatch(SRC, /searchParams\.get\('port'\)/);
  assert.match(SRC, /Not a port scan/);
});

test('the worker does not pass options this runtime rejects or silently drops', () => {
  // ALPNProtocols throws ERR_OPTION_NOT_IMPLEMENTED on Workers, and min/maxVersion are dropped without
  // a word: pinning a version here would produce an answer that looks tested and is not.
  assert.doesNotMatch(SRC, /ALPNProtocols\s*:/);
  assert.doesNotMatch(SRC, /\bminVersion\s*:|\bmaxVersion\s*:/);
});

test('the answer is labelled an external observation, not an owner declaration', () => {
  assert.match(SRC, /observation: 'external'/);
  assert.match(SRC, /declared_by_owner: false/);
});

test('the worker bounds itself: a per-IP limit and a cap on probes in flight', () => {
  assert.match(SRC, /const RATE_LIMIT = \d+;/);
  assert.match(SRC, /const RATE_WINDOW_MS = \d+;/);
  assert.match(SRC, /const MAX_IN_FLIGHT = \d+;/);
  assert.match(SRC, /, 429,/);
  assert.match(SRC, /'retry-after'/);
});

test('TLS versions are reported as not asked, never as tested or refused', () => {
  assert.match(SRC, /versions: \{/);
  assert.match(SRC, /tested: \[\]/);
  assert.match(SRC, /accepted: null/);
  assert.match(SRC, /cannot pin a version/);
});

test('a certificate the runtime does not return is named, not turned into an empty chain', () => {
  assert.match(SRC, /certificate_chain: /);
  assert.match(SRC, /certificate_chain_unavailable/);
  assert.match(SRC, /returned no peer certificate/);
  // An empty array must never be the answer for "the runtime gave us nothing".
  assert.match(SRC, /chain: out\.length \? out : null/);
});

test('a handshake that did not complete is not cached', () => {
  assert.match(SRC, /if \(body\.handshake === 'completed'\)/);
});

// The Vercel function runs on full Node. Where that Node's OpenSSL cannot offer TLS 1.0/1.1 at all, tls.connect
// fails locally before a byte is sent. That must land in "not testable here", never in "refused".
test('vercel: a local no-protocols error is reported as not tested, a remote failure as refused', async () => {
  const { EventEmitter } = require('events');
  const tls = require('node:tls');
  const real = tls.connect;
  const handler = require('../worker/vercel/api/handshake.js');
  const codes = { 'TLS 1.0': 'ERR_SSL_NO_PROTOCOLS_AVAILABLE', 'TLS 1.1': 'ERR_SSL_NO_PROTOCOLS_AVAILABLE', 'TLS 1.2': 'ECONNRESET', 'TLS 1.3': 'ECONNRESET' };
  const wanted = { TLSv1: 'TLS 1.0', TLSv11: 'TLS 1.1', 'TLSv1.1': 'TLS 1.1', 'TLSv1.2': 'TLS 1.2', 'TLSv1.3': 'TLS 1.3' };
  tls.connect = (o) => {
    const s = new EventEmitter(); s.destroy = () => {};
    const code = codes[wanted[o.minVersion]];
    setTimeout(() => { const e = new Error('x ' + code); e.code = code; s.emit("error", e); }, 0);
    return s;
  };
  try {
    let body = '';
    const res = { statusCode: 0, headers: {}, setHeader(k, v) { this.headers[k] = v; }, end(b) { body = b; } };
    await handler({ method: 'GET', url: '/api/handshake?host=example.com', headers: { 'x-forwarded-for': '203.0.113.7' } }, res);
    const j = JSON.parse(body);
    assert.deepEqual(j.versions_not_testable_here.sort(), ['TLS 1.0', 'TLS 1.1']);
    assert.deepEqual(j.versions_tested.sort(), ['TLS 1.2', 'TLS 1.3']);
    assert.deepEqual(j.versions_accepted, []);
    const v10 = j.per_version.find((r) => r.version === 'TLS 1.0');
    assert.equal(v10.tested, false); assert.equal(v10.accepted, null); assert.equal(v10.error, null);
    assert.match(v10.note, /not asked/);
    const v12 = j.per_version.find((r) => r.version === 'TLS 1.2');
    assert.equal(v12.tested, true); assert.equal(v12.accepted, false); assert.match(v12.error, /ECONNRESET/);
  } finally { tls.connect = real; }
});

// The header probe must stay a browser's request: one GET to "/" on 443, redirects bounded, a plain-http hop
// recorded and not followed, absent headers reported as absent, and no port or path parameter at all.
test('headers function: 443 and "/" only, bounded redirects, a downgrade is the finding', async () => {
  const https = require('node:https');
  const dns = require('node:dns');
  const { EventEmitter } = require('events');
  const real = https.request;
  const realLookup = dns.promises.lookup;
  const handler = require('../worker/vercel/api/headers.js');
  const seen = [];
  // The probe resolves the name and connects to the address it checked, so the test supplies the answer
  // instead of depending on live DNS. The name still travels as SNI.
  dns.promises.lookup = async () => [{ address: '93.184.216.34', family: 4 }];
  // First host answers 301 to a plain-http URL; nothing may follow it.
  https.request = (o, cb) => {
    seen.push(o.host + o.path + ':' + o.port + '|sni=' + o.servername);
    const req = new EventEmitter();
    req.end = () => setTimeout(() => {
      const res = new EventEmitter();
      res.statusCode = 301; res.headers = { location: 'http://' + o.host + '/x', 'strict-transport-security': 'max-age=31536000; includeSubDomains; preload', server: 'nginx/1.2.3', 'x-iinfo': 'abc-123', 'set-cookie': ['incap_ses_1=abc123secret; path=/'] };
      res.socket = { getProtocol: () => 'TLSv1.3', getCipher: () => ({ name: 'TLS_AES_128_GCM_SHA256' }), authorized: true, getPeerCertificate: () => ({ subject: { CN: 'x' }, issuer: { CN: 'y' }, valid_to: 'z', fingerprint256: 'f' }) };
      res.destroy = () => {};
      cb(res);
    }, 0);
    req.destroy = () => {};
    return req;
  };
  try {
    let body = '';
    const res = { statusCode: 0, setHeader() {}, end(b) { body = b; } };
    await handler({ method: 'GET', url: '/api/headers?host=www.example.com', headers: {} }, res);
    const j = JSON.parse(body);
    assert.deepEqual(seen, ['93.184.216.34/:' + 443 + '|sni=www.example.com'], 'one request, to the checked address on 443 with the name as SNI, and nothing after the downgrade');
    assert.equal(j.downgrades_to_http, true);
    assert.equal(j.redirects.length, 2);
    assert.equal(j.redirects[1].scheme, 'http');
    assert.match(j.redirects[1].not_followed, /443 only/);
    assert.equal(j.hsts.max_age, 31536000); assert.equal(j.hsts.include_subdomains, true); assert.equal(j.hsts.preload, true);
    assert.equal(j.headers.server, 'nginx/1.2.3');
    assert.equal(j.headers['content-security-policy'], undefined, 'an absent header stays absent');
    assert.equal(j.raw_headers.server, 'nginx/1.2.3', 'every header that came back is echoed');
    assert.equal(j.raw_headers['set-cookie'][0], 'incap_ses_1=<redacted>; path=/', 'a cookie keeps its name and flags, never its value');
    assert.ok(!JSON.stringify(j.raw_headers).includes('abc123secret'), 'no cookie value anywhere in the answer');
    assert.equal(j.likely_interstitial, true, 'x-iinfo plus an Incapsula cookie means a challenge page answered');
    assert.match(j.interstitial_note, /bot protection answered instead of the page/, 'and the answer says so plainly');
    assert.ok(!j.interstitial_note.includes('abc123secret'), 'the note never carries the cookie value');
    assert.equal(j.observation, 'external');
    assert.equal(j.tls.protocol, 'TLSv1.3');

    const send = (q) => { let b = ''; const r = { statusCode: 0, setHeader() {}, end(x) { b = x; } }; return handler({ method: 'GET', url: '/api/headers?' + q, headers: {} }, r).then(() => [r.statusCode, b]); };
    let [st, b] = await send('host=example.com&port=22');
    assert.equal(st, 400); assert.match(b, /443 only/);
    [st, b] = await send('host=example.com&path=/.git/config');
    assert.equal(st, 400); assert.match(b, /probes no file/);
    [st, b] = await send('host=printer.local');
    assert.equal(st, 400);
    assert.equal(seen.length, 1, 'a refused request opens nothing');
  } finally { https.request = real; dns.promises.lookup = realLookup; }
});
