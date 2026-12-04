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
