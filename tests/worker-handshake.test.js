'use strict';
// The handshake worker is deployed by whoever reads the site, so its contract has to hold in the file
// alone: the port is not a parameter, the answer is labelled an external observation, it bounds its own
// work, and it never reports a TLS version it could not test as tested.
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

test('the answer is labelled an external observation, not an owner declaration', () => {
  assert.match(SRC, /observation: 'external'/);
  assert.match(SRC, /declared_by_owner: false/);
});

test('the worker bounds itself: a per-IP limit and a cap on probes in flight', () => {
  assert.match(SRC, /const RATE_LIMIT = \d+;/);
  assert.match(SRC, /const RATE_WINDOW_MS = \d+;/);
  assert.match(SRC, /const MAX_IN_FLIGHT = \d+;/);
  assert.match(SRC, /status,?\s*429|, 429,/);
  assert.match(SRC, /'retry-after'/);
});

test('TLS versions are reported as tested, accepted and not testable here, and never merged', () => {
  assert.match(SRC, /versions_tested:/);
  assert.match(SRC, /versions_accepted:/);
  assert.match(SRC, /versions_not_testable_here:/);
  // "not tested here" must never be turned into "refused": the untested branch carries tested: false
  // and no accepted value, and the top-level note names those versions.
  assert.match(SRC, /tested: false, accepted: null/);
  assert.match(SRC, /so those are not tested, not refused/);
  // The file says in its own words that it does not claim four were tested.
  assert.match(SRC, /does not claim: that all four versions were tested/);
});
