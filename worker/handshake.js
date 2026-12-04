// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tahsin TLS handshake probe - a Cloudflare Worker. MIT licence, Copyright (c) 2026 Osama Mohamed.
// Part of Tahsin. Deployed by the operator under their own Cloudflare account; this repository never deploys it.
//
// READ THIS BEFORE TRUSTING THE ANSWER. Cloudflare's node:tls is not Node's node:tls:
//   - it throws ERR_OPTION_NOT_IMPLEMENTED on ALPNProtocols, and silently drops minVersion, maxVersion,
//     ciphers, ecdhCurve and sigalgs (cloudflare/workerd#8605), so a Worker cannot pin a TLS version or
//     ask a host which versions it accepts. This file therefore does not try, and does not report
//     versions as tested or refused - it reports what one handshake at the runtime's own settings gave.
//   - it may not return the peer certificate at all. When it does not, this file says so in
//     certificate_chain_unavailable instead of returning an empty array that reads like "no chain".
// If you need per-version answers and a real certificate chain, the Worker is the wrong runtime:
// worker/README.md points at a Node function (Vercel Hobby, free) that can do both.
//
// What it does: one GET with ?host=<dns name> opens a real TLS connection to that host on port 443 and
// returns what the runtime exposes about it: the negotiated protocol, the cipher, the peer certificate
// when the runtime gives one, and an explicit note when it does not.
//
// What it is not: a scanner. Port 443 is a constant in this file and there is no port parameter; it
// opens no other port, reads no HTTP response, follows no link, and stores nothing beyond Cloudflare's
// own edge cache entry for an hour. The connection is made from Cloudflare's edge, not from the
// visitor's machine, and every answer is labelled an external observation.
//
// What bounds it: a per-IP rate limit and a cap on probes in flight in this isolate, both below. They
// are best-effort - a Worker isolate is short-lived and there can be many of them - so they bound one
// isolate's work, not the whole edge. For a hard global bound the operator adds a Cloudflare rate
// limiting rule on the worker's route, which is free; worker/README.md gives the steps. CORS is a
// browser rule, not authorization: it keeps another site's page from reading answers in a visitor's
// browser, and does nothing about a caller that is not a browser. The rate limit is what bounds that.

import tls from 'node:tls';

const ALLOWED_ORIGIN = 'https://tahsin-pqc.github.io';
const PORT = 443; // the only port this worker will ever open; there is no parameter for it
const TIMEOUT_MS = 8000;
const CACHE_SECONDS = 3600;
const RATE_LIMIT = 5; // requests per IP per window
const RATE_WINDOW_MS = 60000;
const MAX_IN_FLIGHT = 2; // probes running at once in this isolate
const MAX_TRACKED_IPS = 5000; // keeps the in-memory limiter from growing without bound

// Best-effort per-IP limiter. A fixed window per IP, in this isolate's memory. It is a real bound on
// what one isolate will do for one caller, and it is not a global quota: see the header.
const hits = new Map();
function rateLimited(ip) {
  const now = Date.now();
  if (hits.size > MAX_TRACKED_IPS) hits.clear(); // a burst of distinct IPs must not grow this map forever
  const entry = hits.get(ip);
  if (!entry || now - entry.start >= RATE_WINDOW_MS) {
    hits.set(ip, { start: now, count: 1 });
    return { limited: false, remaining: RATE_LIMIT - 1 };
  }
  entry.count += 1;
  const retryAfter = Math.max(1, Math.ceil((entry.start + RATE_WINDOW_MS - now) / 1000));
  return { limited: entry.count > RATE_LIMIT, remaining: Math.max(0, RATE_LIMIT - entry.count), retryAfter };
}

let inFlight = 0;

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'content-type',
    Vary: 'Origin',
  };
}

function json(body, status = 200, extra = {}) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...corsHeaders(), ...extra },
  });
}

// A DNS name and nothing else: labels of letters, digits and hyphens, at least two, no scheme,
// no port, no path, no IP literal, no userinfo. Rejecting here keeps the worker from being used
// as a general-purpose connector.
function isDnsName(value) {
  if (typeof value !== 'string' || value.length < 4 || value.length > 253) return false;
  if (!/^[A-Za-z0-9.-]+$/.test(value)) return false;
  const labels = value.replace(/\.$/, '').split('.');
  if (labels.length < 2) return false;
  if (!labels.every((l) => l.length > 0 && l.length <= 63 && !l.startsWith('-') && !l.endsWith('-'))) return false;
  // An IPv4 address is written as four numeric labels and passes the test above; it is not a DNS name.
  if (labels.every((l) => /^[0-9]+$/.test(l))) return false;
  // Names that are reserved, private or meaningless on the public internet: a handshake to them says
  // nothing, and they are the shapes someone probes with to reach an internal name. Kept inside the
  // function so the check stands on its own, with no constant to import.
  const reserved = ['.local', '.internal', '.localhost', '.localdomain', '.home.arpa', '.test', '.invalid', '.example', '.onion'];
  const lower = '.' + value.toLowerCase().replace(/\.$/, '');
  if (reserved.some((s) => lower.endsWith(s))) return false;
  return true;
}

function chainOf(socket) {
  const out = [];
  let cert;
  try { cert = socket.getPeerCertificate(true); } catch { return { chain: null, reason: 'this runtime threw when asked for the peer certificate' }; }
  if (!cert || !cert.subject) return { chain: null, reason: 'this runtime returned no peer certificate' };
  const seen = new Set();
  while (cert && cert.subject && !seen.has(cert.fingerprint256)) {
    seen.add(cert.fingerprint256);
    out.push({
      subject: cert.subject,
      issuer: cert.issuer,
      valid_from: cert.valid_from,
      valid_to: cert.valid_to,
      fingerprint256: cert.fingerprint256,
      serialNumber: cert.serialNumber,
      subjectaltname: cert.subjectaltname,
    });
    cert = cert.issuerCertificate && cert.issuerCertificate !== cert ? cert.issuerCertificate : null;
  }
  return { chain: out.length ? out : null, reason: out.length ? null : 'this runtime returned a certificate with no subject' };
}

function meta(socket) {
  const get = (fn, fallback) => { try { return typeof socket[fn] === 'function' ? socket[fn]() : fallback; } catch { return fallback; } };
  return {
    protocol: get('getProtocol', null),
    cipher: get('getCipher', null),
    alpn: get('alpnProtocol', null) || null,
    authorized: typeof socket.authorized === 'boolean' ? socket.authorized : null,
    authorization_error: socket.authorizationError ? String(socket.authorizationError) : null,
    ephemeral_key: get('getEphemeralKeyInfo', null),
  };
}

// The runtime rejects some option names outright (ALPNProtocols throws) and ignores others. The first
// attempt asks for a non-verifying handshake so an untrusted chain is reported rather than refused; if
// the runtime rejects the options object, the second attempt sends the minimum Node accepts.
const OPTION_SETS = [
  { label: 'full', options: { servername: null, rejectUnauthorized: false, timeout: TIMEOUT_MS } },
  { label: 'minimal', options: { servername: null, timeout: TIMEOUT_MS } },
];

function attempt(host, set) {
  return new Promise((resolve) => {
    let settled = false;
    let socket;
    const done = (result) => {
      if (settled) return;
      settled = true;
      try { if (socket) socket.destroy(); } catch { /* already gone */ }
      resolve(result);
    };
    const options = { host, port: PORT, ...set.options, servername: host };

    try {
      socket = tls.connect(options);
    } catch (e) {
      // An option this runtime refuses, or a socket it will not open. Both are "could not connect
      // here", and the caller reports them as that, never as "the host refused".
      resolve({ ok: false, stage: 'connect', optionSet: set.label, error: String((e && (e.code || e.message)) || e) });
      return;
    }

    socket.once('secureConnect', () => {
      const cert = chainOf(socket);
      done({ ok: true, optionSet: set.label, ...meta(socket), certificate_chain: cert.chain, certificate_chain_unavailable: cert.reason });
    });
    socket.once('timeout', () => done({ ok: false, stage: 'timeout', optionSet: set.label, error: 'timeout after ' + TIMEOUT_MS + ' ms' }));
    socket.once('error', (e) => done({ ok: false, stage: 'handshake', optionSet: set.label, error: String((e && (e.code || '')) + (e && e.message ? ': ' + e.message : '')) }));
  });
}

async function probeHost(host) {
  const started = Date.now();
  let result = await attempt(host, OPTION_SETS[0]);
  // Only an option refusal is worth a second try with fewer options: a handshake that failed or timed
  // out would fail the same way again and would double the cost of every lookup.
  if (!result.ok && result.stage === 'connect' && /NOT_IMPLEMENTED|ERR_INVALID_ARG|TypeError/i.test(String(result.error))) {
    result = await attempt(host, OPTION_SETS[1]);
  }
  const reached = result.ok === true;

  return {
    // Every answer carries what it is: an observation by an outside party, not a declaration by the
    // host's owner, and not a scan of anything but port 443.
    observation: 'external',
    declared_by_owner: false,
    runtime: 'cloudflare-workers',
    method: 'One TLS handshake to port ' + PORT + ' at the runtime\'s own TLS settings. Not a port scan, and not a test of which TLS versions the host accepts.',
    host,
    port: PORT,
    probed_at: new Date().toISOString(),
    elapsed_ms: Date.now() - started,
    handshake: reached ? 'completed' : 'did not complete here',
    options_used: result.optionSet,
    protocol: reached ? result.protocol : null,
    cipher: reached ? result.cipher : null,
    alpn: reached ? result.alpn : null,
    authorized: reached ? result.authorized : null,
    authorization_error: reached ? result.authorization_error : null,
    ephemeral_key: reached ? result.ephemeral_key : null,
    certificate_chain: reached ? result.certificate_chain : null,
    certificate_chain_unavailable: reached ? result.certificate_chain_unavailable : null,
    error: reached ? null : result.error,
    versions: {
      tested: [],
      accepted: null,
      note: 'This runtime does not expose minVersion/maxVersion, so it cannot pin a version or tell you which ones the host accepts. That is not "none accepted": it is not asked.',
    },
    note:
      'Recorded by this Worker from Cloudflare\'s edge: an external observation, not a statement by the host\'s owner. ' +
      'It is one handshake to port ' + PORT + ', the port a browser uses, and says nothing about any other port or about the rest of the host. ' +
      (reached ? '' : 'The handshake did not complete from this runtime; that is what this runtime did, not a verdict on the host. ') +
      'Tahsin does not verify the answer.',
  };
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders() });
    }
    if (request.method !== 'GET') {
      return json({ error: 'only GET' }, 405);
    }
    if (!url.pathname.endsWith('/handshake')) {
      return json({ error: 'use /handshake?host=example.com' }, 404);
    }
    // Port is not a parameter and never will be: asking for one is refused rather than ignored, so
    // nobody reads a port in the URL as a thing this worker does.
    if (url.searchParams.has('port')) {
      return json({ error: 'this worker opens port 443 only; there is no port parameter and it is not a scanner' }, 400);
    }

    const host = (url.searchParams.get('host') || '').trim().toLowerCase().replace(/\.$/, '');
    if (!isDnsName(host)) {
      return json({ error: 'host must be a DNS name, for example example.com; no scheme, port, path, IP address or reserved name' }, 400);
    }

    // A cache hit costs no outbound connection, so it is answered before the limiter: a popular host
    // should not spend a caller's budget.
    const cache = caches.default;
    const key = new Request('https://handshake.tahsin.internal/cache/' + host, { method: 'GET' });
    const hit = await cache.match(key);
    if (hit) {
      const body = await hit.json();
      return json({ ...body, cached: true });
    }

    const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
    const limit = rateLimited(ip);
    if (limit.limited) {
      return json(
        { error: 'too many requests from this address', limit: RATE_LIMIT, window_seconds: RATE_WINDOW_MS / 1000, retry_after_seconds: limit.retryAfter || 60 },
        429,
        { 'retry-after': String(limit.retryAfter || 60) }
      );
    }
    if (inFlight >= MAX_IN_FLIGHT) {
      return json({ error: 'this worker is already running its maximum number of probes; try again in a moment', max_in_flight: MAX_IN_FLIGHT }, 429, { 'retry-after': '5' });
    }

    inFlight += 1;
    let body;
    try {
      body = await probeHost(host);
    } finally {
      inFlight -= 1;
    }

    // A result the runtime could not produce is not cached: caching "did not complete here" for an hour
    // would turn one bad minute on the edge into an hour of wrong answers.
    if (body.handshake === 'completed') {
      const stored = new Response(JSON.stringify(body), {
        headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'max-age=' + CACHE_SECONDS },
      });
      await cache.put(key, stored);
    }
    return json({ ...body, cached: false, rate_limit_remaining: limit.remaining });
  },
};
