// Tahsin TLS handshake probe - a Cloudflare Worker. MIT licence, Copyright (c) 2026 Osama Mohamed.
// Part of Tahsin. Deployed by the operator under their own Cloudflare account; this repository never deploys it.
//
// What it does: one GET with ?host=<dns name> opens a real TLS connection to that host on port 443,
// once per protocol version the runtime can offer (1.3, 1.2, 1.1, 1.0, in that order), and returns
// what the handshake showed: the peer certificate chain, the negotiated protocol and cipher, ALPN,
// whether the certificate chain validated, the ephemeral key parameters when the runtime exposes them,
// and - separately - which versions the runtime could actually test here and which it could not.
//
// What it does not claim: that all four versions were tested. A runtime that cannot offer TLS 1.0 or
// 1.1 (OpenSSL 3 dropped them, and a Worker's runtime is not this repository's to choose) returns
// tested: false for that version with a note. "Not tested here" is never reported as "refused", and
// the answer names those versions in versions_not_testable_here so a reader can see the difference.
//
// What it is not: a scanner. Port 443 is a constant in this file and there is no port parameter; it
// opens no other port, reads no HTTP response, follows no link, and stores nothing beyond Cloudflare's
// own edge cache entry for an hour. The connection is made from Cloudflare's edge, not from the
// visitor's machine, and every answer is labelled an external observation: what an outside party sees,
// not what the host's owner declares.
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

const VERSIONS = [
  { name: 'TLS 1.3', min: 'TLSv1.3', max: 'TLSv1.3' },
  { name: 'TLS 1.2', min: 'TLSv1.2', max: 'TLSv1.2' },
  { name: 'TLS 1.1', min: 'TLSv1.1', max: 'TLSv1.1' },
  { name: 'TLS 1.0', min: 'TLSv1', max: 'TLSv1' },
];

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
  let cert = socket.getPeerCertificate(true);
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
  return out;
}

function probe(host, version) {
  return new Promise((resolve) => {
    let settled = false;
    let socket;
    const done = (result) => {
      if (settled) return;
      settled = true;
      try { if (socket) socket.destroy(); } catch { /* already gone */ }
      resolve(result);
    };

    const options = {
      host,
      port: PORT, // fixed: this is the port a browser would use, not a chosen one
      servername: host,
      minVersion: version.min,
      maxVersion: version.max,
      // The chain is reported, not enforced: a page that refused to show an untrusted chain would
      // hide the finding the visitor came for. authorized says whether it would have validated.
      rejectUnauthorized: false,
      ALPNProtocols: ['h2', 'http/1.1'],
      timeout: TIMEOUT_MS,
    };

    try {
      socket = tls.connect(options);
    } catch (e) {
      // A runtime that cannot even offer the version (OpenSSL 3 drops TLS 1.0 and 1.1) throws here.
      // That is "could not test here", not "refused", and the answer says so in three places.
      resolve({ version: version.name, tested: false, accepted: null, note: String(e && e.code || e && e.message || e) });
      return;
    }

    socket.once('secureConnect', () => {
      let ephemeral = null;
      try { ephemeral = typeof socket.getEphemeralKeyInfo === 'function' ? socket.getEphemeralKeyInfo() : null; } catch { ephemeral = null; }
      done({
        version: version.name,
        tested: true,
        accepted: true,
        protocol: socket.getProtocol(),
        cipher: socket.getCipher(),
        alpn: socket.alpnProtocol || null,
        authorized: socket.authorized === true,
        authorizationError: socket.authorizationError ? String(socket.authorizationError) : null,
        ephemeral_key: ephemeral,
        peer: socket.getPeerCertificate(false) ? { subject: socket.getPeerCertificate(false).subject, issuer: socket.getPeerCertificate(false).issuer } : null,
        chain: chainOf(socket),
      });
    });

    socket.once('timeout', () => done({ version: version.name, tested: true, accepted: false, error: 'timeout after ' + TIMEOUT_MS + ' ms' }));
    socket.once('error', (e) => done({ version: version.name, tested: true, accepted: false, error: String(e && e.code || '') + (e && e.message ? ': ' + e.message : '') }));
  });
}

async function probeHost(host) {
  const started = Date.now();
  const results = [];
  for (const v of VERSIONS) results.push(await probe(host, v));

  const tested = results.filter((r) => r.tested !== false).map((r) => r.version);
  const accepted = results.filter((r) => r.accepted).map((r) => r.version);
  const untested = results.filter((r) => r.tested === false).map((r) => r.version);
  const best = results.find((r) => r.accepted) || null;

  return {
    // Every answer carries what it is: an observation by an outside party, not a declaration by the
    // host's owner, and not a scan of anything but port 443.
    observation: 'external',
    declared_by_owner: false,
    method: 'TLS handshake to port ' + PORT + ' only, one connection per protocol version. Not a port scan.',
    host,
    port: PORT,
    probed_at: new Date().toISOString(),
    elapsed_ms: Date.now() - started,
    versions_tested: tested,
    versions_accepted: accepted,
    versions_not_testable_here: untested,
    best: best ? { version: best.version, protocol: best.protocol, cipher: best.cipher, alpn: best.alpn } : null,
    certificate_chain: best ? best.chain : [],
    authorized: best ? best.authorized : null,
    authorization_error: best ? best.authorizationError : null,
    ephemeral_key: best ? best.ephemeral_key : null,
    per_version: results.map((r) => ({
      version: r.version,
      tested: r.tested !== false,
      accepted: r.accepted,
      protocol: r.protocol || null,
      cipher: r.cipher || null,
      alpn: r.alpn || null,
      error: r.error || null,
      note: r.note || null,
    })),
    note:
      'Recorded by this Worker from Cloudflare\'s edge: an external observation, not a statement by the host\'s owner. ' +
      'It is one handshake to port ' + PORT + ', the port a browser uses, and says nothing about any other port or about the rest of the host. ' +
      (untested.length ? 'The runtime could not offer ' + untested.join(', ') + ' here, so those are not tested, not refused. ' : '') +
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

    const stored = new Response(JSON.stringify(body), {
      headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'max-age=' + CACHE_SECONDS },
    });
    await cache.put(key, stored);
    return json({ ...body, cached: false, rate_limit_remaining: limit.remaining });
  },
};
