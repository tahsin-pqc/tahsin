// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tahsin TLS handshake probe - a Node function for Vercel (Hobby plan). MIT licence, Copyright (c) 2026 Osama Mohamed.
// Part of Tahsin. Deployed by the operator under their own account; this repository never deploys it.
//
// Why this file exists next to worker/handshake.js: Cloudflare's node:tls throws on ALPNProtocols and
// silently drops minVersion/maxVersion (cloudflare/workerd#8605), and it may not return the peer
// certificate at all. A full Node runtime does all three, so this function is the one that can answer
// "which TLS versions does this host accept" and return a real certificate chain. The Worker stays for
// what it can do honestly: one handshake and the negotiated protocol and cipher.
//
// What it does: one GET with ?host=<dns name> opens a real TLS connection to that host on port 443,
// once per protocol version (1.3, 1.2, 1.1, 1.0), and returns the certificate chain, the negotiated
// protocol and cipher, ALPN, whether the chain validated, and which versions the host accepted and which
// this Node could not offer at all. "Not tested here" is never reported as "refused".
//
// What it is not: a scanner. Port 443 is a constant and there is no port parameter; no other port is
// opened, no HTTP response is read, no link is followed. The connection comes from Vercel's edge, not
// from the visitor's machine, and every answer is labelled an external observation.
//
// What it costs you: the Hobby plan is free, with 1,000,000 function invocations a month and a 300 second
// maximum duration, and it is for personal, non-commercial use - read Vercel's terms before you put it in
// front of a business. The address is <project>.vercel.app, not a domain of your own unless you bring one.
//
// What bounds it: a per-instance, in-memory rate limit below. Vercel runs several instances and recycles
// them, so this bounds one instance, not the whole deployment; for a hard limit put Vercel's own rate
// limiting in front of the function. CORS is a browser rule, not authorization.

const tls = require('node:tls');
const dns = require('node:dns');

const ALLOWED_ORIGIN = 'https://tahsin-pqc.github.io';
const PORT = 443; // the only port this function will ever open; there is no parameter for it
const TIMEOUT_MS = 8000;
const RATE_LIMIT = 5; // requests per IP per window, per instance
const RATE_WINDOW_MS = 60000;
const MAX_TRACKED_IPS = 5000;

const VERSIONS = [
  { name: 'TLS 1.3', min: 'TLSv1.3', max: 'TLSv1.3' },
  { name: 'TLS 1.2', min: 'TLSv1.2', max: 'TLSv1.2' },
  { name: 'TLS 1.1', min: 'TLSv1.1', max: 'TLSv1.1' },
  { name: 'TLS 1.0', min: 'TLSv1', max: 'TLSv1' },
];

// Errors that mean this runtime could not build the handshake at all, so nothing was sent to the host.
const LOCAL_NO_VERSION = new Set(['ERR_SSL_NO_PROTOCOLS_AVAILABLE', 'ERR_TLS_INVALID_PROTOCOL_VERSION', 'ERR_TLS_PROTOCOL_VERSION_CONFLICT']);

const hits = new Map();
function rateLimited(ip) {
  const now = Date.now();
  if (hits.size > MAX_TRACKED_IPS) hits.clear();
  const entry = hits.get(ip);
  if (!entry || now - entry.start >= RATE_WINDOW_MS) {
    hits.set(ip, { start: now, count: 1 });
    return { limited: false, remaining: RATE_LIMIT - 1 };
  }
  entry.count += 1;
  const retryAfter = Math.max(1, Math.ceil((entry.start + RATE_WINDOW_MS - now) / 1000));
  return { limited: entry.count > RATE_LIMIT, remaining: Math.max(0, RATE_LIMIT - entry.count), retryAfter };
}

function isDnsName(value) {
  if (typeof value !== 'string' || value.length < 4 || value.length > 253) return false;
  if (!/^[A-Za-z0-9.-]+$/.test(value)) return false;
  const labels = value.replace(/\.$/, '').split('.');
  if (labels.length < 2) return false;
  if (!labels.every((l) => l.length > 0 && l.length <= 63 && !l.startsWith('-') && !l.endsWith('-'))) return false;
  if (labels.every((l) => /^[0-9]+$/.test(l))) return false;
  const reserved = ['.local', '.internal', '.localhost', '.localdomain', '.home.arpa', '.test', '.invalid', '.example', '.onion'];
  const lower = '.' + value.toLowerCase().replace(/\.$/, '');
  if (reserved.some((s) => lower.endsWith(s))) return false;
  return true;
}

// A name is not an address. "example.com" can resolve to 10.0.0.5, to 127.0.0.1, or to the cloud metadata
// address 169.254.169.254 - wildcard DNS services such as 169.254.169.254.nip.io make that a one-line
// attack, and a name the attacker controls can answer public on the check and private on the connect
// (DNS rebinding). So the address is checked, not the name, and the connection is pinned to the address
// that was checked: tls.connect receives the IP and the name only as SNI.
const V4_BLOCKED = [
  ['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16],
  ['172.16.0.0', 12], ['192.0.0.0', 24], ['192.0.2.0', 24], ['192.168.0.0', 16], ['198.18.0.0', 15],
  ['198.51.100.0', 24], ['203.0.113.0', 24], ['224.0.0.0', 4], ['240.0.0.0', 4],
];
function v4ToInt(a) {
  const parts = String(a).split('.');
  if (parts.length !== 4) return null;
  let n = 0;
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p)) return null;
    const v = Number(p);
    if (v > 255) return null;
    n = n * 256 + v;
  }
  return n;
}
function v4Blocked(a) {
  const n = v4ToInt(a);
  if (n === null) return true;
  for (const [net, bits] of V4_BLOCKED) {
    const base = v4ToInt(net);
    const size = Math.pow(2, 32 - bits);
    if (n >= base && n < base + size) return true;
  }
  return false;
}
function expandV6(addr) {
  let a = String(addr).toLowerCase();
  const zone = a.indexOf('%');
  if (zone !== -1) a = a.slice(0, zone);
  if (a.indexOf('.') !== -1) {
    const last = a.slice(a.lastIndexOf(':') + 1);
    const n = v4ToInt(last);
    if (n === null) return null;
    a = a.slice(0, a.lastIndexOf(':') + 1) + (n >>> 16).toString(16) + ':' + (n & 0xffff).toString(16);
  }
  const halves = a.split('::');
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(':') : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? head.length !== 8 : missing < 0) return null;
  const groups = halves.length === 1 ? head : head.concat(new Array(missing).fill('0'), tail);
  const out = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    out.push(parseInt(g, 16));
  }
  return out.length === 8 ? out : null;
}
// Global unicast only. Loopback, unspecified, unique-local, link-local, multicast, documentation, NAT64 and
// anything carrying an embedded IPv4 that is itself blocked are refused. Unknown shapes are refused too.
function isPublicAddress(addr) {
  if (typeof addr !== 'string' || !addr) return false;
  const a = addr.trim();
  if (a.indexOf(':') === -1) return v4ToInt(a) !== null && !v4Blocked(a);
  const g = expandV6(a);
  if (!g) return false;
  const allZero = g.every((x) => x === 0);
  if (allZero) return false;
  if (g.slice(0, 7).every((x) => x === 0) && g[7] === 1) return false; // ::1
  if ((g[0] & 0xfe00) === 0xfc00) return false; // fc00::/7 unique-local
  if ((g[0] & 0xffc0) === 0xfe80) return false; // fe80::/10 link-local
  if ((g[0] & 0xff00) === 0xff00) return false; // ff00::/8 multicast
  if (g[0] === 0x2001 && g[1] === 0x0db8) return false; // 2001:db8::/32 documentation
  if (g[0] === 0x0064 && g[1] === 0xff9b) return false; // 64:ff9b::/96 NAT64
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) {
    const v4 = ((g[6] << 16) >>> 0) + g[7];
    const dotted = [(v4 >>> 24) & 255, (v4 >>> 16) & 255, (v4 >>> 8) & 255, v4 & 255].join('.');
    return !v4Blocked(dotted); // ::ffff:a.b.c.d
  }
  return true;
}

// Every address the name resolves to must be public: one private answer is enough to refuse, because the
// resolver's order is not a promise about which address a connect would use.
async function checkAddress(host, lookup) {
  let answers;
  try {
    answers = await lookup(host, { all: true, verbatim: true });
  } catch (e) {
    return { ok: false, reason: 'the name did not resolve (' + String((e && e.code) || e) + ')' };
  }
  const list = (answers || []).map((a) => (typeof a === 'string' ? a : a && a.address)).filter(Boolean);
  if (!list.length) return { ok: false, reason: 'the name resolved to nothing' };
  const bad = list.filter((a) => !isPublicAddress(a));
  if (bad.length) {
    return { ok: false, reason: 'the name resolves to an address this function will not connect to (' + bad[0] + '); private, loopback, link-local, metadata and reserved ranges are refused', addresses: list };
  }
  return { ok: true, address: list[0], addresses: list };
}

const MAX_CHAIN = 12;
function chainOf(socket) {
  const out = [];
  let cert = socket.getPeerCertificate(true);
  if (!cert || !cert.subject) return null;
  const seen = new Set();
  while (cert && cert.subject && !seen.has(cert.fingerprint256) && out.length < MAX_CHAIN) {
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
  return out.length ? out : null;
}

function probe(host, address, version) {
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
      host: address, // the address that was checked, never a second resolution of the name
      port: PORT, // fixed: the port a browser would use, not a chosen one
      servername: host, // the name goes in SNI, so the certificate is still checked against the name
      minVersion: version.min,
      maxVersion: version.max,
      // The chain is reported, not enforced: refusing to show an untrusted chain would hide the finding
      // the visitor came for. authorized says whether it would have validated.
      rejectUnauthorized: false,
      ALPNProtocols: ['h2', 'http/1.1'],
      timeout: TIMEOUT_MS,
    };

    try {
      socket = tls.connect(options);
    } catch (e) {
      // A Node that cannot offer the version (OpenSSL 3 drops TLS 1.0 and 1.1) throws here. That is
      // "could not test here", not "refused".
      resolve({ version: version.name, tested: false, accepted: null, note: String((e && (e.code || e.message)) || e) });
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
        authorization_error: socket.authorizationError ? String(socket.authorizationError) : null,
        ephemeral_key: ephemeral,
        chain: chainOf(socket),
      });
    });
    socket.once('timeout', () => done({ version: version.name, tested: true, accepted: false, error: 'timeout after ' + TIMEOUT_MS + ' ms' }));
    socket.once('error', (e) => {
      // Raised by OUR OpenSSL before any byte reaches the host (it was built without TLS 1.0/1.1): the
      // host was never asked, so this is "not tested here", never "refused". A remote refusal arrives as a
      // different error (a protocol-version alert, a reset), after the ClientHello was sent.
      if (e && LOCAL_NO_VERSION.has(e.code)) {
        done({ version: version.name, tested: false, accepted: null, note: 'this Node cannot offer ' + version.name + ' (' + e.code + '); the host was not asked' });
        return;
      }
      done({ version: version.name, tested: true, accepted: false, error: String((e && (e.code || '')) + (e && e.message ? ': ' + e.message : '')) });
    });
  });
}

async function probeHost(host, deps = {}) {
  const lookup = deps.lookup || dns.promises.lookup;
  const checked = await checkAddress(host, lookup);
  if (!checked.ok) return { refused: true, host, reason: checked.reason };
  const address = checked.address;
  const started = Date.now();
  const results = [];
  for (const v of VERSIONS) results.push(await probe(host, address, v));

  const tested = results.filter((r) => r.tested !== false).map((r) => r.version);
  const accepted = results.filter((r) => r.accepted).map((r) => r.version);
  const untested = results.filter((r) => r.tested === false).map((r) => r.version);
  const best = results.find((r) => r.accepted) || null;

  return {
    observation: 'external',
    declared_by_owner: false,
    runtime: 'node',
    method: 'TLS handshake to port ' + PORT + ' only, one connection per protocol version. Not a port scan.',
    host,
    connected_address: address,
    port: PORT,
    probed_at: new Date().toISOString(),
    elapsed_ms: Date.now() - started,
    versions_tested: tested,
    versions_accepted: accepted,
    versions_not_testable_here: untested,
    best: best ? { version: best.version, protocol: best.protocol, cipher: best.cipher, alpn: best.alpn } : null,
    certificate_chain: best ? best.chain : null,
    authorized: best ? best.authorized : null,
    authorization_error: best ? best.authorization_error : null,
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
      'Recorded by this function from the hosting edge: an external observation, not a statement by the host\'s owner. ' +
      'It is one handshake per version to port ' + PORT + ', the port a browser uses, and says nothing about any other port. ' +
      (untested.length ? 'This Node could not offer ' + untested.join(', ') + ' here, so those are not tested, not refused. ' : '') +
      'Tahsin does not verify the answer.',
  };
}

module.exports = async (req, res) => {
  const origin = ALLOWED_ORIGIN;
  res.setHeader('access-control-allow-origin', origin);
  res.setHeader('vary', 'origin');
  res.setHeader('cache-control', 'no-store');
  const send = (status, body, extra = {}) => {
    res.statusCode = status;
    res.setHeader('content-type', 'application/json; charset=utf-8');
    for (const [k, v] of Object.entries(extra)) res.setHeader(k, v);
    res.end(JSON.stringify(body, null, 2));
  };

  if (req.method === 'OPTIONS') {
    res.statusCode = 204;
    res.setHeader('access-control-allow-methods', 'GET, OPTIONS');
    res.setHeader('access-control-allow-headers', 'content-type');
    res.end();
    return;
  }
  if (req.method !== 'GET') return send(405, { error: 'only GET' });

  const url = new URL(req.url, 'https://handshake.local');
  if (url.searchParams.has('port')) {
    return send(400, { error: 'this function opens port 443 only; there is no port parameter and it is not a scanner' });
  }
  const host = (url.searchParams.get('host') || '').trim().toLowerCase().replace(/\.$/, '');
  if (!isDnsName(host)) {
    return send(400, { error: 'host must be a DNS name, for example example.com; no scheme, port, path, IP address or reserved name' });
  }

  const ip = (req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
  const limit = rateLimited(ip);
  if (limit.limited) {
    return send(429, { error: 'too many requests from this address', limit: RATE_LIMIT, window_seconds: RATE_WINDOW_MS / 1000, retry_after_seconds: limit.retryAfter || 60 }, { 'retry-after': String(limit.retryAfter || 60) });
  }

  const body = await probeHost(host);
  if (body.refused) return send(400, { error: body.reason, host: body.host });
  return send(200, { ...body, rate_limit_remaining: limit.remaining });
};

// Exported for the tests: the address rule and the resolve-then-pin step are the security boundary, and a
// test that only reads them is not a test.
module.exports.__test = { isDnsName, isPublicAddress, checkAddress, probeHost, MAX_CHAIN };
