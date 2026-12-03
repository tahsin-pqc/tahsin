// Tahsin TLS handshake probe - a Cloudflare Worker. MIT licence, Copyright (c) 2026 Osama Mohamed.
// Part of Tahsin. Deployed by the operator under their own Cloudflare account; this repository never deploys it.
//
// What it does: one GET with ?host=<dns name> opens a real TLS connection to that host on 443,
// once per protocol version (1.3, 1.2, 1.1, 1.0, in that order), and returns what the handshake
// showed: the peer certificate chain, the negotiated protocol and cipher, ALPN, whether the
// certificate chain validated, the ephemeral key parameters when the runtime exposes them, and
// which of the four versions the host accepted.
//
// What it is not: a scanner. It opens no port but 443, reads no HTTP response, follows no link,
// stores nothing and keeps no log of hosts beyond Cloudflare's own edge cache entry for an hour.
// The connection is made from Cloudflare's edge, not from the visitor's machine.

import tls from 'node:tls';

const ALLOWED_ORIGIN = 'https://tahsin-pqc.github.io';
const PORT = 443;
const TIMEOUT_MS = 8000;
const CACHE_SECONDS = 3600;
const VERSIONS = [
  { name: 'TLS 1.3', min: 'TLSv1.3', max: 'TLSv1.3' },
  { name: 'TLS 1.2', min: 'TLSv1.2', max: 'TLSv1.2' },
  { name: 'TLS 1.1', min: 'TLSv1.1', max: 'TLSv1.1' },
  { name: 'TLS 1.0', min: 'TLSv1', max: 'TLSv1' },
];

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': ALLOWED_ORIGIN,
    'Access-Control-Allow-Methods': 'GET, OPTIONS',
    'Access-Control-Allow-Headers': 'content-type',
    Vary: 'Origin',
  };
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body, null, 2), {
    status,
    headers: { 'content-type': 'application/json; charset=utf-8', ...corsHeaders() },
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
    const done = (result) => {
      if (settled) return;
      settled = true;
      try { socket.destroy(); } catch { /* already gone */ }
      resolve(result);
    };

    const options = {
      host,
      port: PORT,
      servername: host,
      minVersion: version.min,
      maxVersion: version.max,
      // The chain is reported, not enforced: a page that refused to show an untrusted chain would
      // hide the finding the visitor came for. authorized says whether it would have validated.
      rejectUnauthorized: false,
      ALPNProtocols: ['h2', 'http/1.1'],
      timeout: TIMEOUT_MS,
    };

    let socket;
    try {
      socket = tls.connect(options);
    } catch (e) {
      // A runtime that cannot even offer the version (OpenSSL 3 drops TLS 1.0 and 1.1) throws here.
      // That is "could not test", not "refused", and the answer says so.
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

  const accepted = results.filter((r) => r.accepted).map((r) => r.version);
  const untested = results.filter((r) => r.tested === false).map((r) => r.version);
  const best = results.find((r) => r.accepted) || null;

  return {
    host,
    port: PORT,
    probed_at: new Date().toISOString(),
    elapsed_ms: Date.now() - started,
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
    note: 'Recorded by this Worker from Cloudflare\'s edge. It says what one handshake to port 443 showed; it says nothing about the rest of the host, and Tahsin does not verify the answer.',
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

    const host = (url.searchParams.get('host') || '').trim().toLowerCase().replace(/\.$/, '');
    if (!isDnsName(host)) {
      return json({ error: 'host must be a DNS name, for example example.com; no scheme, port, path or IP address' }, 400);
    }

    const cache = caches.default;
    const key = new Request('https://handshake.tahsin.internal/cache/' + host, { method: 'GET' });
    const hit = await cache.match(key);
    if (hit) {
      const body = await hit.json();
      return json({ ...body, cached: true });
    }

    const body = await probeHost(host);
    const stored = new Response(JSON.stringify(body), {
      headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'max-age=' + CACHE_SECONDS },
    });
    await cache.put(key, stored);
    return json({ ...body, cached: false });
  },
};
