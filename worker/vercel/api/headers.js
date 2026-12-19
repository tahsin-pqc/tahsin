// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tahsin HTTPS header probe - a Node function for Vercel (Hobby plan). MIT licence, Copyright (c) 2026 Osama Mohamed.
// Part of Tahsin. Deployed by the operator under their own account; this repository never deploys it.
//
// What it does, and nothing more: one GET to "/" on the host, on port 443 only, following redirects up to a
// fixed number of hops, and it reports the status, the final URL, the redirect chain with each hop's status and
// scheme (and whether any hop downgrades to http), and the response headers that decide how a browser is told to
// behave: HSTS with its max-age/includeSubDomains/preload, CSP, X-Frame-Options, X-Content-Type-Options,
// Referrer-Policy, Permissions-Policy, COOP/COEP/CORP, Server and any version disclosure. Plus the certificate
// chain and the negotiated protocol and cipher, from the same connection.
//
// What it is not, and will not be: a port scan or a file probe. There is no port parameter, no path parameter and
// no list of well-known files (.git, .env, backup names). Those are attacks on a site the visitor may not own,
// they breach this host's terms, and they stay in the local tool behind the owner/observer declaration. A GET to
// "/" is what any visitor's browser does.
//
// What the answer is: an external observation from this edge. It is what any visitor can see, not privileged
// access and not a statement by the domain's owner, and Tahsin does not verify it.

const tls = require('node:tls');
const https = require('node:https');
const { resolvePublic } = require('./_ssrf.js');

const ALLOWED_ORIGIN = 'https://tahsin-pqc.github.io';
const PORT = 443; // the only port this function will ever open; there is no parameter for it
const PATH = '/'; // the only path; there is no parameter for it
const TIMEOUT_MS = 8000;
const MAX_HOPS = 5;
const RATE_LIMIT = 5; // requests per IP per window, per instance
const RATE_WINDOW_MS = 60000;
const MAX_TRACKED_IPS = 5000;

const WANTED = [
  'strict-transport-security', 'content-security-policy', 'content-security-policy-report-only',
  'x-frame-options', 'x-content-type-options', 'referrer-policy', 'permissions-policy',
  'cross-origin-opener-policy', 'cross-origin-embedder-policy', 'cross-origin-resource-policy',
  'server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version', 'x-generator', 'via',
];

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

// HSTS is a single header with directives; a reader should not have to parse it in their head.
function parseHsts(value) {
  if (!value) return null;
  const out = { raw: String(value), max_age: null, include_subdomains: false, preload: false };
  const m = /max-age\s*=\s*"?(\d+)"?/i.exec(value);
  if (m) out.max_age = Number(m[1]);
  out.include_subdomains = /includesubdomains/i.test(value);
  out.preload = /preload/i.test(value);
  return out;
}

function pickHeaders(h) {
  const out = {};
  for (const k of WANTED) if (h[k] != null) out[k] = Array.isArray(h[k]) ? h[k].join(', ') : String(h[k]);
  return out;
}

// Every header that actually came back, so "none of the security ones" is a finding a reader can verify,
// not an empty list that could also mean a failed read. set-cookie keeps its name and flags; the value is
// redacted because it is a session secret that belongs to nobody reading this.
function rawHeaders(h) {
  const out = {};
  for (const [k, v] of Object.entries(h)) {
    if (k === 'set-cookie' && Array.isArray(v)) {
      out[k] = v.map((c) => {
        const parts = String(c).split(';');
        const first = parts[0] || '';
        const eq = first.indexOf('=');
        const name = (eq === -1 ? first : first.slice(0, eq)).trim();
        const flags = parts.slice(1).map((p) => p.trim()).filter(Boolean);
        return name + '=<redacted>' + (flags.length ? '; ' + flags.join('; ') : '');
      });
    } else {
      out[k] = Array.isArray(v) ? v.join(', ') : String(v);
    }
  }
  return out;
}

// Bot-protection products (Imperva/Incapsula, Cloudflare) answer a datacenter request with a challenge page
// instead of the site. When that happens the headers below describe the challenge, not the site, and nothing
// about them is a finding on the site. Detect the known signals and say so.
function detectInterstitial(h) {
  if (!h) return null;
  const reasons = [];
  if (h['x-iinfo'] != null) reasons.push('the x-iinfo header (Imperva/Incapsula)');
  const cf = h['cf-mitigated'];
  if (cf != null && /challenge/i.test(Array.isArray(cf) ? cf.join(' ') : String(cf))) reasons.push('the cf-mitigated: challenge header (Cloudflare)');
  const cookies = h['set-cookie'];
  const cookieText = (Array.isArray(cookies) ? cookies : cookies ? [cookies] : []).map(String).join(';');
  if (/incap_ses|visid_incap/i.test(cookieText)) reasons.push('an Incapsula session cookie (incap_ses / visid_incap)');
  return reasons.length ? reasons : null;
}

// One HTTPS GET to "/" with the certificate chain read off the same socket. No body is kept.
// The request verifies the peer. A browser refuses a host whose chain does not validate, so headers read
// over an unverified connection would not be what any visitor sees; when the chain fails this function
// returns cert_refused and no header at all.
function fetchOnce(host, address) {
  return new Promise((resolve) => {
    let settled = false;
    const done = (r) => { if (!settled) { settled = true; resolve(r); } };
    let req;
    try {
      req = https.request({
        host: address, port: PORT, path: PATH, method: 'GET', servername: host, // pinned: the checked address, the name only as SNI
        rejectUnauthorized: true, agent: false, timeout: TIMEOUT_MS,
        // The Host header has to be the NAME, not the address: Node derives Host from options.host,
        // so the connection went out with "Host: 93.184.216.34" and a shared-hosting or CDN front end
        // answered for its default virtual host. The live function reported www.cloudflare.com as 403
        // with no HSTS for that reason; a browser gets 200 with HSTS. servername (SNI) was already right.
        headers: { host: host, 'user-agent': 'Tahsin-header-probe/1 (+https://tahsin-pqc.github.io/tahsin/)', accept: '*/*' },
      }, (res) => {
        const socket = res.socket || {};
        let chain = null, protocol = null, cipher = null, authorized = null, authorization_error = null;
        try {
          protocol = typeof socket.getProtocol === 'function' ? socket.getProtocol() : null;
          cipher = typeof socket.getCipher === 'function' ? socket.getCipher() : null;
          authorized = socket.authorized === true;
          authorization_error = socket.authorizationError ? String(socket.authorizationError) : null;
          let cert = typeof socket.getPeerCertificate === 'function' ? socket.getPeerCertificate(true) : null;
          if (cert && cert.subject) {
            chain = []; const seen = new Set();
            while (cert && cert.subject && !seen.has(cert.fingerprint256)) {
              seen.add(cert.fingerprint256);
              chain.push({ subject: cert.subject, issuer: cert.issuer, valid_from: cert.valid_from, valid_to: cert.valid_to, fingerprint256: cert.fingerprint256, serialNumber: cert.serialNumber, subjectaltname: cert.subjectaltname });
              cert = cert.issuerCertificate && cert.issuerCertificate !== cert ? cert.issuerCertificate : null;
            }
            if (!chain.length) chain = null;
          }
        } catch { /* a runtime that cannot answer leaves the fields null */ }
        done({
          status: res.statusCode,
          location: res.headers.location || null,
          headers: pickHeaders(res.headers),
          raw_headers: rawHeaders(res.headers),
          interstitial: detectInterstitial(res.headers),
          tls: { protocol, cipher, authorized, authorization_error, certificate_chain: chain },
        });
        try { res.destroy(); } catch { /* already gone */ }
      });
    } catch (e) {
      done({ error: String((e && (e.code || e.message)) || e) });
      return;
    }
    req.on('timeout', () => { try { req.destroy(); } catch { /* gone */ } done({ error: 'timeout after ' + TIMEOUT_MS + ' ms' }); });
    req.on('error', (e) => {
      const code = String((e && e.code) || '');
      const detail = code + (e && e.message ? ': ' + e.message : '');
      // A certificate failure is the finding, not a network fault. It is told apart here so the caller can
      // refuse the whole probe instead of reporting an empty header set that reads like "no HSTS".
      if (/^(CERT_|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|UNABLE_TO_VERIFY_LEAF_SIGNATURE|UNABLE_TO_GET_ISSUER_CERT|ERR_TLS_CERT_ALTNAME_INVALID)/.test(code)) return done({ error: detail, certError: true });
      done({ error: detail });
    });
    req.end();
  });
}

async function probeHost(host, deps = {}) {
  const lookup = deps.lookup || require('node:dns').promises.lookup;
  const started = Date.now();
  const chain = [];
  let current = host, scheme = 'https', last = null, downgrade = false, stopped = null;

  for (let hop = 0; hop <= MAX_HOPS; hop += 1) {
    // Every hop is a new destination, including one a redirect chose. It is resolved and checked here, and
    // the connection is pinned to the address that was checked.
    const checked = await resolvePublic(current, { lookup });
    if (!checked.ok) {
      if (hop === 0) return { refused: true, host: current, reason: checked.reason };
      chain.push({ url: scheme + '://' + current + PATH, scheme, status: null, refused: checked.reason });
      stopped = 'a redirect pointed at an address this function will not connect to'; break;
    }
    const r = await fetchOnce(current, checked.address);
    if (r.error) {
      chain.push({ url: scheme + '://' + current + PATH, scheme, status: null, error: r.error });
      last = r;
      if (r.certError) {
        // Nothing was read, so nothing may be presented as a finding about the site.
        return {
          cert_refused: true, observation: 'external', host: current, port: PORT, probed_at: new Date().toISOString(),
          elapsed_ms: Date.now() - started, redirects: chain, error: r.error,
          note: 'The certificate chain of ' + current + ' did not validate (' + r.error + '), so no response header was read and nothing here is a finding about the site: a browser refuses this host, and a header read over an unverified connection is not evidence. The handshake function reports the chain and the reason it did not validate.',
        };
      }
      stopped = hop === 0 ? 'no answer' : 'no answer after a redirect'; break;
    }
    const entry = { url: scheme + '://' + current + PATH, scheme, status: r.status, location: r.location };
    chain.push(entry);
    last = r;
    if (r.status >= 300 && r.status < 400 && r.location) {
      let next;
      try { next = new URL(r.location, scheme + '://' + current + PATH); } catch { stopped = 'a redirect location this function could not read'; break; }
      if (next.protocol === 'http:') {
        // A hop to plain http is the finding; we do not follow it, because this function opens 443 only.
        chain.push({ url: next.href, scheme: 'http', status: null, not_followed: 'plain http, and this function opens port 443 only' });
        downgrade = true; stopped = 'redirects to plain http'; break;
      }
      if (next.protocol !== 'https:') { stopped = 'redirects to a scheme this function does not follow (' + next.protocol + ')'; break; }
      current = next.hostname; scheme = 'https';
      continue;
    }
    break;
  }

  const final = chain[chain.length - 1] || null;
  return {
    observation: 'external',
    declared_by_owner: false,
    runtime: 'node',
    method: 'HTTPS GET to "/" on port 443 only, following redirects up to ' + MAX_HOPS + '. No other port, no other path, no file probe.',
    host,
    port: PORT,
    probed_at: new Date().toISOString(),
    elapsed_ms: Date.now() - started,
    final_url: final ? final.url : null,
    final_status: final ? final.status : null,
    redirects: chain,
    redirect_count: Math.max(0, chain.filter((c) => c.status).length - 1),
    downgrades_to_http: downgrade,
    stopped_because: stopped,
    likely_interstitial: !!(last && last.interstitial),
    interstitial_note: last && last.interstitial
      ? 'The site\'s bot protection answered instead of the page (signal: ' + last.interstitial.join('; ') + '). The headers above describe the challenge page, not the site, so none of them is a finding about the site.'
      : null,
    headers: last && last.headers ? last.headers : {},
    raw_headers: last && last.raw_headers ? last.raw_headers : {},
    hsts: parseHsts(last && last.headers ? last.headers['strict-transport-security'] : null),
    tls: last && last.tls ? last.tls : null,
    note:
      'Recorded by this function from the hosting edge: an external observation of what any visitor can see, not privileged access, not a statement by the domain\'s owner, and Tahsin does not verify it. ' +
      'It is one GET to "/" on port 443 per hop, the request a browser makes; it says nothing about any other port and probes no file. Absent headers are reported as absent, which is a finding, not a pass, and raw_headers carries every header that actually came back - set-cookie with its value redacted - so an empty interpreted view is the true answer, not a failed read.',
  };
}

module.exports = async (req, res) => {
  res.setHeader('access-control-allow-origin', ALLOWED_ORIGIN);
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

  const url = new URL(req.url, 'https://headers.local');
  if (url.searchParams.has('port')) return send(400, { error: 'this function opens port 443 only; there is no port parameter and it is not a scanner' });
  if (url.searchParams.has('path')) return send(400, { error: 'this function requests "/" only; there is no path parameter and it probes no file' });

  const host = (url.searchParams.get('host') || '').trim().toLowerCase().replace(/\.$/, '');
  if (!isDnsName(host)) return send(400, { error: 'host must be a DNS name, for example example.com; no scheme, port, path, IP address or reserved name' });

  // The rate-limit key is the address the closest proxy appended, i.e. the LAST entry of
  // x-forwarded-for. The first entry is whatever the client chose to send, so keying on it let a
  // caller rotate its own key and skip the limit entirely (the limit bounds one instance anyway;
  // this closes the trivial bypass, not the per-instance design).
  const ip = String(req.headers['x-forwarded-for'] || '').split(',').map((s) => s.trim()).filter(Boolean).pop() || 'unknown';
  const limit = rateLimited(ip);
  if (limit.limited) {
    return send(429, { error: 'too many requests from this address', limit: RATE_LIMIT, window_seconds: RATE_WINDOW_MS / 1000, retry_after_seconds: limit.retryAfter || 60 }, { 'retry-after': String(limit.retryAfter || 60) });
  }

  const body = await probeHost(host);
  if (body.refused) return send(400, { error: body.reason, host: body.host });
  if (body.cert_refused) return send(502, body);
  return send(200, { ...body, rate_limit_remaining: limit.remaining });
};

module.exports.__internals = { parseHsts, isDnsName, probeHost, rawHeaders, detectInterstitial };

// Exported for the tests: every hop goes through this, and a test that only reads it is not a test.
module.exports.__test = { probeHost, fetchOnce };
