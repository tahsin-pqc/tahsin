// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Domain check: what public records say about a domain, read in the browser. This is not a scan.
// Three public sources only, all reached by the browser itself: Certificate Transparency issuances
// (Cert Spotter) and DNS-over-HTTPS (Cloudflare, with Google as a fallback). Nothing is probed,
// connected to or measured; no request ever goes to the domain itself.
// Every finding carries the source and the raw value it came from, and every function takes an
// injectable fetch so the tests run without a network.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const SRC = {
    spotter: 'https://api.certspotter.com/v1/issuances',
    crt: 'https://crt.sh/?q=',
    cloudflare: 'https://cloudflare-dns.com/dns-query',
    google: 'https://dns.google/resolve'
  };
  const LIMITS = { certs: 40, ms: 12000, caa: 20 };

  // A domain, not a URL. Anything else is refused rather than guessed at. Same rule as discovery.
  function cleanDomain(input) {
    let s = String(input == null ? '' : input).trim().toLowerCase();
    s = s.replace(/^https?:\/\//, '').replace(/[/?#].*$/, '').replace(/:\d+$/, '').replace(/\.$/, '');
    if (!s || s.length > 253) return '';
    const labels = s.split('.');
    if (labels.length < 2) return '';
    for (const l of labels) {
      if (!l || l.length > 63) return '';
      if (!/^[a-z0-9]([a-z0-9-]*[a-z0-9])?$/.test(l)) return '';
    }
    if (!/[a-z]/.test(labels[labels.length - 1])) return '';
    return s;
  }

  function fetchOf(opts) {
    const f = (opts && opts.fetch) || (typeof fetch === 'function' ? fetch : null);
    return f || null;
  }

  // One request, bounded in time. A timeout is reported as a timeout, never as an empty answer.
  async function getText(url, f, ms, headers) {
    const AC = typeof globalThis !== 'undefined' && typeof globalThis.AbortController === 'function' ? globalThis.AbortController : null;
    const ctl = AC ? new AC() : null;
    const timer = ctl ? setTimeout(() => ctl.abort(), ms || LIMITS.ms) : null;
    const t0 = Date.now();
    try {
      const r = await f(url, { cache: 'no-store', signal: ctl ? ctl.signal : undefined, headers: headers });
      const text = await r.text();
      if (timer) clearTimeout(timer);
      return { ok: r.ok, status: r.status, text, ms: Date.now() - t0 };
    } catch (e) {
      if (timer) clearTimeout(timer);
      const aborted = e && (e.name === 'AbortError' || /abort/i.test(String(e.message || '')));
      return { ok: false, status: 0, error: aborted ? 'timeout' : 'network', ms: Date.now() - t0 };
    }
  }

  // ---- DNS over HTTPS ----
  // Cloudflare first, Google only when Cloudflare does not answer. Both return the same JSON shape.
  async function doh(name, type, opts) {
    opts = opts || {};
    const f = fetchOf(opts);
    const order = opts.resolver === 'google' ? ['google', 'cloudflare'] : ['cloudflare', 'google'];
    const attempts = [];
    for (const which of order) {
      if (!f) return { resolver: which, ok: false, error: 'no-fetch', answers: [], attempts };
      const url = which === 'cloudflare'
        ? SRC.cloudflare + '?name=' + encodeURIComponent(name) + '&type=' + encodeURIComponent(type)
        : SRC.google + '?name=' + encodeURIComponent(name) + '&type=' + encodeURIComponent(type);
      const r = await getText(url, f, opts.ms, which === 'cloudflare' ? { accept: 'application/dns-json' } : undefined);
      let data = null;
      if (r.ok) { try { data = JSON.parse(r.text); } catch (e) { data = null; } }
      const label = which === 'cloudflare' ? 'Cloudflare DoH' : 'Google DoH';
      if (!r.ok || data == null) {
        attempts.push({ resolver: label, ok: false, status: r.status, error: r.error || (data == null ? 'not-json' : 'http-' + r.status), ms: r.ms });
        continue;
      }
      const answers = (data.Answer || []).map(a => ({ data: String(a.data == null ? '' : a.data).trim().slice(0, 400), type: a.type }));
      const out = {
        resolver: label, ok: true, status: r.status, ms: r.ms, type: type,
        status_code: data.Status, ad: !!data.AD, answers: answers.slice(0, type === 'CAA' ? LIMITS.caa : 40),
        url: url, attempts: attempts.concat([{ resolver: label, ok: true, status: r.status, ms: r.ms }])
      };
      return out;
    }
    const last = attempts[attempts.length - 1] || { resolver: 'DoH', ok: false, error: 'no-answer' };
    return { resolver: last.resolver, ok: false, status: last.status || 0, error: last.error, answers: [], attempts: attempts, url: null };
  }

  // ---- Certificate Transparency: Cert Spotter hands back the DER, so the X.509 parser reads it ----
  function pemOf(c) {
    if (typeof c === 'string') return c.includes('BEGIN CERTIFICATE') ? c : '';
    if (!c || typeof c !== 'object' || typeof c.data !== 'string') return '';
    if (c.type && c.type !== 'cert') return '';
    const b64 = c.data.replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/=]+$/.test(b64) || b64.length < 100 || b64.length > 700000) return '';
    return '-----BEGIN CERTIFICATE-----\n' + b64.replace(/(.{64})/g, '$1\n') + '\n-----END CERTIFICATE-----\n';
  }

  async function ctCerts(domain, opts) {
    opts = opts || {};
    const f = fetchOf(opts);
    const url = SRC.spotter + '?domain=' + encodeURIComponent(domain) + '&include_subdomains=true&expand=cert&expand=dns_names';
    if (!f) return { source: 'Cert Spotter', ok: false, error: 'no-fetch', certs: [], url: url };
    const r = await getText(url, f, opts.ms);
    if (!r.ok) {
      let hint = '';
      if (r.status === 429) hint = 'rate-limited';
      else if (r.error) hint = r.error;
      else hint = 'http-' + r.status;
      return { source: 'Cert Spotter', ok: false, error: hint, status: r.status, certs: [], url: url };
    }
    let rows = null;
    try { rows = JSON.parse(r.text); } catch (e) { rows = null; }
    if (!Array.isArray(rows)) return { source: 'Cert Spotter', ok: false, error: 'not-json', status: r.status, certs: [], url: url };
    const certs = [];
    rows.slice(0, LIMITS.certs).forEach(x => {
      if (!x) return;
      const pem = pemOf(x.cert);
      if (!pem) return;
      certs.push({
        pem,
        dns: Array.isArray(x.dns_names) ? x.dns_names.map(n => String(n).toLowerCase()).filter(n => n && n.length <= 253).slice(0, 40) : [],
        notBefore: Date.parse(x.not_before || '') || null,
        notAfter: Date.parse(x.not_after || '') || null,
        revoked: !!x.revoked
      });
    });
    return { source: 'Cert Spotter', ok: true, status: r.status, ms: r.ms, certs: certs, total: rows.length, url: url };
  }

  // crt.sh, used only when Cert Spotter refuses: it answers a browser, but it is slow and it hands
  // back names, issuers and dates only. No certificate body, so no key type and no algorithm.
  async function crtFallback(domain, opts) {
    opts = opts || {};
    const f = fetchOf(opts);
    // crt.sh answers a browser with CORS headers for this exact query shape only: the wildcard form
    // (?q=%.example.com) and any extra parameter are refused by the browser before the page sees them.
    const url = SRC.crt + encodeURIComponent(domain) + '&output=json';
    const out = { source: 'crt.sh', ok: false, error: '', names: [], issuers: [], entries: 0, earliest: null, latest: null, noKeyType: true, url: url };
    if (!f) { out.error = 'no-fetch'; return out; }
    const r = await getText(url, f, opts.ms || 30000);
    if (!r.ok) { out.error = r.error || 'http-' + r.status; out.ms = r.ms; return out; }
    let rows = null;
    try { rows = JSON.parse(r.text); } catch (e) { rows = null; }
    if (!Array.isArray(rows)) { out.error = 'not-json'; out.ms = r.ms; return out; }
    const names = [];
    rows.slice(0, 200).forEach(x => {
      String(x.name_value || '').split(/\n/).forEach(n => {
        const v = String(n).trim().toLowerCase();
        if (v && v.length <= 253 && names.length < 200 && names.indexOf(v) < 0) names.push(v);
      });
      const iss = String(x.issuer_name || '').slice(0, 120);
      if (iss && out.issuers.indexOf(iss) < 0 && out.issuers.length < 10) out.issuers.push(iss);
      const a = Date.parse(x.not_after || ''), b = Date.parse(x.not_before || '');
      if (!isNaN(a) && (out.latest == null || a > out.latest)) out.latest = a;
      if (!isNaN(b) && (out.earliest == null || b < out.earliest)) out.earliest = b;
    });
    out.names = names;
    out.entries = rows.length;
    out.ms = r.ms;
    out.ok = true;
    return out;
  }

  // ---- What the certificates say, grouped ----
  function certSummary(ct, now) {
    const at = now == null ? Date.now() : now;
    const x = M.x509;
    const out = {
      ok: false, total: 0, groups: [], issuers: [], keys: [], sigs: [],
      sha1: 0, md5: 0, weakRsa: 0, expired: 0, expiring30: 0, expiring90: 0,
      wildcards: 0, classical: 0, postQuantum: 0, minDays: null, maxDays: null, medianDays: null,
      newestExpiry: null, oldestExpiry: null, truncated: false
    };
    if (!ct || !ct.ok || !ct.certs.length || !x) return out;
    const parsed = x.parsePemAll(ct.certs.map(c => c.pem).join('\n'), at);
    if (!parsed || !parsed.certs) return out;
    out.ok = true;
    out.total = parsed.certs.length;
    out.truncated = (ct.total || 0) > parsed.certs.length;
    const days = [];
    const g = new Map();
    parsed.certs.forEach((c, i) => {
      const src = ct.certs[i] || {};
      const sig = String(c.sig || '');
      const key = String(c.key || '');
      if (/sha1|md5|MD5|SHA-1/i.test(sig)) { if (/md5/i.test(sig)) out.md5++; else out.sha1++; }
      if (/^rsaEncryption \d+$/.test(key)) { const bits = +key.split(' ')[1]; if (bits && bits < 2048) out.weakRsa++; }
      if (/ML-DSA|ML-KEM|SLH-DSA/i.test(key) || /ML-DSA|SLH-DSA/i.test(sig)) out.postQuantum++; else out.classical++;
      if (c.notAfter != null) {
        if (c.notAfter < at) out.expired++;
        else if (c.notAfter - at <= 30 * 86400000) out.expiring30++;
        else if (c.notAfter - at <= 90 * 86400000) out.expiring90++;
        if (out.newestExpiry == null || c.notAfter > out.newestExpiry) out.newestExpiry = c.notAfter;
        if (out.oldestExpiry == null || c.notAfter < out.oldestExpiry) out.oldestExpiry = c.notAfter;
      }
      if (c.notBefore != null && c.notAfter != null && c.notAfter > c.notBefore) days.push(Math.round((c.notAfter - c.notBefore) / 86400000));
      const wild = (src.dns || []).some(n => n.indexOf('*') === 0) || String(c.cn || '').indexOf('*') === 0;
      if (wild) out.wildcards++;
      const gk = sig + ' · ' + key;
      const e = g.get(gk) || { sig, key, count: 0, wildcard: false, days: null, notAfter: null };
      e.count++;
      if (wild) e.wildcard = true;
      const d = (c.notBefore != null && c.notAfter != null) ? Math.round((c.notAfter - c.notBefore) / 86400000) : null;
      if (d != null) e.days = d;
      if (c.notAfter != null && (e.notAfter == null || c.notAfter > e.notAfter)) e.notAfter = c.notAfter;
      g.set(gk, e);
      const iss = c.issuer ? String(c.issuer) : '';
      if (iss && out.issuers.indexOf(iss) < 0) out.issuers.push(iss);
    });
    out.groups = [...g.values()].sort((a, b) => b.count - a.count);
    out.keys = [...new Set(out.groups.map(x2 => x2.key))];
    out.sigs = [...new Set(out.groups.map(x2 => x2.sig))];
    if (days.length) {
      days.sort((a, b) => a - b);
      out.minDays = days[0];
      out.maxDays = days[days.length - 1];
      out.medianDays = days[Math.floor(days.length / 2)];
    }
    return out;
  }

  // ---- Mail and DNS policy records: the record as published, read, not interpreted ----
  function readSpf(answers) {
    const raw = (answers || []).map(a => String(a.data || '')).find(t => /^"?v=spf1/i.test(t.replace(/"/g, '')));
    if (!raw) return { state: 'missing', raw: '', all: '', weak: false };
    const clean = raw.replace(/"/g, '');
    const m = clean.match(/([~+\-?]?)all\b/i);
    const all = m ? (m[1] || '') + 'all' : '';
    const weak = !all || all === '+all' || all === '?all';
    return { state: 'present', raw: clean, all: all, weak: weak };
  }

  function readDmarc(answers) {
    const raw = (answers || []).map(a => String(a.data || '')).find(t => /v=DMARC1/i.test(t));
    if (!raw) return { state: 'missing', raw: '', policy: '', weak: false };
    const clean = raw.replace(/"/g, '').trim();
    const m = clean.match(/\bp\s*=\s*(none|quarantine|reject)\b/i);
    const policy = m ? m[1].toLowerCase() : '';
    const sp = clean.match(/\bsp\s*=\s*(none|quarantine|reject)\b/i);
    return { state: 'present', raw: clean, policy: policy, subdomainPolicy: sp ? sp[1].toLowerCase() : '', weak: policy === 'none' || !policy };
  }

  // "0 ." is the null MX (RFC 7505): the name accepts no mail at all. Kept, not dropped.
  function readMx(answers) {
    const rows = (answers || []).map(a => String(a.data || '').trim()).filter(Boolean);
    const out = [];
    rows.slice(0, 10).forEach(d => {
      if (/^0\s+\.$/.test(d)) { if (out.indexOf('0 .') < 0) out.push('0 .'); return; }
      const v = d.replace(/\.$/, '').replace(/\s+/g, ' ');
      if (v && out.indexOf(v) < 0) out.push(v);
    });
    return out;
  }

  // ---- One check: three sources in parallel, each reporting for itself ----
  async function check(input, opts) {
    opts = opts || {};
    const domain = cleanDomain(input);
    const res = {
      domain: domain, startedAt: new Date().toISOString(), ok: false, sources: [], notes: [],
      certs: certSummary(null), failed: [], dns: { caa: [], mx: [], spf: null, dmarc: null, dnssec: null, txt: [] },
      findings: [], counts: { P0: 0, P1: 0, P2: 0, P3: 0 }, level: 'none', mosca: null
    };
    if (!domain) { res.notes.push('bad-domain'); return res; }
    const o = { fetch: opts.fetch, ms: opts.ms, resolver: opts.resolver };
    const [ct, caa, mx, txt, dmarcTxt, ds, dnskey] = await Promise.all([
      ctCerts(domain, o),
      doh(domain, 'CAA', o),
      doh(domain, 'MX', o),
      doh(domain, 'TXT', o),
      doh('_dmarc.' + domain, 'TXT', o),
      doh(domain, 'DS', o),
      doh(domain, 'DNSKEY', o)
    ]);

    res.sources.push({ name: 'Cert Spotter (Certificate Transparency)', ok: ct.ok, error: ct.error || '', ms: ct.ms || null, count: ct.certs.length, url: ct.url });
    res.certs = certSummary(ct, opts.now);
    res.certs.read = ct.ok;
    res.certs.from = ct.ok ? 'spotter' : null;
    if (ct.ok && !ct.certs.length) res.notes.push('ct-empty');
    if (ct.ok && res.certs.truncated) res.notes.push('ct-truncated:' + LIMITS.certs);
    if (!ct.ok) {
      res.notes.push('ct-failed:' + ct.error);
      res.failed.push('ct');
      // The reader still deserves to see that certificates exist: crt.sh is slower and carries no key
      // type, and the page says exactly that rather than filling the gap with a zero.
      const fb = await crtFallback(domain, { fetch: opts.fetch, ms: opts.crtMs });
      res.sources.push({ name: 'crt.sh (fallback: names, issuers and dates only)', ok: fb.ok, error: fb.error || '', ms: fb.ms || null, count: fb.entries, url: fb.url });
      if (fb.ok) { res.certs.fallback = fb; res.certs.from = 'crt.sh'; res.certs.read = true; }
      else res.notes.push('crt-failed:' + fb.error);
    }

    const dnsSrc = (label, r, extra) => res.sources.push(Object.assign({ name: label, ok: r.ok, error: r.error || '', ms: r.ms || null, count: (r.answers || []).length, url: r.url || null, resolver: r.resolver }, extra || {}));
    dnsSrc('CAA', caa); dnsSrc('MX', mx); dnsSrc('SPF (TXT)', txt); dnsSrc('DMARC (_dmarc TXT)', dmarcTxt); dnsSrc('DS', ds); dnsSrc('DNSKEY', dnskey);

    res.dns.caa = (caa.answers || []).map(a => String(a.data || ''));
    res.dns.mx = readMx(mx.answers);
    res.dns.txt = (txt.answers || []).map(a => String(a.data || '').replace(/"/g, '')).slice(0, 12);
    res.dns.spf = readSpf(txt.answers);
    res.dns.dmarc = readDmarc(dmarcTxt.answers);
    const dsAnswers = (ds.answers || []).map(a => String(a.data || ''));
    const keyAnswers = (dnskey.answers || []).map(a => String(a.data || ''));
    res.dns.dnssec = {
      ds: dsAnswers.length, dnskey: keyAnswers.length,
      signed: dsAnswers.length > 0 || keyAnswers.length > 0,
      ad: !!(ds.ad || dnskey.ad),
      answered: !!(ds.ok || dnskey.ok),
      source: ds.ok ? ds.resolver : (dnskey.ok ? dnskey.resolver : '')
    };
    ['caa', 'mx', 'spf', 'dmarc'].forEach(k => {
      const r = k === 'caa' ? caa : k === 'mx' ? mx : k === 'spf' ? txt : dmarcTxt;
      if (r && !r.ok) { res.notes.push(k + '-failed:' + (r.error || 'unknown')); if (res.failed.indexOf(k) < 0) res.failed.push(k); }
    });

    res.findings = classify(res, opts.now);
    res.counts = countByPr(res.findings);
    res.level = levelOf(res.counts);
    res.mosca = moscaWindow(opts.mosca, res);
    res.ok = res.certs.ok || res.dns.spf.state === 'present' || res.dns.dmarc.state === 'present' || res.dns.mx.length > 0 || res.dns.caa.length > 0 || res.dns.dnssec.signed;
    return res;
  }

  // Findings are ids plus their numbers. The wording lives in the page, in both languages, once.
  function classify(r, now) {
    const F = [];
    const add = (id, pr, args) => F.push({ id: id, pr: pr, args: args || {} });
    const c = r.certs, d = r.dns;
    if (c.ok) {
      if (c.sha1) add('cert-sha1', 'P0', { n: c.sha1 });
      if (c.md5) add('cert-md5', 'P0', { n: c.md5 });
      if (c.weakRsa) add('cert-rsa-small', 'P0', { n: c.weakRsa });
      if (c.expired) add('cert-expired', 'P0', { n: c.expired });
      if (c.classical) add('cert-classical', 'P1', { n: c.classical, keys: c.keys.join(' · ') });
      if (c.expiring30) add('cert-expiring', 'P3', { n: c.expiring30, days: 30 });
      if (c.wildcards) add('cert-wildcard', 'P3', { n: c.wildcards });
      if (c.issuers.length > 3) add('many-issuers', 'P3', { n: c.issuers.length });
    }
    if (d.spf && d.spf.state === 'missing') add('spf-missing', 'P2', {});
    else if (d.spf && d.spf.weak) add('spf-weak', 'P2', { all: d.spf.all || '—' });
    if (d.dmarc && d.dmarc.state === 'missing') add('dmarc-missing', 'P2', {});
    else if (d.dmarc && d.dmarc.policy === 'none') add('dmarc-none', 'P2', {});
    else if (d.dmarc && !d.dmarc.policy) add('dmarc-no-policy', 'P2', {});
    if (!d.caa.length) add('caa-missing', 'P2', {});
    if (d.dnssec && d.dnssec.answered && !d.dnssec.signed) add('dnssec-off', 'P2', {});
    return F;
  }

  function countByPr(F) {
    const c = { P0: 0, P1: 0, P2: 0, P3: 0 };
    F.forEach(f => { if (c[f.pr] != null) c[f.pr]++; });
    return c;
  }

  function levelOf(c) {
    if (c.P0) return 'critical';
    if (c.P1) return 'high';
    if (c.P2) return 'medium';
    if (c.P3) return 'low';
    return 'none';
  }

  // The Mosca inequality, with the visitor's own three assumptions. Nothing public tells us x.
  function moscaWindow(input, res) {
    const eq = M.equations;
    if (!eq || typeof eq.mosca !== 'function') return null;
    const i = input || {};
    const x = num(i.x, 10), y = num(i.y, 5), z = num(i.z, 15);
    const out = eq.mosca(x, y, z);
    out.assumed = { x: i.x == null, y: i.y == null, z: i.z == null };
    return out;
  }
  const num = (v, d) => { const n = Number(v); return Number.isFinite(n) && n >= 0 && n <= 100 ? n : d; };

  M.domain = { check, cleanDomain, doh, ctCerts, crtFallback, certSummary, classify, countByPr, levelOf, moscaWindow, readSpf, readDmarc, readMx, pemOf, SRC, LIMITS };
})(typeof window !== 'undefined' ? window : globalThis);
