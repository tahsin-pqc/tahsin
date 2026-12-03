// Public-source discovery: what public records say about a domain. This is not a scan.
// Nothing is probed, connected to or measured: the domain name is sent to public APIs that already hold
// the data, and their answer is read. Certificate Transparency (crt.sh, Cert Spotter) and DNS-over-HTTPS
// (CAA, TLSA) are the only sources. Every function takes an injectable fetch so tests need no network.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const LIMITS = { names: 500, certs: 40, entries: 200, ms: 15000, caa: 20, tlsa: 20 };
  const SRC = {
    crt: 'https://crt.sh/?q=',
    spotter: 'https://api.certspotter.com/v1/issuances',
    google: 'https://dns.google/resolve',
    cloudflare: 'https://cloudflare-dns.com/dns-query'
  };

  // A domain, not a URL. Anything else is refused rather than guessed at.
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

  async function getJson(url, opts) {
    opts = opts || {};
    const f = opts.fetch || (typeof fetch === 'function' ? fetch : null);
    if (!f) return { ok: false, status: 0, error: 'no-fetch' };
    const AC = typeof globalThis !== 'undefined' && typeof globalThis.AbortController === 'function' ? globalThis.AbortController : null;
    const ctl = AC ? new AC() : null;
    const timer = ctl ? setTimeout(() => ctl.abort(), opts.ms || LIMITS.ms) : null;
    try {
      const r = await f(url, { cache: 'no-store', signal: ctl ? ctl.signal : undefined, headers: opts.headers });
      const text = await r.text();
      let data = null;
      try { data = JSON.parse(text); } catch (e) {}
      if (timer) clearTimeout(timer);
      if (!r.ok) return { ok: false, status: r.status, error: 'http-' + r.status, body: text.slice(0, 200) };
      if (data == null) return { ok: false, status: r.status, error: 'not-json', body: text.slice(0, 200) };
      return { ok: true, status: r.status, data };
    } catch (e) {
      if (timer) clearTimeout(timer);
      const aborted = e && (e.name === 'AbortError' || /abort/i.test(String(e.message || '')));
      return { ok: false, status: 0, error: aborted ? 'timeout' : 'network' };
    }
  }

  const nameOk = n => /^[a-z0-9*]([a-z0-9.*-]*[a-z0-9])?$/i.test(String(n || '')) && String(n).length <= 253;

  // crt.sh: names, issuers and validity dates. It does not hand certificate bodies to a browser
  // (the ?d= endpoint sends no CORS header), so algorithms cannot come from here.
  async function crtNames(domain, opts) {
    const url = SRC.crt + encodeURIComponent('%.' + domain) + '&output=json';
    const r = await getJson(url, opts);
    if (!r.ok) return { source: 'crt.sh', ok: false, error: r.error, status: r.status, names: [], entries: 0, issuers: [], earliest: null, latest: null };
    const rows = Array.isArray(r.data) ? r.data : [];
    const names = new Set(), issuers = new Set();
    let earliest = null, latest = null;
    rows.slice(0, LIMITS.entries).forEach(x => {
      String(x.name_value || '').split(/\n/).forEach(n => { const v = n.trim().toLowerCase(); if (v && nameOk(v) && names.size < LIMITS.names) names.add(v); });
      if (x.issuer_name) issuers.add(String(x.issuer_name).slice(0, 120));
      const a = Date.parse(x.not_after || ''), b = Date.parse(x.not_before || '');
      if (!isNaN(a) && (latest == null || a > latest)) latest = a;
      if (!isNaN(b) && (earliest == null || b < earliest)) earliest = b;
    });
    return { source: 'crt.sh', ok: true, status: r.status, names: [...names].sort(), entries: rows.length, issuers: [...issuers].slice(0, 10), earliest, latest };
  }

  // Cert Spotter hands back base64 DER inside an object; a plain PEM string is accepted too.
  function pemOf(c) {
    if (typeof c === 'string') return c.includes('BEGIN CERTIFICATE') ? c : '';
    if (!c || typeof c !== 'object' || typeof c.data !== 'string') return '';
    if (c.type && c.type !== 'cert') return '';
    const b64 = c.data.replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/=]+$/.test(b64) || b64.length < 100 || b64.length > 700000) return '';
    return '-----BEGIN CERTIFICATE-----\n' + b64.replace(/(.{64})/g, '$1\n') + '\n-----END CERTIFICATE-----\n';
  }

  // Cert Spotter: the full PEM certificate per issuance, so the existing X.509 parser can read the
  // signature algorithm, key type and size. Unauthenticated calls are rate limited by the service.
  async function spotterCerts(domain, opts) {
    const url = SRC.spotter + '?domain=' + encodeURIComponent(domain) + '&include_subdomains=true&expand=cert&expand=dns_names';
    const r = await getJson(url, opts);
    if (!r.ok) return { source: 'Cert Spotter', ok: false, error: r.error, status: r.status, certs: [] };
    const rows = Array.isArray(r.data) ? r.data : [];
    const certs = [];
    rows.slice(0, LIMITS.certs).forEach(x => {
      if (!x) return;
      // expand=cert returns {type:'cert', sha256, data} where data is base64 DER, not a PEM string.
      const c = x.cert, pem = pemOf(c);
      if (!pem) return;
      certs.push({ pem, dns: Array.isArray(x.dns_names) ? x.dns_names.filter(nameOk).slice(0, 40) : [], notBefore: Date.parse(x.not_before || '') || null, notAfter: Date.parse(x.not_after || '') || null, revoked: !!x.revoked });
    });
    return { source: 'Cert Spotter', ok: true, status: r.status, certs, total: rows.length };
  }

  // DNS-over-HTTPS. Both resolvers answer a browser; a resolver that does not is reported, not hidden.
  async function doh(name, type, opts) {
    opts = opts || {};
    const which = opts.resolver === 'cloudflare' ? 'cloudflare' : 'google';
    const url = which === 'cloudflare'
      ? SRC.cloudflare + '?name=' + encodeURIComponent(name) + '&type=' + encodeURIComponent(type)
      : SRC.google + '?name=' + encodeURIComponent(name) + '&type=' + encodeURIComponent(type);
    const r = await getJson(url, { fetch: opts.fetch, ms: opts.ms, headers: which === 'cloudflare' ? { accept: 'application/dns-json' } : undefined });
    const label = which === 'cloudflare' ? 'Cloudflare DoH' : 'Google DoH';
    if (!r.ok) return { resolver: label, ok: false, error: r.error, status: r.status, answers: [] };
    const answers = (r.data.Answer || []).map(a => String(a.data == null ? '' : a.data).trim().slice(0, 300)).filter(Boolean);
    return { resolver: label, ok: true, status: r.status, type, answers: answers.slice(0, type === 'CAA' ? LIMITS.caa : LIMITS.tlsa), status_code: r.data.Status };
  }

  // Turns certificate PEMs into Tahsin assets, grouped, using the same parser as the file input.
  function assetsFromCerts(certs, now) {
    const x = M.x509;
    if (!x || !certs.length) return { items: [], groups: [], warnings: ['ct-no-certificates'] };
    const all = x.parsePemAll(certs.map(c => c.pem).join('\n'), now);
    if (!all) return { items: [], groups: [], warnings: ['ct-no-certificates'] };
    const groups = new Map();
    all.certs.forEach((c, i) => {
      const key = c.sig + ' + ' + c.key;
      const g = groups.get(key) || { sig: c.sig, key: c.key, count: 0, hosts: new Set(), notAfter: 0, ca: 0 };
      g.count++;
      (certs[i] && certs[i].dns || []).forEach(h => { if (g.hosts.size < 12) g.hosts.add(h); });
      if (c.notAfter && c.notAfter > g.notAfter) g.notAfter = c.notAfter;
      if (c.ca) g.ca++;
      groups.set(key, g);
    });
    const items = [];
    const out = [];
    [...groups.values()].sort((a, b) => b.count - a.count).forEach(g => {
      const hosts = [...g.hosts];
      const where = 'CT · ' + g.count + ' certificate' + (g.count === 1 ? '' : 's') + (hosts.length ? ' · ' + hosts.slice(0, 3).join(', ') : '') + (g.notAfter ? ' · newest expires ' + new Date(g.notAfter).toISOString().slice(0, 10) : '');
      items.push({ text: g.sig, type: 'certificate', where, roleHint: 'sig' });
      items.push({ text: g.key, type: 'certificate', where });
      out.push({ sig: g.sig, key: g.key, count: g.count, hosts: hosts.slice(0, 12), notAfter: g.notAfter || null });
    });
    // Per-certificate warnings carry a payload (a CN, a day count). They are not shown one by one: an
    // expiring certificate is summarised as a count, so no internal code or hostname list reaches the UI.
    const at = now == null ? Date.now() : now;
    const warns = (all.warnings || []).filter(w => !/^cert-(expired|expiring):/.test(w));
    const expiring = all.certs.filter(c => c.notAfter != null && c.notAfter >= at && c.notAfter - at <= 30 * 86400000).length;
    if (expiring) warns.push('cert-expiring-count:' + expiring);
    return { items, groups: out, warnings: warns };
  }

  // One discovery run. Every source reports its own success or failure; nothing is invented to fill a gap.
  async function discover(input, opts) {
    opts = opts || {};
    const domain = cleanDomain(input);
    const res = { domain, startedAt: new Date().toISOString(), sources: [], notes: [], items: [], groups: [], names: [], caa: [], tlsa: [], ok: false };
    if (!domain) { res.notes.push('bad-domain'); return res; }
    const f = opts.fetch;
    const crt = await crtNames(domain, { fetch: f, ms: opts.ms });
    res.sources.push({ name: crt.source, ok: crt.ok, error: crt.error || '', count: crt.entries });
    if (crt.ok) { res.names = crt.names; res.issuers = crt.issuers; }
    else res.notes.push('crt-failed:' + crt.error);

    let sp = await spotterCerts(domain, { fetch: f, ms: opts.ms });
    res.queried = [domain];
    // Cert Spotter keys on the exact name: it can hold certificates for example.com and none for
    // www.example.com. Only a leading "www." is stripped (no public-suffix list is needed for that);
    // other subdomains are queried as typed, with include_subdomains, and say so in the result.
    if (sp.ok && !sp.certs.length && /^www\./.test(domain) && domain.split('.').length > 2) {
      const parent = domain.slice(4);
      const sp2 = await spotterCerts(parent, { fetch: f, ms: opts.ms });
      res.queried.push(parent);
      if (sp2.ok && sp2.certs.length) { sp = sp2; res.notes.push('ct-queried-parent'); }
    }
    res.sources.push({ name: sp.source, ok: sp.ok, error: sp.error || '', count: sp.certs.length });
    if (sp.ok && sp.certs.length) {
      const a = assetsFromCerts(sp.certs, opts.now);
      res.items = a.items; res.groups = a.groups;
      a.warnings.forEach(w => res.notes.push(w));
      if (sp.certs.length > LIMITS.certs) res.notes.push('ct-truncated:' + LIMITS.certs);
    } else if (sp.ok) {
      // Cert Spotter returning nothing is not the same as no certificate existing: crt.sh may have named
      // hosts. Only claim "none" when neither source found anything; otherwise say what is missing.
      res.notes.push(crt.ok && crt.names.length ? 'ct-names-only' : 'ct-no-certificates');
    }
    else res.notes.push('ct-failed:' + sp.error);

    const caa = await doh(domain, 'CAA', { fetch: f, ms: opts.ms, resolver: opts.resolver });
    res.sources.push({ name: caa.resolver + ' CAA', ok: caa.ok, error: caa.error || '', count: caa.answers.length });
    if (caa.ok) res.caa = caa.answers; else res.notes.push('caa-failed:' + caa.error);

    const tlsa = await doh('_443._tcp.' + domain, 'TLSA', { fetch: f, ms: opts.ms, resolver: opts.resolver });
    res.sources.push({ name: tlsa.resolver + ' TLSA', ok: tlsa.ok, error: tlsa.error || '', count: tlsa.answers.length });
    if (tlsa.ok) res.tlsa = tlsa.answers; else res.notes.push('tlsa-failed:' + tlsa.error);

    res.ok = res.items.length > 0 || res.names.length > 0;
    return res;
  }

  M.discovery = { cleanDomain, crtNames, spotterCerts, doh, assetsFromCerts, discover, pemOf, LIMITS, SRC };
})(typeof window !== 'undefined' ? window : globalThis);
