// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Tier 1, "public view": what a visitor's browser or an SSL checker would see of ONE name, with a fixed small number of requests.
// Not an authorised assessment. The operator of the name has not declared it. Nothing here is a scan:
// one name per run, a hard ceiling on network operations, at most one per second, no crawling, no ports other than 443,
// no second page, no sensitive paths, no cipher or group enumeration, no SCSV, no PQ-only hello, no POST.
// The limits are constants in this file. No flag and no config key changes them.
const dns = require('dns'), net = require('net'), https = require('https'), tls = require('tls'), url = require('url');
const { certInfo, certItems } = require('./asn1'), pqprobe = require('./pqprobe'), hyg = require('./hygiene'), W = require('./web'), P = require('./probe'), C = require('./certfail');
const CEILING = 14, MIN_GAP_MS = 1000, PORT = 443;
const UA = 'pqcheck-look (public view, one request; https://github.com/tahsin-pqc/tahsin)';
const STATEMENT = (n) => 'Public view, not an authorised assessment. ' + n + ' requests were made to a host the operator has not declared. Findings describe only what a public visitor can see.';
const R = (id, status, line, evidence) => ({ id, status, line, evidence });

// ---- is this address one a stranger may be pointed at? Anything not global unicast is refused. ----
function v4(ip) { const p = ip.split('.').map(Number); return p.length === 4 && p.every(n => n >= 0 && n < 256) ? p : null; }
function publicV4(ip) {
  const p = v4(ip); if (!p) return false; const [a, b, c] = p;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 100 && b >= 64 && b <= 127) return false;
  if (a === 169 && b === 254) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 0 && (c === 0 || c === 2)) return false;
  if (a === 192 && b === 88 && c === 99) return false;
  if (a === 192 && b === 168) return false;
  if (a === 198 && (b === 18 || b === 19)) return false;
  if (a === 198 && b === 51 && c === 100) return false;
  if (a === 203 && b === 0 && c === 113) return false;
  return true;
}
function v6bytes(ip) {
  ip = ip.split('%')[0].toLowerCase(); let tail = null;
  const m = /^(.*:)(\d+\.\d+\.\d+\.\d+)$/.exec(ip); if (m) { const q = v4(m[2]); if (!q) return null; ip = m[1] + ((q[0] << 8) | q[1]).toString(16) + ':' + ((q[2] << 8) | q[3]).toString(16); }
  const parts = ip.split('::'); if (parts.length > 2) return null;
  const head = parts[0] ? parts[0].split(':') : [], rest = parts.length === 2 && parts[1] ? parts[1].split(':') : [];
  if (parts.length === 1 && head.length !== 8) return null; if (parts.length === 2 && head.length + rest.length > 7) return null;
  const g = parts.length === 2 ? head.concat(Array(8 - head.length - rest.length).fill('0'), rest) : head;
  if (g.length !== 8 || !g.every(x => /^[0-9a-f]{1,4}$/.test(x))) return null;
  const b = Buffer.alloc(16); g.forEach((x, i) => b.writeUInt16BE(parseInt(x, 16), i * 2)); return b;
}
function publicV6(ip) {
  const b = v6bytes(ip); if (!b) return false;
  const embedded = o => publicV4([b[o], b[o + 1], b[o + 2], b[o + 3]].join('.'));
  if (b.subarray(0, 10).every(x => x === 0) && b[10] === 0xff && b[11] === 0xff) return embedded(12); // IPv4-mapped
  if ((b[0] & 0xe0) !== 0x20) return false; // only 2000::/3 is global unicast
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] === 0x0d && b[3] === 0xb8) return false; // documentation
  if (b[0] === 0x20 && b[1] === 0x01 && b[2] < 0x02) return false; // 2001::/23 protocol assignments, incl. Teredo
  if (b[0] === 0x20 && b[1] === 0x02) return embedded(2); // 6to4 embeds an IPv4
  return true;
}
const isPublicIp = ip => net.isIPv4(ip) ? publicV4(ip) : net.isIPv6(ip) ? publicV6(ip) : false;
function cleanName(input) {
  let s = String(input || '').trim().toLowerCase().replace(/\.$/, '');
  if (!s) throw new Error('no domain given');
  if (/[\s\/\\:@?#\[\]*,]/.test(s)) throw new Error('give one bare domain name such as example.org (no scheme, path, port, wildcard or list)');
  if (net.isIP(s) || /^\d+(\.\d+){0,3}$/.test(s) || /^0x/i.test(s)) throw new Error('IP addresses are refused. Public view takes a domain name.');
  s = url.domainToASCII(s); if (!s) throw new Error('not a valid domain name');
  if (s.length > 253 || !s.includes('.') || !s.split('.').every(l => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(l))) throw new Error('not a valid public domain name');
  if (/\.(localhost|local|internal|lan|home|test|invalid|example|onion)$/.test(s) && !/\.example\.(org|com|net)$/.test(s)) throw new Error(s + ' is not a public DNS name');
  return s;
}

const sleep = ms => new Promise(r => setTimeout(r, ms));
// o: { gapMs, lookup, resolver, port, allowNonPublic, ca } are for the library API and the command line
// (--ca trusts a private CA for the one GET); the flags that change the shape of a run are not passed by it.
async function look(input, o) {
  o = o || {}; const gap = o.gapMs == null ? MIN_GAP_MS : o.gapMs, port = o.port || PORT, to = o.timeout || 6000;
  const name = cleanName(input), log = o.log || (() => {}); let ops = 0, last = 0; const trail = [];
  const op = async what => { if (++ops > CEILING) throw new Error('internal limit: more than ' + CEILING + ' network operations'); const w = last + gap - Date.now(); if (w > 0) await sleep(w); last = Date.now(); trail.push(what); log(what); };
  const lookup = o.lookup || (n => dns.promises.lookup(n, { all: true, verbatim: true }));
  const res = o.resolver || dns.promises;
  const out = { name, started: new Date().toISOString(), checks: [], items: [], notes: [], dns: {}, address: null, web: null, pq: null };
  const add = c => { c.where = name; out.checks.push(c); };
  // 1. name -> address. Refused before any connection if any answer is not a public address.
  await op('DNS A/AAAA ' + name);
  let addrs; try { addrs = (await lookup(name)).map(x => x.address); } catch (e) { addrs = []; out.notes.push('the name did not resolve (' + (e.code || e.message) + ')'); }
  const bad = addrs.filter(a => !isPublicIp(a));
  if (bad.length && !o.allowNonPublic) { const err = new Error(name + ' resolves to ' + bad.join(', ') + ', which is not a public internet address. Public view refuses names that point at loopback, private, link-local or other non-public addresses. Nothing was sent to it.'); err.refused = true; throw err; }
  const pin = addrs.find(net.isIPv4) || addrs[0] || null; out.address = pin; out.addresses = addrs;
  if (addrs.length) add(R('dns-address', 'ok', name + ' resolves to ' + addrs.slice(0, 4).join(', ') + (addrs.length > 4 ? ' and ' + (addrs.length - 4) + ' more' : ''), 'system resolver A/AAAA lookup; all answers are public addresses; the first one (' + pin + ') is used for every connection in this run'));
  else add(R('dns-address', 'not-assessed', 'no address found for ' + name, 'the A/AAAA lookup returned nothing, so no TLS or HTTP checks were made'));
  // 2. DNS records, one query each.
  const q = async (id, what, fn) => { await op('DNS ' + what); try { const r = await fn(); out.dns[id] = r; return r; } catch (e) { out.dns[id] = null; out.dns[id + '_err'] = e.code || e.message; return null; } };
  const txt = r => (r || []).map(a => a.join('')), has = (r, re) => txt(r).filter(s => re.test(s));
  const mx = await q('mx', 'MX ' + name, () => res.resolveMx(name)), ns = await q('ns', 'NS ' + name, () => res.resolveNs(name)), caa = await q('caa', 'CAA ' + name, () => res.resolveCaa ? res.resolveCaa(name) : Promise.reject({ code: 'UNSUPPORTED' }));
  const t0 = await q('txt', 'TXT ' + name, () => res.resolveTxt(name)), dm = await q('dmarc', 'TXT _dmarc.' + name, () => res.resolveTxt('_dmarc.' + name)), ms = await q('mta_sts', 'TXT _mta-sts.' + name, () => res.resolveTxt('_mta-sts.' + name));
  const none = id => out.dns[id + '_err'] === 'ENODATA' || out.dns[id + '_err'] === 'ENOTFOUND', fail = id => out.dns[id + '_err'] && !none(id);
  if (ns) add(R('dns-ns', 'ok', ns.length + ' name server(s) published', 'NS: ' + ns.slice(0, 4).map(x => x.replace(/\.$/, '')).join(', '))); else if (fail('ns')) add(R('dns-ns', 'not-assessed', 'name servers not assessed', 'NS query failed: ' + out.dns.ns_err));
  if (mx && mx.length) add(R('mx', 'ok', mx.length + ' mail exchanger(s) published', 'MX: ' + mx.slice(0, 4).map(x => x.priority + ' ' + x.exchange).join(', ')));
  const mailDomain = !!(mx && mx.length);
  const spf = has(t0, /^v=spf1(\s|$)/i);
  if (spf.length > 1) add(R('spf', 'finding', 'more than one SPF record', 'TXT at ' + name + ' has ' + spf.length + ' records starting v=spf1; RFC 7208 section 4.5 says that is a permanent error'));
  else if (spf.length) add(R('spf', /\s[-~?]all\s*$/i.test(spf[0]) ? 'ok' : 'finding', /\s[-~?]all\s*$/i.test(spf[0]) ? 'SPF record present' : 'SPF record has no closing all mechanism', 'TXT at ' + name + ': ' + spf[0].slice(0, 160)));
  else if (fail('txt')) add(R('spf', 'not-assessed', 'SPF not assessed', 'TXT query failed: ' + out.dns.txt_err));
  else if (mailDomain) add(R('spf', 'finding', 'no SPF record although the domain publishes MX', 'TXT at ' + name + ' has no record starting v=spf1'));
  else add(R('spf', 'not-assessed', 'no SPF record; the domain publishes no MX', 'TXT at ' + name + ' has no record starting v=spf1. Without MX this may be intended, so it is not rated.'));
  const dmr = has(dm, /^v=DMARC1\s*;/i);
  if (dmr.length) { const p = /;\s*p\s*=\s*(none|quarantine|reject)/i.exec(dmr[0]); add(R('dmarc', p && /none/i.test(p[1]) ? 'finding' : 'ok', 'DMARC record present' + (p ? ', policy ' + p[1].toLowerCase() : ', no p= tag found'), 'TXT at _dmarc.' + name + ': ' + dmr[0].slice(0, 160) + (p && /none/i.test(p[1]) ? ' (p=none only monitors; it does not tell receivers to reject)' : ''))); }
  else if (fail('dmarc')) add(R('dmarc', 'not-assessed', 'DMARC not assessed', 'TXT query failed: ' + out.dns.dmarc_err));
  else if (mailDomain) add(R('dmarc', 'finding', 'no DMARC record although the domain publishes MX', 'no TXT record starting v=DMARC1 at _dmarc.' + name));
  else add(R('dmarc', 'not-assessed', 'no DMARC record; the domain publishes no MX', 'no TXT record starting v=DMARC1 at _dmarc.' + name + '. Not rated.'));
  const mts = has(ms, /^v=STSv1\s*;/i);
  if (mts.length) add(R('mta-sts', 'ok', 'MTA-STS record present', 'TXT at _mta-sts.' + name + ': ' + mts[0].slice(0, 120) + ' (the policy file itself was not fetched: that would be a second HTTPS request)'));
  else if (mailDomain) add(R('mta-sts', 'not-assessed', 'no MTA-STS record', 'no TXT record starting v=STSv1 at _mta-sts.' + name + '. This is optional and not rated.'));
  if (caa && caa.length) add(R('caa', 'ok', 'CAA record present', 'CAA: ' + caa.slice(0, 4).map(c => (c.issue ? 'issue ' + c.issue : c.issuewild ? 'issuewild ' + c.issuewild : c.iodef ? 'iodef ' + c.iodef : JSON.stringify(c))).join(', ')));
  else if (fail('caa')) add(R('caa', 'not-assessed', 'CAA not assessed', 'CAA query failed: ' + out.dns.caa_err));
  else add(R('caa', 'not-assessed', 'no CAA record at ' + name, 'CAA is optional and a record can sit at a parent name, which was not queried. Not rated.'));
  // 3. TLS. Every connection goes to the pinned address with the name as SNI.
  const hsx = (opt) => P.hs(pin, port, Object.assign({ servername: name }, opt), to);
  let def = null, supported = [];
  if (pin) {
    await op('TLS handshake, default offer (TLS 1.2 to 1.3, modern suites)'); def = await hsx({ minVersion: 'TLSv1.2', ciphers: undefined });
    if (def) supported.push(def.protocol);
    for (const v of ['TLSv1.2', 'TLSv1.1', 'TLSv1']) { await op('TLS handshake pinned to ' + (v === 'TLSv1' ? 'TLS 1.0' : v.replace('v', ' '))); const r = await hsx({ minVersion: v, maxVersion: v }); if (r) { if (!supported.includes(r.protocol)) supported.push(r.protocol); } }
    if (!def && !supported.length) add(R('tls', 'not-assessed', 'no TLS handshake completed on port ' + port, 'the default handshake and the pinned legacy handshakes all failed or got no answer; port ' + port + ' may be closed or not TLS'));
  }
  if (def) {
    out.items.push({ text: def.protocol === 'TLSv1' ? 'TLSv1.0' : def.protocol, type: 'protocol' }); if (def.cipher) out.items.push({ text: def.cipher.name, type: 'cipher suite' });
    supported.forEach(v => { const t = v === 'TLSv1' ? 'TLSv1.0' : v; if (!out.items.some(i => i.type === 'protocol' && i.text === t)) out.items.push({ text: t, type: 'protocol' }); });
    if (def.eph && def.eph.name) out.items.push({ text: def.eph.name, type: 'key exchange group' });
    (def.chain || []).forEach((der, i) => { try { certItems(certInfo(der), name + (i ? ' chain[' + i + ']' : '')).forEach(x => out.items.push(x)); } catch (e) { out.notes.push('could not read certificate ' + i); } });
    const can = { TLSv1: await hyg.clientCanSpeak('TLSv1'), 'TLSv1.1': await hyg.clientCanSpeak('TLSv1.1') };
    hyg.protocolChecks(supported, can).forEach(add);
    const cc = hyg.certChecks(name, def.cert, def.chain ? def.chain.length : 0, def.authError, {});
    cc.forEach(c => { if (c.id === 'chain-trust' && c.status === 'finding' && /Hostname\/IP|altnames|does not match/i.test(def.authError || '')) add(R('chain-trust', 'not-assessed', 'chain trust not reported separately', 'Node reported a hostname mismatch before any chain result; the hostname check above carries that finding')); else add(c); });
    // 4. One hybrid hello, the group offer a current browser makes. Not a byte-for-byte copy of any browser's hello.
    if (def.protocol === 'TLSv1.3') {
      await op('TLS 1.3 ClientHello offering X25519MLKEM768 and X25519 (the group offer Chrome makes)');
      const x = crypto25519(), pqs = Buffer.concat([pqprobe.mlkem768Ek(), crypto25519()]);
      const r = await pqprobe.ask(pin, port, pqprobe.clientHello(name, [{ group: 0x11ec, share: pqs }, { group: 0x001d, share: x }, { group: 0x0017 }, { group: 0x0018 }]), to);
      out.pq = { host: name, port, performed: true, mode: 'public-view', tests: [{ name: 'browser-like offer: X25519MLKEM768 + X25519', result: r }], accepted: r.outcome === 'server-hello' && r.group === 'X25519MLKEM768',
        verdict: r.outcome === 'server-hello' ? (r.group === 'X25519MLKEM768' ? 'HYBRID CHOSEN: offered X25519MLKEM768 and X25519 together (the offer a browser makes), the server chose X25519MLKEM768.' : 'CLASSICAL CHOSEN: offered X25519MLKEM768 and X25519 together (the offer a browser makes), the server chose ' + r.group + '. A browser would negotiate a classical group with this server today. Whether it would accept a post-quantum-only offer was not asked: public view never sends that.') : r.outcome === 'retry' ? 'The server answered with a HelloRetryRequest for ' + r.group + ' when offered the browser group set.' : 'No usable answer to the browser-like hello (' + r.outcome + (r.alert_name ? ' ' + r.alert_name : '') + ').' };
      if (out.pq.accepted) out.items.push({ text: 'X25519MLKEM768', type: 'key exchange group' });
    } else out.notes.push('the browser-like post-quantum hello was not sent: the default handshake negotiated ' + def.protocol + ', and hybrid key exchange exists only in TLS 1.3');
    // 5. One GET /.
    await op('HTTPS GET / (no redirect followed)');
    const g = await get(pin, port, name, to, o.ca);
    if (g.error) add(R('http', 'not-assessed', 'HTTP checks not assessed', g.certError ? 'GET / was refused: ' + C.note(g.error) : 'GET / got no response: ' + g.error));
    else {
      const line = 'GET https://' + name + '/ answered HTTP ' + g.status, h = g.headers, hv = h['strict-transport-security'];
      if (!hv) add(R('hsts', 'finding', 'no Strict-Transport-Security header', line + ' without a Strict-Transport-Security header'));
      else { const m = /max-age\s*=\s*"?(\d+)/i.exec(hv); add(R('hsts', 'ok', 'HSTS present' + (m ? ', max-age ' + m[1] + ' s' : ', no max-age found') + (/includeSubDomains/i.test(hv) ? ', includeSubDomains' : ''), line + '; header: ' + String(hv).slice(0, 120))); }
      if (g.status >= 300 && g.status < 400 && h.location) out.notes.push('GET / answered HTTP ' + g.status + ' with Location ' + String(h.location).slice(0, 120) + '. The redirect was not followed: public view makes one request.');
      const F = W.collector(); W.checkPage(F, { headers: h, url: 'https://' + name + '/', status: g.status, body: Buffer.alloc(0) }, true, 'https://' + name, true);
      out.web = { origin: 'https://' + name, tier: 'public-view', started: out.started, options: { robots_obeyed: null, delay_ms: gap, headers_only: true }, requests: 1, pages_fetched: 1, pages: [{ url: 'https://' + name + '/', status: g.status, content_type: String(h['content-type'] || '').split(';')[0] }],
        findings: F.list().filter(f => f.id !== 'hsts-missing'), skipped: { robots_disallowed: 0, left_in_queue_at_cap: 0, off_origin_links: 0 }, not_covered: NOT_COVERED_LOOK };
    }
  }
  out.operations = ops; out.operation_trail = trail; out.ceiling = CEILING; out.min_gap_ms = gap;
  out.requests_to_host = trail.filter(t => !t.startsWith('DNS')).length;
  return out;
}
const crypto25519 = () => require('crypto').generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32);
function get(ip, port, name, to, ca) {
  return new Promise(res => {
    let done = false; const end = r => { if (!done) { done = true; res(r); } };
    // This GET verifies the peer, and the certificate findings above are what say a chain does not validate.
    // Reading the home page's headers over an unverified connection would describe a page no browser would
    // load, so when the chain fails the request is refused and the HTTP checks are reported not assessed.
    // One GET /, no cookies, no body; a private CA is trusted with --ca FILE, not by switching this off.
    const opt = { host: ip, port, path: '/', method: 'GET', servername: name, rejectUnauthorized: true, headers: { Host: port === 443 ? name : name + ':' + port, 'User-Agent': UA, Accept: 'text/html,*/*;q=0.5', Connection: 'close' }, timeout: to };
    if (ca) opt.ca = ca;
    const rq = https.request(opt, r => { end({ status: r.statusCode, headers: r.headers }); r.destroy(); });
    rq.on('timeout', () => { rq.destroy(); end({ error: 'no HTTP response within ' + to + ' ms' }); }); rq.on('error', e => end({ error: e.code || e.message, certError: C.isCertError(e) })); rq.end();
  });
}
const NOT_COVERED_LOOK = [
  'Public view makes one GET of the home page and reads its headers and cookies. It does not read the page body, follow links, fetch robots.txt or a sitemap, or look at any second page.',
  'Only port 443 on the first public address. Other ports, other addresses of the name, subdomains and mail servers were not contacted.',
  'DNS records were read once each from the resolver in use. DKIM selectors are not guessed, the MTA-STS policy file is not fetched, DNSSEC is not checked.',
  'Which TLS versions are on comes from one handshake per version. Cipher suites and key exchange groups were not enumerated, TLS_FALLBACK_SCSV was not tested, and no post-quantum-only offer was sent.',
  'A result can differ by where the request comes from, the time of day, or a CDN or firewall answering for the real server.',
  'Pages behind a login, application flaws, passwords, people and processes, and anything that needs an active test request.',
  'Severity is pqcheck\'s own rating by rule, not CVSS.',
];
module.exports = { look, cleanName, isPublicIp, STATEMENT, CEILING, MIN_GAP_MS, NOT_COVERED_LOOK };
