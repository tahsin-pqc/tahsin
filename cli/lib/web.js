// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Passive, read-only web checks for ONE declared origin. GET only. Never POSTs, never submits a form, never runs page JavaScript, sends no payloads.
// Every finding carries the URL and the evidence that proves it (a response header, a Set-Cookie line, or text found in the HTML).
const http = require('http'), https = require('https'), net = require('net'), { URL } = require('url');
const C = require('./certfail');
const UA = 'pqcheck-web (passive check of a host its owner declared; see pqcheck.1)';
const MAX_BODY = 1 << 20;
const REF = {
  hsts: 'RFC 6797 https://www.rfc-editor.org/rfc/rfc6797', csp: 'W3C Content Security Policy Level 3 https://www.w3.org/TR/CSP3/', xcto: 'Fetch Standard, nosniff https://fetch.spec.whatwg.org/#x-content-type-options-header',
  xfo: 'RFC 7034 https://www.rfc-editor.org/rfc/rfc7034', cookie: 'RFC 6265bis https://httpwg.org/http-extensions/draft-ietf-httpbis-rfc6265bis.html', mixed: 'W3C Mixed Content https://www.w3.org/TR/mixed-content/',
  sri: 'W3C Subresource Integrity https://www.w3.org/TR/SRI/', referrer: 'W3C Referrer Policy https://www.w3.org/TR/referrer-policy/', permissions: 'W3C Permissions Policy https://www.w3.org/TR/permissions-policy/',
  owaspHeaders: 'OWASP Secure Headers Project https://owasp.org/www-project-secure-headers/', forms: 'OWASP Cheat Sheet: Cross-Site Request Forgery Prevention https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html',
  robots: 'RFC 9309 https://www.rfc-editor.org/rfc/rfc9309', jsvuln: 'short own table (cli/lib/jslibs.js); each advisory page fetched and checked 2026-12-03',
};
// pqcheck's own rating, not CVSS. Each rule says why in its reference.
const RULES = {
  'hsts-missing': ['medium', 'No Strict-Transport-Security header', REF.hsts], 'csp-missing': ['medium', 'No Content-Security-Policy header', REF.csp],
  'csp-unsafe-inline': ['medium', 'CSP allows inline script (unsafe-inline without nonce or hash)', REF.csp], 'csp-unsafe-eval': ['medium', 'CSP allows unsafe-eval', REF.csp],
  'csp-wildcard': ['medium', 'CSP script source is a wildcard, https: or data:', REF.csp], 'csp-no-object-src': ['low', 'CSP sets neither object-src nor a default-src fallback', REF.csp],
  'xcto-missing': ['low', 'No X-Content-Type-Options: nosniff', REF.xcto], 'clickjacking': ['medium', 'No X-Frame-Options and no CSP frame-ancestors', REF.xfo],
  'referrer-policy-missing': ['low', 'No Referrer-Policy header', REF.referrer], 'permissions-policy-missing': ['info', 'No Permissions-Policy header', REF.permissions],
  'server-version': ['low', 'Server or X-Powered-By header reveals a version', REF.owaspHeaders],
  'cookie-no-secure': ['medium', 'Cookie set without Secure on an HTTPS site', REF.cookie], 'cookie-no-httponly': ['medium', 'Session-like cookie without HttpOnly', REF.cookie], 'cookie-no-httponly-other': ['low', 'Cookie without HttpOnly', REF.cookie],
  'cookie-no-samesite': ['low', 'Cookie without SameSite', REF.cookie], 'cookie-prefix-bad': ['low', 'Cookie with __Host- or __Secure- prefix breaks the prefix rules', REF.cookie],
  'mixed-active': ['high', 'HTTPS page loads active content (script, iframe, stylesheet) over HTTP', REF.mixed], 'mixed-passive': ['low', 'HTTPS page loads passive content (image, media) over HTTP', REF.mixed],
  'sri-missing': ['low', 'Third-party script or stylesheet without Subresource Integrity', REF.sri], 'inline-handlers': ['low', 'Inline event handler attributes in the HTML (block a strict CSP)', REF.csp],
  'form-password-http': ['high', 'Password field on a page not served over HTTPS', REF.forms], 'form-action-http': ['medium', 'Form posts to an http:// URL', REF.forms],
  'form-no-token': ['low', 'POST form with no token-like hidden field (heuristic, not proof of CSRF)', REF.forms], 'password-autocomplete': ['info', 'Password field with no autocomplete hint', REF.owaspHeaders],
  'exposed-path': ['high', 'Sensitive file reachable and its content matches the expected signature', 'pqcheck path table, one plain GET each'],
  'js-vuln': ['high', 'JavaScript library version with a known published advisory', REF.jsvuln],
  'robots-sensitive': ['info', 'robots.txt lists paths that name sensitive areas (a hint for readers, not a vulnerability)', REF.robots],
};
function req(u, o) {
  o = o || {};
  return new Promise(res => {
    let done = false; const end = r => { if (!done) { done = true; res(r); } };
    let url; try { url = new URL(u); } catch (e) { return end({ error: 'bad url' }); }
    const lib = url.protocol === 'https:' ? https : http;
    // Verification stays on for every page this scan reads. The scan reports what a visitor gets, and a
    // browser refuses a host whose chain does not validate, so a page read over an unverified connection
    // would not be what a visitor sees and its headers, cookies and file checks would not be evidence.
    // A host behind a private CA is scanned by naming that CA (--ca FILE), never by switching this off.
    const opt = { method: 'GET', headers: { 'User-Agent': UA, Accept: o.accept || 'text/html,*/*;q=0.5', Connection: 'close' }, timeout: o.timeout || 6000, rejectUnauthorized: true };
    if (o.ca) opt.ca = o.ca;
    if (url.protocol === 'https:') { opt.minVersion = 'TLSv1'; opt.ciphers = 'ALL:@SECLEVEL=0'; }
    const rq = lib.request(url, opt, r => {
      const chunks = []; let n = 0, truncated = false; const limit = o.maxBody || MAX_BODY;
      r.on('data', c => { n += c.length; if (n <= limit) chunks.push(c); else if (!truncated) { truncated = true; r.destroy(); } });
      const fin = () => end({ url: u, status: r.statusCode, headers: r.headers, rawHeaders: r.rawHeaders, body: Buffer.concat(chunks), truncated });
      r.on('end', fin); r.on('close', fin); r.on('error', fin);
    });
    rq.on('timeout', () => { rq.destroy(); end({ error: 'timeout' }); }); rq.on('error', e => end({ error: e.code || e.message, certError: C.isCertError(e) })); rq.end();
  });
}
const sleep = ms => new Promise(r => setTimeout(r, ms));
function parseRobots(text) {
  const rules = { disallow: [], allow: [], crawlDelay: null, sitemaps: [] }; let on = false, seen = false;
  String(text).split(/\r?\n/).forEach(l => { const m = /^\s*([A-Za-z-]+)\s*:\s*(.*?)\s*(#.*)?$/.exec(l); if (!m) return; const k = m[1].toLowerCase(), v = m[2];
    if (k === 'user-agent') { on = v === '*' || /pqcheck/i.test(v); if (on) seen = true; }
    else if (k === 'sitemap') rules.sitemaps.push(v);
    else if (on) { if (k === 'disallow' && v) rules.disallow.push(v); if (k === 'allow' && v) rules.allow.push(v); if (k === 'crawl-delay' && isFinite(+v)) rules.crawlDelay = +v; } });
  return rules;
}
function robotsAllows(rules, p) { // longest matching rule wins; Allow wins ties (RFC 9309 2.2.2)
  let best = null; const test = (rule, allow) => { const rx = new RegExp('^' + rule.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\\\$$/, '$')); if (rx.test(p) && (!best || rule.length > best.len || (rule.length === best.len && allow))) best = { len: rule.length, allow }; };
  rules.disallow.forEach(r => test(r, false)); rules.allow.forEach(r => test(r, true)); return !best || best.allow;
}
const attr = (tag, n) => { const m = new RegExp('\\s' + n + '\\s*=\\s*("([^"]*)"|\'([^\']*)\'|([^\\s>]+))', 'i').exec(tag); return m ? (m[2] != null ? m[2] : m[3] != null ? m[3] : m[4]) : null; };
function parseHtml(html, base) {
  const out = { links: [], scripts: [], styles: [], media: [], frames: [], forms: [], inlineScripts: 0, handlers: 0 };
  const abs = u => { try { return new URL(u.trim(), base).href; } catch (e) { return null; } };
  (html.match(/<a\s[^>]*>/gi) || []).forEach(t => { const h = attr(t, 'href'); if (h && !/^(mailto:|tel:|javascript:|#)/i.test(h.trim())) { const a = abs(h); if (a) out.links.push(a); } });
  (html.match(/<script\b[^>]*>/gi) || []).forEach(t => { const s = attr(t, 'src'); if (s) { const a = abs(s); if (a) out.scripts.push({ url: a, integrity: attr(t, 'integrity') != null, crossorigin: attr(t, 'crossorigin') != null }); } else out.inlineScripts++; });
  (html.match(/<link\b[^>]*>/gi) || []).forEach(t => { if (/stylesheet/i.test(attr(t, 'rel') || '')) { const h = attr(t, 'href'); const a = h && abs(h); if (a) out.styles.push({ url: a, integrity: attr(t, 'integrity') != null }); } });
  (html.match(/<(img|audio|video|source|embed)\b[^>]*>/gi) || []).forEach(t => { const s = attr(t, 'src'); const a = s && abs(s); if (a) out.media.push(a); });
  (html.match(/<(iframe|object)\b[^>]*>/gi) || []).forEach(t => { const s = attr(t, 'src') || attr(t, 'data'); const a = s && abs(s); if (a) out.frames.push(a); });
  const fr = /<form\b[^>]*>([\s\S]*?)<\/form>/gi; let m;
  while ((m = fr.exec(html))) { const tag = /<form\b[^>]*>/i.exec(m[0])[0], inner = m[1], inputs = inner.match(/<input\b[^>]*>/gi) || [];
    out.forms.push({ method: (attr(tag, 'method') || 'get').toLowerCase(), action: abs(attr(tag, 'action') || '') || base, password: inputs.filter(t => /type\s*=\s*["']?password/i.test(t)).map(t => ({ autocomplete: attr(t, 'autocomplete') })), hiddenNames: inputs.filter(t => /type\s*=\s*["']?hidden/i.test(t)).map(t => (attr(t, 'name') || '').toLowerCase()) }); }
  out.handlers = (html.match(/\s on[a-z]{3,}\s*=\s*["']/gi) || []).length;
  return out;
}
function parseCsp(h) { const d = {}; String(h).split(';').forEach(p => { const t = p.trim().split(/\s+/); if (t[0]) d[t[0].toLowerCase()] = t.slice(1); }); return d; }
function parseCookie(line) {
  const parts = line.split(';').map(s => s.trim()), nv = parts.shift(), eq = nv.indexOf('='), c = { name: eq < 0 ? nv : nv.slice(0, eq), flags: {} };
  parts.forEach(p => { const k = p.split('=')[0].toLowerCase(); c.flags[k] = p.includes('=') ? p.slice(p.indexOf('=') + 1) : true; }); return c;
}
const SESSIONISH = /(sess|sid|auth|token|jwt|login|remember|csrf|xsrf)/i;
const PATHS = [ // [path, name, test(body buffer, contentType) -> bool]. Match on content, never on status alone: many sites answer 200 to anything.
  ['/.git/HEAD', 'git repository metadata', b => /^ref: refs\//.test(b.toString('latin1', 0, 64))],
  ['/.git/config', 'git config', b => /^\s*\[core\]/m.test(b.toString('latin1', 0, 400))],
  ['/.env', 'environment file', (b, ct) => !/html/i.test(ct) && /^[A-Z][A-Z0-9_]{2,}=.+$/m.test(b.toString('latin1', 0, 2000))],
  ['/.DS_Store', 'macOS directory listing', b => b.length > 8 && b.toString('hex', 0, 8) === '0000000142756431'],
  ['/.svn/wc.db', 'Subversion database', b => b.toString('latin1', 0, 15) === 'SQLite format 3'],
  ['/.htpasswd', 'htpasswd file', b => /^[\w.@-]+:(\$apr1\$|\$2[aby]\$|\{SHA\}|[A-Za-z0-9./]{13})/m.test(b.toString('latin1', 0, 400))],
  ['/backup.zip', 'zip archive', b => b.toString('hex', 0, 4) === '504b0304'], ['/site.zip', 'zip archive', b => b.toString('hex', 0, 4) === '504b0304'], ['/www.zip', 'zip archive', b => b.toString('hex', 0, 4) === '504b0304'],
  ['/backup.sql', 'SQL dump', b => /(^-- (MySQL|PostgreSQL) dump|CREATE TABLE|INSERT INTO)/m.test(b.toString('latin1', 0, 2000))], ['/db.sql', 'SQL dump', b => /(^-- (MySQL|PostgreSQL) dump|CREATE TABLE|INSERT INTO)/m.test(b.toString('latin1', 0, 2000))], ['/dump.sql', 'SQL dump', b => /(^-- (MySQL|PostgreSQL) dump|CREATE TABLE|INSERT INTO)/m.test(b.toString('latin1', 0, 2000))],
  ['/wp-config.php.bak', 'WordPress config backup', b => /DB_PASSWORD/.test(b.toString('latin1', 0, 4000))], ['/wp-config.php~', 'WordPress config backup', b => /DB_PASSWORD/.test(b.toString('latin1', 0, 4000))],
  ['/phpinfo.php', 'phpinfo page', b => /phpinfo\(\)|PHP Version/.test(b.toString('latin1', 0, 4000))],
  ['/server-status', 'Apache server-status', b => /Apache Server Status/.test(b.toString('latin1', 0, 4000))],
  ['/composer.lock', 'composer lock file', (b, ct) => /"packages"\s*:/.test(b.toString('latin1', 0, 2000)) && !/html/i.test(ct)],
  ['/id_rsa', 'private key', b => /BEGIN (OPENSSH|RSA|EC|DSA) PRIVATE KEY/.test(b.toString('latin1', 0, 200))],
];
const SENSITIVE_DIR = /(admin|backup|private|secret|internal|staging|\.git|\.env|config|dump|db|test|dev|old)\b/i;

// Findings are grouped by rule: one finding per rule, listing up to 5 URLs with the evidence for each, plus the total count.
function collector() {
  const by = new Map();
  return { add(id, url, evidence, sev) { const r = RULES[id]; let f = by.get(id); if (!f) { f = { id, severity: sev || r[0], title: r[1], reference: r[2], count: 0, instances: [] }; by.set(id, f); } f.count++; if (f.instances.length < 5) f.instances.push({ url, evidence }); }, list: () => [...by.values()].sort((a, b) => ['high', 'medium', 'low', 'info'].indexOf(a.severity) - ['high', 'medium', 'low', 'info'].indexOf(b.severity) || a.id.localeCompare(b.id)) };
}
function checkPage(F, p, isHttps, origin, headersOnly) {
  const h = p.headers, u = p.url, html = /html/i.test(h['content-type'] || '');
  if (isHttps && !h['strict-transport-security']) F.add('hsts-missing', u, 'HTTP ' + p.status + ' without Strict-Transport-Security');
  const set = [].concat(h['set-cookie'] || []);
  set.forEach(line => { const c = parseCookie(line), shown = c.name + ' (Set-Cookie on ' + u.replace(origin, '') + ')';
    if (isHttps && !c.flags.secure) F.add('cookie-no-secure', u, shown + ': no Secure attribute');
    if (!c.flags.httponly) F.add(SESSIONISH.test(c.name) ? 'cookie-no-httponly' : 'cookie-no-httponly-other', u, shown + ': no HttpOnly attribute');
    if (!c.flags.samesite) F.add('cookie-no-samesite', u, shown + ': no SameSite attribute');
    if (/^__Host-/.test(c.name) && (!c.flags.secure || c.flags.domain || c.flags.path !== '/')) F.add('cookie-prefix-bad', u, c.name + ': __Host- needs Secure, Path=/ and no Domain');
    if (/^__Secure-/.test(c.name) && !c.flags.secure) F.add('cookie-prefix-bad', u, c.name + ': __Secure- needs Secure'); });
  const sv = [h.server, h['x-powered-by']].filter(Boolean).join(' / '); if (/\d+\.\d+/.test(sv)) F.add('server-version', u, 'headers: ' + sv.slice(0, 100));
  if (!html) return null;
  const csp = h['content-security-policy'], cd = csp ? parseCsp(csp) : null;
  if (!csp) F.add('csp-missing', u, 'HTTP ' + p.status + ' HTML page without Content-Security-Policy');
  else { const sc = cd['script-src'] || cd['default-src'] || [];
    if (sc.includes("'unsafe-inline'") && !sc.some(x => /^'(nonce-|sha(256|384|512)-)/.test(x))) F.add('csp-unsafe-inline', u, 'Content-Security-Policy: ' + csp.slice(0, 160));
    if (sc.includes("'unsafe-eval'")) F.add('csp-unsafe-eval', u, 'Content-Security-Policy: ' + csp.slice(0, 160));
    if (sc.some(x => x === '*' || x === 'https:' || x === 'http:' || x === 'data:')) F.add('csp-wildcard', u, 'script source list: ' + sc.join(' ').slice(0, 120));
    if (!cd['object-src'] && !cd['default-src']) F.add('csp-no-object-src', u, 'Content-Security-Policy has neither object-src nor default-src'); }
  if (!/nosniff/i.test(h['x-content-type-options'] || '')) F.add('xcto-missing', u, 'no X-Content-Type-Options: nosniff');
  if (!h['x-frame-options'] && !(cd && cd['frame-ancestors'])) F.add('clickjacking', u, 'neither X-Frame-Options nor CSP frame-ancestors in the response');
  if (!h['referrer-policy']) F.add('referrer-policy-missing', u, 'no Referrer-Policy header');
  if (!h['permissions-policy']) F.add('permissions-policy-missing', u, 'no Permissions-Policy header');
  if (headersOnly) return null;
  const body = p.body.toString('utf8'), x = parseHtml(body, u), self = new URL(origin).origin;
  if (isHttps) {
    x.scripts.filter(s => s.url.startsWith('http://')).forEach(s => F.add('mixed-active', u, '<script src="' + s.url + '">')); x.styles.filter(s => s.url.startsWith('http://')).forEach(s => F.add('mixed-active', u, '<link rel=stylesheet href="' + s.url + '">'));
    x.frames.filter(s => s.startsWith('http://')).forEach(s => F.add('mixed-active', u, 'iframe/object ' + s)); x.media.filter(s => s.startsWith('http://')).forEach(s => F.add('mixed-passive', u, 'media ' + s));
  }
  x.scripts.concat(x.styles).forEach(s => { let o2; try { o2 = new URL(s.url).origin; } catch (e) { return; } if (o2 !== self && !s.integrity) F.add('sri-missing', u, s.url.slice(0, 140) + ' has no integrity attribute'); });
  if (x.handlers) F.add('inline-handlers', u, x.handlers + ' inline on* attribute(s)');
  x.forms.forEach(f => { const pageHttps = u.startsWith('https:');
    if (f.password.length && !pageHttps) F.add('form-password-http', u, 'password field on ' + u.slice(0, 100));
    if (f.action.startsWith('http://') && pageHttps) F.add('form-action-http', u, 'form action ' + f.action.slice(0, 100));
    if (f.method === 'post' && !f.hiddenNames.some(n => /(csrf|xsrf|token|nonce|authenticity)/.test(n))) F.add('form-no-token', u, 'POST form to ' + f.action.replace(self, '').slice(0, 80) + ' with hidden fields: ' + (f.hiddenNames.join(',') || 'none'));
    f.password.forEach(pw => { if (!pw.autocomplete) F.add('password-autocomplete', u, 'password input without an autocomplete attribute'); }); });
  return x;
}
// opts: { maxPages, delayMs, ignoreRobots, timeout, paths: true }
async function scan(origin, opts) {
  opts = Object.assign({ maxPages: 50, delayMs: 500, ignoreRobots: false, timeout: 6000, paths: true, onPage: null }, opts || {});
  const base = new URL(origin), self = base.origin, isHttps = base.protocol === 'https:', F = collector(), notes = [], pages = [], skipped = { robots: [], offOrigin: 0, errors: [], nonHtml: 0, over_cap: 0 };
  let requests = 0; const get = async (u, o) => { if (requests++) await sleep(rules && rules.crawlDelay && !opts.ignoreRobots ? Math.max(opts.delayMs, rules.crawlDelay * 1000) : opts.delayMs); return req(u, Object.assign({ timeout: opts.timeout, ca: opts.ca }, o)); };
  let rules = null;
  const rb = await get(self + '/robots.txt', { accept: 'text/plain' }); let robotsInfo = { status: rb.status || rb.error, honoured: !opts.ignoreRobots };
  if (rb.status === 200 && /text|octet/i.test(rb.headers['content-type'] || 'text/plain') && !/<html/i.test(rb.body.toString('utf8', 0, 200))) { rules = parseRobots(rb.body.toString('utf8')); robotsInfo.disallow = rules.disallow.length; robotsInfo.crawl_delay = rules.crawlDelay; robotsInfo.sitemaps = rules.sitemaps.length;
    rules.disallow.filter(d => SENSITIVE_DIR.test(d)).slice(0, 5).forEach(d => F.add('robots-sensitive', self + '/robots.txt', 'Disallow: ' + d)); }
  else rules = { disallow: [], allow: [], crawlDelay: null, sitemaps: [] };
  if (opts.ignoreRobots) notes.push('robots.txt was NOT obeyed: the operator passed --ignore-robots');
  const allowed = u => opts.ignoreRobots || robotsAllows(rules, new URL(u).pathname + new URL(u).search);
  const queue = [self + '/'], seen = new Set(queue), libs = new Set();
  const sm = await get(self + '/sitemap.xml', { accept: 'application/xml,text/xml,*/*', maxBody: 2 << 20 }); let smCount = null;
  if (sm.status === 200 && /<urlset|<sitemapindex/i.test(sm.body.toString('utf8', 0, 1000))) { const locs = [...sm.body.toString('utf8').matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map(m => m[1]); smCount = locs.length; locs.forEach(l => { try { if (new URL(l).origin === self && !seen.has(l) && !/\.xml$/i.test(l)) { seen.add(l); queue.push(l); } } catch (e) {} }); }
  robotsInfo.sitemap_urls = smCount;
  while (queue.length) {
    const u = queue.shift();
    if (pages.length >= opts.maxPages) { skipped.over_cap = queue.length + 1; break; }
    if (!allowed(u)) { skipped.robots.push(u); continue; }
    const p = await get(u); if (p.error) {
      if (p.certError) {
        // Nothing on this host can be read without trusting a certificate a browser would refuse. Stop
        // rather than report headers, cookies or file hits that came from an unverified connection.
        skipped.errors.push(u + ' (certificate: ' + p.error + ')');
        notes.push(C.note(p.error));
        break;
      }
      skipped.errors.push(u + ' (' + p.error + ')'); continue;
    }
    pages.push({ url: u, status: p.status, content_type: (p.headers['content-type'] || '').split(';')[0] }); if (opts.onPage) opts.onPage(pages.length, u);
    if ([301, 302, 303, 307, 308].includes(p.status) && p.headers.location) { try { const t = new URL(p.headers.location, u); if (t.origin === self) { if (!seen.has(t.href)) { seen.add(t.href); queue.unshift(t.href); } } else skipped.offOrigin++; } catch (e) {} }
    const x = checkPage(F, p, isHttps, self); if (!x) { if (!/html/i.test(p.headers['content-type'] || '')) skipped.nonHtml++; continue; }
    x.scripts.forEach(s => libs.add(s.url));
    x.links.forEach(l => { let t; try { t = new URL(l); } catch (e) { return; } t.hash = ''; if (t.origin !== self) { skipped.offOrigin++; return; } if (/\.(png|jpe?g|gif|svg|ico|css|js|pdf|zip|woff2?|ttf|mp4|webp)(\?|$)/i.test(t.pathname)) return; if (!seen.has(t.href)) { seen.add(t.href); queue.push(t.href); } });
  }
  const pathHits = [];
  if (opts.paths) for (const [p0, name, test] of PATHS) {
    if (!allowed(self + p0)) { skipped.robots.push(self + p0); continue; }
    const r = await get(self + p0, { accept: '*/*', maxBody: 8192 }); if (r.error || r.status !== 200) continue;
    let ok = false; try { ok = test(r.body, r.headers['content-type'] || ''); } catch (e) {}
    if (ok) { const ev = 'GET ' + p0 + ' answered HTTP 200 and the first bytes match the signature for: ' + name + ' (' + r.body.length + ' bytes read; content not stored)'; F.add('exposed-path', self + p0, ev); pathHits.push(p0); }
  }
  const J = require('./jslibs');
  for (const u of libs) { const hit = J.match(u); if (!hit) continue;
    F.add('js-vuln', u, hit.name + ' ' + hit.version + ' at ' + u.slice(0, 120) + ': ' + hit.hits.map(h => h.id + ' (' + h.what + '), ' + h.url).join('; ') + '. Advisories fetched and checked 2026-12-03.'); }
  // DNS email-authentication checks on the host's name (once each; no DNSSEC), and optional well-known-port connects.
  const D = require('./dnschecks'), host = base.hostname; let dnsChecks = [], portChecks = [];
  if (net.isIP(host)) dnsChecks = [{ id: 'dns-email', status: 'not-assessed', line: 'DNS email checks not assessed', evidence: 'the target is an IP address, so there is no domain to query' }];
  else { const fr = await D.fetch(host, opts.resolver); dnsChecks = D.checks(host, fr, { dkim: true, deep: true }); }
  if (opts.ports && opts.ports.length) {
    const risky = { 23: 'telnet', 1433: 'SQL Server', 1521: 'Oracle DB', 3306: 'MySQL', 3389: 'RDP', 5432: 'PostgreSQL', 5900: 'VNC', 6379: 'Redis', 9200: 'Elasticsearch', 27017: 'MongoDB' }, open = [];
    for (const p of opts.ports) { await sleep(opts.delayMs); if (await new Promise(res => { const s = net.connect({ host, port: p }); const end = ok => { s.destroy(); res(ok); }; s.setTimeout(opts.timeout || 2500, () => end(false)); s.on('connect', () => end(true)); s.on('error', () => end(false)); })) open.push(p); }
    portChecks = [{ id: 'ports-open', status: 'ok', line: open.length + ' of ' + opts.ports.length + ' well-known ports answered a TCP connect' + (open.length ? ': ' + open.join(', ') : ''), evidence: 'one TCP connect per port, ' + opts.delayMs + ' ms apart, on ' + host + ' (a connect only; nothing was read or sent)' }];
    const bad = open.filter(p => risky[p]); if (bad.length) portChecks.push({ id: 'ports-risky', status: 'finding', line: 'remote-admin or database port(s) reachable from here: ' + bad.map(p => p + ' (' + risky[p] + ')').join(', '), evidence: 'a TCP connect to each of these ports on ' + host + ' succeeded; reachability is the finding, not proof of a weakness in the service' });
  }
  return { origin: self, dns_checks: dnsChecks, port_checks: portChecks, started: new Date().toISOString(), options: { max_pages: opts.maxPages, delay_ms: opts.delayMs, robots_obeyed: !opts.ignoreRobots }, requests, pages_fetched: pages.length, pages, robots: robotsInfo, skipped: { robots_disallowed: skipped.robots.length, robots_examples: skipped.robots.slice(0, 5), off_origin_links: skipped.offOrigin, errors: skipped.errors.slice(0, 10), not_html: skipped.nonHtml, left_in_queue_at_cap: skipped.over_cap }, script_urls: [...libs].slice(0, 100), findings: F.list(), notes, path_checks: { tried: PATHS.length, matched: pathHits } };
}
const NOT_COVERED = [
  'Anything that needs JavaScript to run. Pages rendered in the browser show only their shell, and links created by script are not followed.',
  'Pages behind a login. Nothing is authenticated, so only what an anonymous visitor gets from GET requests was seen.',
  'Flaws in application code: injection, cross-site scripting, broken access control, business logic. Finding them needs active test requests, which this tool does not send.',
  'Weak or reused passwords, phishing, social engineering, and the people and processes around the site.',
  'Internal systems, other hosts and subdomains of the domain, and third-party services the site uses.',
  'Unknown vulnerabilities. A clean report means these checks found nothing, not that the site is secure.',
  'Pages past the page cap, pages disallowed by robots.txt (unless the operator overrode it), and pages that were only reachable by submitting a form.',
  'Form protection is judged from the HTML alone. "No token-like field" is a heuristic; the server may protect the form some other way.',
  'Severity is pqcheck\'s own rating by rule, not CVSS, and says nothing about how much a given site is exposed.',
  'DNS records are the resolver\'s view, read once, without DNSSEC validation. DKIM was tried only at a short list of common selectors: absence proves nothing.',
  'JavaScript library versions are read from script URLs only and matched against a short table of advisories (cli/lib/jslibs.js). A library with no match is not shown safe.',
  'The port check, when asked for, makes one TCP connect per well-known port. A port that did not answer may be closed or filtered; no banner was read and no service was identified.',
];
module.exports = { scan, req, sleep, parseRobots, robotsAllows, parseHtml, parseCsp, parseCookie, checkPage, collector, RULES, PATHS, NOT_COVERED };
