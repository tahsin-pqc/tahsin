// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The dashboard on deep.html sends the name a visitor types to two outside functions, so the page, the CSP and
// the script must all name that same host, nothing may run before the button is pressed, the parts that are
// attacks must stay local, and every value (which comes from outside) must only ever be written as text.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), vm = require('vm');
const root = path.join(__dirname, '..');
const edge = require('../edge-page.js');
const deep = fs.readFileSync(path.join(root, 'deep.html'), 'utf8');

test('deep.html allows exactly the one function host, and privacy.html names it', () => {
  const csp = /Content-Security-Policy" content="([^"]*)"/.exec(deep)[1];
  assert.match(csp, new RegExp("connect-src 'self' " + edge.ORIGIN.replace(/[.]/g, '\\.') + '(;|$)'));
  assert.ok(!/connect-src[^;]*\*/.test(csp));
  assert.ok(fs.readFileSync(path.join(root, 'privacy.html'), 'utf8').includes('vercel-handshake-1.vercel.app'));
  for (const f of ['index.html', 'privacy.html', 'trust.html', 'faq.html']) {
    const c = /Content-Security-Policy" content="([^"]*)"/.exec(fs.readFileSync(path.join(root, f), 'utf8'))[1];
    assert.ok(!c.includes('vercel'), f + ' must not allow the function host');
  }
});

test('the page says in both languages what the edge does not do', () => {
  for (const needle of ['.git', '.env', 'فحص المنافذ', 'port scanning', 'ما يراه أي زائر', 'what any visitor sees']) {
    assert.ok(deep.includes(needle), 'deep.html lost: ' + needle);
  }
});

test('the dashboard writes only text, sends nothing before the press, and fills every panel', async () => {
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(edge.script));
  const mk = (id) => { let text = ''; return { id, value: '', disabled: false, children: [], className: '', style: {}, listeners: {}, attrs: {},
    get textContent() { return text; }, set textContent(v) { text = v; this.children = []; },
    addEventListener(t, f) { this.listeners[t] = f; }, appendChild(c) { this.children.push(c); return c; },
    insertBefore(c) { this.children.unshift(c); return c; }, setAttribute(k, v) { this.attrs[k] = v; },
    get firstChild() { return this.children[0]; } }; };
  const els = { edgehost: mk('edgehost'), edgego: mk('edgego'), edgeout: mk('edgeout') };
  const doc = { body: { dataset: { lang: 'en' } }, getElementById: (i) => els[i], createElement: () => mk('x') };
  const flat = (e) => [e.textContent, ...e.children.map(flat)].join('\n');
  const calls = [];
  const hs = { observation: 'external', host: 'www.example.com', port: 443, authorized: true, authorization_error: null,
    versions_tested: ['TLS 1.3', 'TLS 1.2'], versions_accepted: ['TLS 1.3', 'TLS 1.2'], versions_not_testable_here: ['TLS 1.1', 'TLS 1.0'],
    best: { version: 'TLS 1.3', protocol: 'TLSv1.3', cipher: { name: 'TLS_AES_256_GCM_SHA384' }, alpn: 'h2' },
    per_version: [{ version: 'TLS 1.3', tested: true, accepted: true, cipher: { name: 'TLS_AES_256_GCM_SHA384' } },
      { version: 'TLS 1.2', tested: true, accepted: true, cipher: { name: 'TLS_ECDHE_RSA_AES256' } },
      { version: 'TLS 1.1', tested: false, accepted: null, note: 'not asked' }, { version: 'TLS 1.0', tested: false, accepted: null, note: 'not asked' }],
    certificate_chain: [{ subject: { CN: '<img src=x onerror=alert(1)>' }, issuer: { CN: 'CA' }, valid_to: new Date(Date.now() + 86400000 * 400).toUTCString(), fingerprint256: 'AA:BB', subjectaltname: 'DNS:www.example.com' },
      { subject: { CN: 'CA' }, issuer: { CN: 'Root' }, valid_to: new Date(Date.now() + 86400000 * 10).toUTCString(), fingerprint256: 'CC:DD', subjectaltname: '' }] };
  const hd = { observation: 'external', host: 'www.example.com', final_status: 200, final_url: 'https://www.example.com/', redirect_count: 1, downgrades_to_http: false,
    redirects: [{ url: 'https://example.com/', scheme: 'https', status: 301 }, { url: 'https://www.example.com/', scheme: 'https', status: 200 }],
    headers: { 'strict-transport-security': 'max-age=31536000; includeSubDomains', 'content-security-policy': "default-src 'self'", 'x-frame-options': 'DENY' },
    hsts: { max_age: 31536000, include_subdomains: true, preload: false }, tls: { protocol: 'TLSv1.3', authorized: true },
    raw_headers: { 'strict-transport-security': 'max-age=31536000; includeSubDomains', server: 'cloudflare', 'set-cookie': ['SID=<redacted>; HttpOnly'] } };
  const hd2 = Object.assign({}, hd, { headers: {}, hsts: null, raw_headers: { server: 'cloudflare' } });
  const hd3 = Object.assign({}, hd, { headers: {}, hsts: null, raw_headers: { server: 'Imperva', 'x-iinfo': 'abc' }, likely_interstitial: true });
  let round = 0;
  const certRefused = { cert_refused: true, error: 'DEPTH_ZERO_SELF_SIGNED_CERT', note: 'the certificate chain did not validate' };
  const fetchStub = (u) => { calls.push(u); const isHeaders = u.indexOf('/api/headers') >= 0;
    const body = isHeaders ? (round === 0 ? hd : round === 1 ? hd2 : round === 2 ? hd3 : certRefused) : hs;
    // The headers function answers 502 when the chain does not validate: it reads no header rather than
    // report a response a browser would never have received.
    return Promise.resolve({ status: isHeaders && round === 3 ? 502 : 200, json: () => Promise.resolve(body) }); };
  vm.runInNewContext(edge.script, { document: doc, fetch: fetchStub, AbortController, setTimeout, clearTimeout, encodeURIComponent, JSON, String, Date, isNaN, Math });
  assert.equal(calls.length, 0, 'no request before the button is pressed');

  els.edgehost.value = '192.0.2.1'; els.edgego.listeners.click();
  assert.equal(calls.length, 0, 'an IP address is refused in the page before any request');

  els.edgehost.value = 'www.example.com'; els.edgego.listeners.click();
  assert.equal(calls.length, 2, 'one call to each function');
  assert.ok(calls[0].startsWith(edge.ENDPOINT + '?host=www.example.com'), calls[0]);
  assert.ok(calls[1].startsWith(edge.HEADERS_ENDPOINT + '?host=www.example.com'), calls[1]);
  await new Promise((r) => setTimeout(r, 30));
  const text = flat(els.edgeout);
  for (const needle of ['Summary', 'www.example.com', 'TLS', 'TLSv1.3', 'TLS_AES_256_GCM_SHA384', 'not testable here', 'Certificate chain', 'Fingerprint', 'expiring soon',
    'Security headers', 'HSTS', 'includeSubDomains', 'absent', 'Redirects', 'Hops', 'No downgrade to http', 'port scanning', 'external observation',
    'Every header that came back', 'SID=<redacted>', 'cloudflare']) {
    assert.ok(text.includes(needle), 'dashboard is missing: ' + needle);
  }
  assert.ok(text.includes('<img src=x onerror=alert(1)>'), 'the outside value is shown as text, not parsed');

  round = 1; els.edgego.listeners.click();
  await new Promise((r) => setTimeout(r, 30));
  const text2 = flat(els.edgeout);
  assert.ok(text2.includes('none of the four headers that matter most'), 'an empty security view says so plainly');
  assert.ok(text2.includes('cloudflare'), 'the raw reply proves the read worked');

  round = 2; els.edgego.listeners.click();
  await new Promise((r) => setTimeout(r, 30));
  const text3 = flat(els.edgeout);
  assert.ok(text3.includes('challenge page instead of the page itself'), 'a bot-protection interstitial is named as one');
  assert.ok(text3.includes('this scan says nothing about the site'), 'and the verdict refuses to judge the site');
  assert.ok(!text3.includes('none of the four headers that matter most'), 'absence is not a finding when a challenge answered');
  assert.ok(!text3.includes('An absent header is a finding'), 'the absent-is-a-finding note is suppressed too');

  // A refused certificate: the headers function read nothing, so the page must not report missing headers.
  round = 3; els.edgego.listeners.click();
  await new Promise((r) => setTimeout(r, 30));
  const text4 = flat(els.edgeout);
  assert.ok(!text4.includes('none of the four headers that matter most'), 'a refused certificate was reported as missing headers');
  assert.ok(!text4.includes('An absent header is a finding'), 'and the absent-is-a-finding note was printed for a refused read');
  assert.ok(/headers and redirects/.test(text4), 'the page says which part it could not read');
  assert.ok(text4.includes('TLS'), 'the TLS half is still shown');
});
