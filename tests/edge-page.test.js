'use strict';
// The handshake panel on deep.html sends the name a visitor types to one outside host, so the page, the CSP
// and the script must all name that same host, nothing may run before the button is pressed, and the answer
// (which comes from outside) must only ever be written as text.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), vm = require('vm');
const root = path.join(__dirname, '..');
const edge = require('../edge-page.js');
const deep = fs.readFileSync(path.join(root, 'deep.html'), 'utf8');

test('deep.html allows exactly the one handshake host, with no wildcard, and privacy.html names it', () => {
  const csp = /Content-Security-Policy" content="([^"]*)"/.exec(deep)[1];
  assert.match(csp, new RegExp("connect-src 'self' " + edge.ORIGIN.replace(/[.]/g, '\\.') + '(;|$)'));
  assert.ok(!/connect-src[^;]*\*/.test(csp));
  assert.ok(fs.readFileSync(path.join(root, 'privacy.html'), 'utf8').includes('vercel-handshake-1.vercel.app'));
  for (const f of ['index.html', 'privacy.html', 'trust.html', 'faq.html']) {
    const c = /Content-Security-Policy" content="([^"]*)"/.exec(fs.readFileSync(path.join(root, f), 'utf8'))[1];
    assert.ok(!c.includes('vercel'), f + ' must not allow the handshake host');
  }
});

test('the script writes only text, never markup, and does nothing until the button is pressed', async () => {
  assert.ok(!/innerHTML|outerHTML|insertAdjacentHTML|document\.write/.test(edge.script));
  const calls = [];
  const mk = (id) => { let text = ''; return { id, value: '', disabled: false, children: [], className: '', style: {}, listeners: {}, attrs: {},
    get textContent() { return text; }, set textContent(v) { text = v; this.children = []; },
    addEventListener(t, f) { this.listeners[t] = f; }, appendChild(c) { this.children.push(c); return c; }, setAttribute(k, v) { this.attrs[k] = v; } }; };
  const els = { edgehost: mk('edgehost'), edgego: mk('edgego'), edgeout: mk('edgeout') };
  const doc = { body: { dataset: { lang: 'en' } }, getElementById: (i) => els[i], createElement: () => mk('x') };
  const flat = (e) => [e.textContent, ...e.children.map(flat)].join('\n');
  let answer = { s: 200, j: { host: 'www.example.com', port: 443, versions_tested: ['TLS 1.3', 'TLS 1.2'], versions_accepted: ['TLS 1.3'], versions_not_testable_here: ['TLS 1.1', 'TLS 1.0'],
    best: { version: 'TLS 1.3', protocol: 'TLSv1.3', cipher: { name: 'TLS_AES_256_GCM_SHA384' }, alpn: 'h2' },
    certificate_chain: [{ subject: { CN: '<img src=x onerror=alert(1)>' }, issuer: { CN: 'CA' }, valid_to: 'Jan 1 2030' }], authorized: true } };
  const fetchStub = (u, o) => { calls.push([u, o]); return Promise.resolve({ status: answer.s, json: () => Promise.resolve(answer.j) }); };
  vm.runInNewContext(edge.script, { document: doc, fetch: fetchStub, AbortController, setTimeout, clearTimeout, encodeURIComponent, JSON, String });
  assert.equal(calls.length, 0, 'no request before the button is pressed');

  els.edgehost.value = '192.0.2.1'; els.edgego.listeners.click();
  assert.equal(calls.length, 0, 'an IP address is refused in the page before any request');
  els.edgehost.value = 'www.example.com'; els.edgego.listeners.click();
  assert.equal(calls.length, 1);
  assert.equal(calls[0][0], edge.ENDPOINT + '?host=www.example.com');
  assert.equal(calls[0][1].credentials, 'omit'); assert.equal(calls[0][1].referrerPolicy, 'no-referrer');
  await new Promise((r) => setTimeout(r, 20));
  const text = flat(els.edgeout);
  assert.match(text, /external observation/); assert.match(text, /Not testable there/);
  assert.match(text, /TLS 1\.1, TLS 1\.0/); assert.ok(text.includes('<img src=x onerror=alert(1)>'), 'shown as text, not parsed');

  answer = { s: 429, j: { error: 'x' } }; els.edgego.listeners.click(); await new Promise((r) => setTimeout(r, 20));
  assert.match(flat(els.edgeout), /Too many requests/);
});
