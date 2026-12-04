// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
const test = require('node:test'), assert = require('node:assert');
const { M, read, run, fs, path } = require('./helpers');
const P = M.parsers;
const fx = n => fs.readFileSync(path.join(__dirname, 'fixtures', n), 'utf8');

test('nmap ssl-enum-ciphers XML: protocols and ciphers are read (synthetic fixture)', () => {
  const r = P.parseSource(fx('nmap-SYNTHETIC-ssl-enum-ciphers.xml'));
  assert.equal(r.mode, 'nmap-xml'); assert.deepEqual(r.errors, []);
  const t = r.items.map(i => i.text);
  assert.ok(t.includes('TLSv1.2') && t.includes('TLSv1.0'));
  assert.ok(t.includes('TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256') && t.includes('TLS_RSA_WITH_3DES_EDE_CBC_SHA'));
  assert.ok(r.items.every(i => i.where === '192.0.2.10:443'));
});
test('nmap XML flows through the analyzer: TLS 1.0 and 3DES are flagged, not hidden', () => {
  const a = run(fx('nmap-SYNTHETIC-ssl-enum-ciphers.xml'));
  const byText = Object.fromEntries(a.items.map(i => [i.text, i]));
  assert.equal(byText['TLSv1.0'].status, 'weak');
  assert.equal(byText['TLS_RSA_WITH_3DES_EDE_CBC_SHA'].status, 'weak');
  assert.ok(byText['TLSv1.2'], 'TLS 1.2 is listed');
});
test('real nmap XML without TLS scripts gives a warning, no invented assets (Ullaakut/nmap testdata)', () => {
  const r = P.parseSource(fx('nmap-ullaakut-scan_base.xml'));
  assert.equal(r.mode, 'nmap-xml'); assert.deepEqual(r.errors, []); assert.equal(r.items.length, 0);
  assert.ok(r.warnings.includes('no-assets'));
});
test('XXE and entity payloads are refused', () => {
  const x = '<?xml version="1.0"?><!DOCTYPE nmaprun [<!ENTITY x SYSTEM "file:///etc/passwd">]><nmaprun>&x;</nmaprun>';
  const r = P.parseSource(x); assert.deepEqual(r.errors, ['xml-doctype']); assert.equal(r.items.length, 0);
  assert.deepEqual(P.parseSource('<?xml version="1.0"?><!DOCTYPE foo><nmaprun/>').errors, ['xml-doctype']);
  assert.deepEqual(P.parseSource('<nmaprun><![CDATA[x]]></nmaprun>').errors, ['xml-doctype']);
});
test('the bare nmap DOCTYPE line is accepted', () => {
  const r = P.parseSource('<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n<nmaprun></nmaprun>');
  assert.deepEqual(r.errors, []); assert.equal(r.mode, 'nmap-xml');
});
test('non-nmap and broken XML give error codes, never throw', () => {
  assert.deepEqual(P.parseSource('<html><body>x</body></html>').errors, ['not-nmap']);
  assert.deepEqual(P.parseSource('<nmaprun><host>').errors, ['bad-xml']);
  assert.deepEqual(P.parseSource('<nmaprun></host></nmaprun>').errors, ['bad-xml']);
  assert.deepEqual(P.parseSource('<a>'.repeat(100)).errors, ['bad-xml']);
});
test('TLS port with no script output warns that the scripts are needed', () => {
  const x = '<nmaprun><host><address addr="10.0.0.1"/><ports><port portid="443"><state state="open"/><service name="https" tunnel="ssl"/></port></ports></host></nmaprun>';
  const r = P.parseSource(x); assert.ok(r.warnings.includes('nmap-no-tls-script'));
});
test('ssl-cert script gives certificate algorithm and key size; closed ports are ignored', () => {
  const x = '<nmaprun><host><address addr="10.0.0.2"/><ports>' +
    '<port portid="443"><state state="open"/><service name="https" tunnel="ssl"/><script id="ssl-cert" output="x"><table key="pubkey"><elem key="type">rsa</elem><elem key="bits">1024</elem></table><elem key="sig_algo">sha1WithRSAEncryption</elem></script></port>' +
    '<port portid="8443"><state state="closed"/><script id="ssl-cert" output="x"><elem key="sig_algo">md5WithRSAEncryption</elem></script></port></ports></host></nmaprun>';
  const r = P.parseSource(x), t = r.items.map(i => i.text);
  assert.deepEqual(t, ['sha1WithRSAEncryption', 'rsaEncryption 1024']);
  assert.ok(r.items.every(i => i.where === '10.0.0.2:443'));
});
test('entities are decoded only for the five predefined ones, and script text cannot inject HTML', () => {
  const x = '<nmaprun><host><address addr="10.0.0.3"/><ports><port portid="443"><state state="open"/><script id="ssl-enum-ciphers"><table key="TLSv1.2"><table key="ciphers"><table><elem key="name">&lt;img src=x onerror=alert(1)&gt;</elem></table></table></table></script></port></ports></host></nmaprun>';
  const r = P.parseSource(x); assert.ok(!r.items.some(i => /[<>]/.test(i.text)));
});
test('checkFile accepts .xml', () => { assert.equal(P.checkFile({ name: 'scan.xml', size: 100, type: 'text/xml' }), ''); });

test('real nmap 7.95 ssl-enum-ciphers + ssl-cert output (local OpenSSL s_server scan)', () => {
  const r = P.parseSource(fx('nmap-7.95-real-ssl-enum-ciphers-localhost.xml'));
  assert.equal(r.mode, 'nmap-xml'); assert.deepEqual(r.errors, []); assert.deepEqual(r.warnings, []);
  const t = r.items.map(i => i.text);
  assert.ok(t.includes('TLSv1.2') && t.includes('TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384') && t.includes('sha256WithRSAEncryption') && t.includes('rsaEncryption 2048'));
  assert.equal(r.items.filter(i => i.type === 'cipher suite').length, 20);
  assert.ok(r.items.every(i => i.where === '127.0.0.1:44433'));
});
