// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Misconfiguration checks for a host the operator declared. Each result cites the evidence that proves it: a handshake or a plain HTTPS response.
// Nothing here is a guess. When a check cannot be made, it says "not assessed" and why. No exploit code, no payloads, nothing beyond a handshake and one GET /.
const net = require('net'), tls = require('tls'), https = require('https'), crypto = require('crypto');
const u16 = n => Buffer.from([n >> 8, n & 255]), u24 = n => Buffer.from([n >> 16, (n >> 8) & 255, n & 255]);
const ext = (t, d) => Buffer.concat([u16(t), u16(d.length), d]);
const day = 86400000;
const R = (id, status, line, evidence) => ({ id, status, line, evidence });

// ---- TLS_FALLBACK_SCSV (RFC 7507) and the TLS 1.3 downgrade marker (RFC 8446 section 4.1.3) ----
function hello12(host) {
  const sni = net.isIP(host) ? null : Buffer.from(host), exts = [];
  if (sni) exts.push(ext(0, Buffer.concat([u16(sni.length + 3), Buffer.from([0]), u16(sni.length), sni])));
  exts.push(ext(10, Buffer.concat([u16(6), u16(29), u16(23), u16(24)])));
  exts.push(ext(11, Buffer.from([1, 0])));
  exts.push(ext(13, Buffer.concat([u16(14), ...[0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0601, 0x0603].map(u16)])));
  const e = Buffer.concat(exts), suites = Buffer.concat([0xc02f, 0xc02b, 0xc030, 0xc02c, 0xcca8, 0xcca9, 0x009c, 0x5600].map(u16)); // 0x5600 = TLS_FALLBACK_SCSV
  const body = Buffer.concat([u16(0x0303), crypto.randomBytes(32), Buffer.from([0]), u16(suites.length), suites, Buffer.from([1, 0]), u16(e.length), e]);
  const hs = Buffer.concat([Buffer.from([1]), u24(body.length), body]);
  return Buffer.concat([Buffer.from([22, 3, 1]), u16(hs.length), hs]);
}
function readReply(host, port, hello, timeout) {
  return new Promise(res => {
    const s = net.connect({ host, port }); let buf = Buffer.alloc(0), done = false;
    const end = r => { if (!done) { done = true; s.destroy(); res(r); } };
    const look = () => { if (buf.length < 5) return null; const len = buf.readUInt16BE(3); if (buf.length < 5 + len) return null;
      if (buf[0] === 21) return { kind: 'alert', desc: buf[6] };
      if (buf[0] === 22 && buf[5] === 2 && len >= 38) return { kind: 'server-hello', version: buf.readUInt16BE(9), random: buf.subarray(11, 43) };
      return { kind: 'other', type: buf[0] }; };
    s.setTimeout(timeout, () => end({ kind: 'no-answer' })); s.on('connect', () => s.write(hello)); s.on('error', () => end({ kind: 'no-answer' }));
    s.on('close', () => end(look() || { kind: 'closed' })); s.on('data', d => { buf = Buffer.concat([buf, d]); const r = look(); if (r) end(r); });
  });
}
async function downgrade(host, port, supported, to) {
  const out = [];
  if (!supported.includes('TLSv1.3')) { out.push(R('fallback-scsv', 'not-assessed', 'TLS_FALLBACK_SCSV not assessed', 'the server did not complete a TLS 1.3 handshake, and the check needs a server that supports a version above the one the client claims to fall back to')); return out; }
  const r = await readReply(host, port, hello12(host), to);
  const sent = 'sent a TLS 1.2 ClientHello with the fallback signalling value 0x5600; ';
  if (r.kind === 'alert' && r.desc === 86) out.push(R('fallback-scsv', 'ok', 'server enforces TLS_FALLBACK_SCSV', sent + 'it answered with alert inappropriate_fallback (86), as RFC 7507 requires of a server that supports TLS 1.3'));
  else if (r.kind === 'server-hello') {
    const marker = r.random.subarray(24).toString('hex') === '444f574e47524401';
    out.push(R('fallback-scsv', 'finding', 'server accepts a fallback TLS 1.2 connection although it supports TLS 1.3', sent + 'the server answered with a ServerHello (version 0x' + r.version.toString(16) + ') instead of alert inappropriate_fallback (RFC 7507)'));
    out.push(R('downgrade-marker', marker ? 'ok' : 'finding', marker ? 'server signals the TLS 1.3 downgrade marker' : 'ServerHello random lacks the TLS 1.3 downgrade marker', 'RFC 8446 section 4.1.3: a TLS 1.3 server that negotiates TLS 1.2 must end ServerRandom with 44 4F 57 4E 47 52 44 01; this one ended with ' + r.random.subarray(24).toString('hex')));
  } else out.push(R('fallback-scsv', 'not-assessed', 'TLS_FALLBACK_SCSV not assessed', 'the server answered ' + (r.kind === 'alert' ? 'with alert ' + r.desc + ' (not inappropriate_fallback), possibly because it shares none of the probe\'s TLS 1.2 cipher suites' : r.kind === 'closed' ? 'by closing the connection' : r.kind === 'no-answer' ? 'with nothing' : 'with an unexpected record')));
  return out;
}

// ---- certificate checks from the handshake's own certificate ----
function certChecks(host, cert, chainLen, authError, o) {
  const out = [], now = Date.now(), warn = o.warnDays != null ? o.warnDays : 7, maxChain = o.maxChain != null ? o.maxChain : 4;
  if (!cert) return [R('certificate', 'not-assessed', 'certificate not assessed', 'no certificate was read from a completed handshake')];
  const from = Date.parse(cert.valid_from), to = Date.parse(cert.valid_to), cite = 'handshake certificate: NotBefore ' + new Date(from).toISOString().slice(0, 10) + ', NotAfter ' + new Date(to).toISOString().slice(0, 10);
  if (to < now) out.push(R('cert-expired', 'finding', 'certificate EXPIRED ' + Math.floor((now - to) / day) + ' days ago', cite));
  else if (from > now) out.push(R('cert-not-yet-valid', 'finding', 'certificate is not valid until ' + new Date(from).toISOString().slice(0, 10), cite));
  else if (to - now <= warn * day) out.push(R('cert-expiring', 'finding', 'certificate expires in ' + Math.ceil((to - now) / day) + ' days (inside the ' + warn + '-day alert window; an editable default, --expiry-warn-days, not a standard. Certificates from automated issuers such as Let\'s Encrypt renew themselves, so a short remaining time is only a problem if renewal has stopped)', cite));
  else out.push(R('cert-validity', 'ok', 'certificate valid, expires in ' + Math.floor((to - now) / day) + ' days (issued for ' + Math.round((to - from) / day) + ' days; auto-renewing certificates are normally replaced before expiry; alert window ' + warn + ' days, editable with --expiry-warn-days)', cite));
  if (net.isIP(host)) out.push(R('hostname', 'not-assessed', 'hostname match not assessed', 'the target was given as an IP address, so there is no name to match against the certificate'));
  else { const err = tls.checkServerIdentity(host, cert), san = cert.subjectaltname || '(no subjectAltName)'; out.push(err ? R('hostname', 'finding', 'certificate does not cover ' + host, 'Node checkServerIdentity: ' + err.reason + '; subjectAltName: ' + san) : R('hostname', 'ok', 'certificate covers ' + host, 'subjectAltName: ' + san)); }
  out.push(authError ? R('chain-trust', 'finding', 'certificate chain does not validate against Node\'s built-in trust store', 'OpenSSL verification error: ' + authError + ' (a private CA also shows up here)') : R('chain-trust', 'ok', 'certificate chain validates against Node\'s built-in trust store', 'OpenSSL verification of the presented chain reported no error'));
  out.push(chainLen > maxChain ? R('chain-length', 'finding', 'server presents ' + chainLen + ' certificates (more than ' + maxChain + ')', 'chain returned by the handshake; the limit is an editable default (--max-chain), not a standard') : R('chain-length', 'ok', 'server presents ' + chainLen + ' certificate(s)', 'chain returned by the handshake; flag limit ' + maxChain + ' is an editable default (--max-chain), not a standard'));
  return out;
}

// ---- HSTS from a plain HTTPS GET / ----
function hsts(host, port, to) {
  return new Promise(res => {
    let done = false; const end = r => { if (!done) { done = true; res(r); } };
    const hostHdr = port === 443 ? host : host + ':' + port;
    const opt = { host, port, path: '/', method: 'GET', rejectUnauthorized: false, minVersion: 'TLSv1', ciphers: 'ALL:@SECLEVEL=0', headers: { Host: hostHdr, 'User-Agent': 'pqcheck (declared-host check)', Accept: '*/*', Connection: 'close' }, timeout: to };
    if (!net.isIP(host)) opt.servername = host;
    const rq = https.request(opt, r => {
      const h = r.headers['strict-transport-security'], line = 'GET https://' + hostHdr + '/ answered HTTP ' + r.statusCode; r.destroy();
      if (!h) return end(R('hsts', 'finding', 'no Strict-Transport-Security header', line + ' without a Strict-Transport-Security header'));
      const m = /max-age\s*=\s*"?(\d+)/i.exec(h); end(R('hsts', 'ok', 'HSTS present' + (m ? ', max-age ' + m[1] + ' s' : ', no max-age found') + (/includeSubDomains/i.test(h) ? ', includeSubDomains' : ''), line + '; header: ' + String(h).slice(0, 120)));
    });
    rq.on('timeout', () => { rq.destroy(); end(R('hsts', 'not-assessed', 'HSTS not assessed', 'no HTTP response within ' + to + ' ms')); });
    rq.on('error', e => end(R('hsts', 'not-assessed', 'HSTS not assessed', 'no HTTP response on this port (' + (e.code || e.message) + '); it may not be a web port')));
    rq.end();
  });
}
// Can THIS client complete a handshake at the given old version? Asked of a throwaway server on loopback, so "refused" from a real host means something.
// A public throwaway key and certificate, used only so a loopback server can start. They protect nothing and never leave this process.
const LOOP_CERT = `-----BEGIN CERTIFICATE-----
MIIDJTCCAg2gAwIBAgIUcT+2AjfhiFZjUS9e2t3Cgrjr5J8wDQYJKoZIhvcNAQEL
BQAwFDESMBAGA1UEAwwJbG9jYWxob3N0MB4XDTI2MTIwMzEzNDYyM1oXDTI3MDEw
MjEzNDYyM1owFDESMBAGA1UEAwwJbG9jYWxob3N0MIIBIjANBgkqhkiG9w0BAQEF
AAOCAQ8AMIIBCgKCAQEAlF9QkHuwG3RkQc6SjXo/v9Eof5q0+bAFHz0WxYLRNKn8
A8PnZrudXFYYUGxukXt6MjhPV83sy9N0rsa2vE3KvXk/o8BXR9/Mec/J/bi6qtWv
/FaqPKqe1XJEJEmEb2tZDqjeeTHlI3T4+B6mhf+wnunkV7Yip2W/NjjYAUCEvHLY
Tz/+3M8zRdKoPPSaaIA0nGoeaO+4te6b6IikabiHBVCrvDDuVNVLgNlu1SFj1JIm
1U/GY1IcZ8tRM/9zdI4XkL7g6S8e2aw5jg5s/Zva5to894B/qUNudq+0Z23tXaHa
eF1GrhhxVI0zma0vjbgh881GEbD+lIlXJ3u/pg0V2wIDAQABo28wbTAdBgNVHQ4E
FgQUAvF+kyzCafuZSjDR1mVeHt88kNcwHwYDVR0jBBgwFoAUAvF+kyzCafuZSjDR
1mVeHt88kNcwDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgglsb2NhbGhvc3SH
BH8AAAEwDQYJKoZIhvcNAQELBQADggEBACf5yQKfbInDN9Dyk/S61USoTDi/S2lo
grCnXJfOV+5ectt0yd9wy/UZZgfb1VP7JcMI3nAdkdFxTTSCKUn2Y17Dq07wJjXm
jdrFeRNc0z+OO8+0Mjk1E63M9UfssmU3YMqN1KMn0IYgtKpkGoJyAshmdKr+GCmN
IizqilY7L36txj4WkBGfN5ZPRdRaFLDFibIQyt+HYXs3lxz5jkJURjvLKNr1+YUi
GCUlrBYymUpID1+p5nMRybrqBB9o8Qu/gD6CzJ+F8ZxEwNGOQfzS1TTR+8gXP7Np
s0ED378w4D2DYb/joQBXw+uRZL9KKAtemD89FwIrdU1p6wrIhCaYMjM=
-----END CERTIFICATE-----
`, LOOP_KEY = `-----BEGIN PRIVATE KEY-----
MIIEuwIBADANBgkqhkiG9w0BAQEFAASCBKUwggShAgEAAoIBAQCUX1CQe7AbdGRB
zpKNej+/0Sh/mrT5sAUfPRbFgtE0qfwDw+dmu51cVhhQbG6Re3oyOE9XzezL03Su
xra8Tcq9eT+jwFdH38x5z8n9uLqq1a/8Vqo8qp7VckQkSYRva1kOqN55MeUjdPj4
HqaF/7Ce6eRXtiKnZb82ONgBQIS8cthPP/7czzNF0qg89JpogDScah5o77i17pvo
iKRpuIcFUKu8MO5U1UuA2W7VIWPUkibVT8ZjUhxny1Ez/3N0jheQvuDpLx7ZrDmO
Dmz9m9rm2jz3gH+pQ252r7Rnbe1dodp4XUauGHFUjTOZrS+NuCHzzUYRsP6UiVcn
e7+mDRXbAgMBAAECgf9ZF8ZzbZlDxq5tDnMOZL2Nm6cZakx6hZs4bfZMv/mmtDLK
uq1jgu+zyY0laGjDgVN7YqoJOh4E8TuffnpYe7MzvcWHR5Q924iJY7xmyOm/x8me
A4jD5QWXtBPFC7WIwFCPGWYL7oZ+fOl0951cEh7uMS7d7hzEhGJ3yRwkh+CB8ftu
yqkaWPb/f+H8mIYiXvV+x1zFP9a3deagdObt7fyM0mojJ2kpFGS+ZdeVYPj4KO/6
VyybiGRGu9QizeFSdLsUKHRAOTX/tK6MqqJ4+2+IGtsQs67y+mC/JUNZdFn5dwMS
u4wKw5raM/5kvueenjxEvlFZo8wRDKJ6zfd18ZkCgYEAtdJIDVKBnukRdxFaDYCc
RmQGW/SJo9BolwPDVRAzi6Ra4X9riniFi1Vu6T2/Vv8VC2Cx6Ref6NJWhnZ5FPJT
bLlAWerrLRzB3Mvpo5P7mtUUhTwR8hq9PwMvcv2kde5GU1gahBUK3H6QeqCZB6Af
6gV9rqxENKQ4uUqy76mpaKkCgYEA0OeOmBCgjHpT2R176KvtlRHgP+u/ReVNerW7
FbcPEVbqvxxGd2nhp9qIK4JKdPxPpo9DCPVmtQ7o6dvVuT6X1qNQTj7rATA9g3gC
zZ8vWElPBLO/1Uj1Z1QZFKRzpPrniBSQ7Gvw10FxpTKwepY39m5kcxC/iHYq/w0u
NccQCOMCgYBQCLAOrTLBcHZvowOwzdv8YCssbwfnQ+XGE7H3z5ng7gfTGvOLkGG4
Y3Le2H9RHBd3Wqj1oaCSK4RKy/ugbMqsIR9idTXwNahgOKIvjwRBs2nE/BwqJfsH
sa9BPsUV5DywkyeY3GpbhJq0X9z8rk9eA+y+5rVfNqqBZZA+TsBzgQKBgBBRNesc
yV2PpIL98ZK/8yPErK5xfJQ6D+44ya8tiEjDcDyTOdHT/GM/B4nWeHhgyNvqrsLB
YE9eJcU2faAliniicwBZm8ORAA0Hz7g96dXMjBaC78X6F+kFQZxCKCJH0tPnP1ao
K7y0iOrtZal9mEtwXfo64asIB926KtTagp8fAoGBAJGZRe1D7RGjc9Xi9Tffa4O0
yzwgQN3LUyf+ift7GjhCq19HWQ1lwl3Zu6q5QZlrQMhD/FruHjCOA1Sts7TaPUW1
EeXdzzQdAoAAWxLAY2ENn8LJ228AtIRqq88RNDc7pfZ+AmXRZsHUD5sK9VCRgCTX
iQ8g76oHaH4Dsexa5U08
-----END PRIVATE KEY-----
`;
const canCache = {};
function clientCanSpeak(v) {
  if (canCache[v] !== undefined) return Promise.resolve(canCache[v]);
  return new Promise(res => {
    let done = false; const fin = ok => { if (!done) { done = true; canCache[v] = ok; try { srv.close(); } catch (e) {} res(ok); } };
    let srv; try {
      srv = tls.createServer({ key: LOOP_KEY, cert: LOOP_CERT, minVersion: v, maxVersion: v, ciphers: 'ALL:@SECLEVEL=0' }, s => { s.on('error', () => {}); s.end(); });
      srv.on('error', () => fin(false));
      srv.listen(0, '127.0.0.1', () => { const c = tls.connect({ host: '127.0.0.1', port: srv.address().port, rejectUnauthorized: false, minVersion: v, maxVersion: v, ciphers: 'ALL:@SECLEVEL=0' }, () => { c.destroy(); fin(true); }); c.on('error', () => fin(false)); });
    } catch (e) { fin(false); }
    setTimeout(() => fin(false), 3000);
  });
}
function protocolChecks(supported, can) {
  const out = [], nm = v => v === 'TLSv1' ? 'TLS 1.0' : 'TLS 1.1';
  ['TLSv1', 'TLSv1.1'].forEach(v => { const on = supported.includes(v);
    if (on) out.push(R('legacy-' + v, 'finding', nm(v) + ' is still enabled', 'a ' + v + ' handshake completed'));
    else if (can && can[v]) out.push(R('legacy-' + v, 'ok', nm(v) + ' is off', 'a ' + v + ' handshake was refused or unanswered, and this client completed a ' + v + ' handshake against a throwaway loopback server, so the refusal is the server\'s'));
    else out.push(R('legacy-' + v, 'not-assessed', nm(v) + ' not assessed', 'the server did not complete a ' + v + ' handshake, but this Node build cannot speak ' + v + ' even to a loopback server, so that proves nothing about the server. Test it with testssl.sh or sslyze, or an older OpenSSL.')); });
  if (!supported.includes('TLSv1.3')) out.push(R('tls13', 'finding', 'TLS 1.3 is not offered', 'a TLS 1.3 handshake did not complete'));
  return out;
}
module.exports = { LOOP_CERT, LOOP_KEY, clientCanSpeak, downgrade, certChecks, hsts, protocolChecks, hello12 };
