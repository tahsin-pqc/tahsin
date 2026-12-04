// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Does this endpoint accept a post-quantum / hybrid key exchange? Asked with real ClientHello messages, not read from a config.
// We send a TLS 1.3 ClientHello and read what the server answers: ServerHello (which group it chose), HelloRetryRequest, or an alert.
// We never finish the handshake and never send application data. The ML-KEM key in the key share is well-formed
// (right length, every coefficient below q) but nobody holds its private half, so no session could be established.
const net = require('net'), crypto = require('crypto');
const { serverHello } = require('./pcap'), T = require('./tlsnames');
const ALERTS = { 40: 'handshake_failure', 47: 'illegal_parameter', 50: 'decode_error', 70: 'protocol_version', 71: 'insufficient_security', 80: 'internal_error', 109: 'missing_extension', 112: 'unrecognized_name', 120: 'no_application_protocol', 116: 'certificate_required' };
const u16 = n => Buffer.from([n >> 8, n & 255]), u24 = n => Buffer.from([n >> 16, (n >> 8) & 255, n & 255]);
const ext = (t, d) => Buffer.concat([u16(t), u16(d.length), d]);
function mlkem768Ek() { // 3 polynomials of 256 12-bit coefficients (< 3329), packed two per 3 bytes, then a 32-byte seed. 1184 bytes.
  const b = Buffer.alloc(1184); let o = 0;
  for (let i = 0; i < 3 * 128; i++) { const a = crypto.randomInt(0, 3329), c = crypto.randomInt(0, 3329); b[o++] = a & 255; b[o++] = (a >> 8) | ((c & 15) << 4); b[o++] = c >> 4; }
  crypto.randomFillSync(b, 1152, 32); return b;
}
function x25519Pub() { return crypto.generateKeyPairSync('x25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32); }
function clientHello(host, offers) { // offers: [{ group, share }]
  const sni = net.isIP(host) ? null : Buffer.from(host);
  const exts = [];
  if (sni) exts.push(ext(0, Buffer.concat([u16(sni.length + 3), Buffer.from([0]), u16(sni.length), sni])));
  exts.push(ext(43, Buffer.from([2, 3, 4])));
  exts.push(ext(10, Buffer.concat([u16(offers.length * 2), ...offers.map(o => u16(o.group))])));
  exts.push(ext(13, Buffer.concat([u16(14), ...[0x0403, 0x0804, 0x0805, 0x0806, 0x0401, 0x0503, 0x0603].map(u16)])));
  const ks = Buffer.concat(offers.filter(o => o.share).map(o => Buffer.concat([u16(o.group), u16(o.share.length), o.share])));
  exts.push(ext(51, Buffer.concat([u16(ks.length), ks])));
  const e = Buffer.concat(exts), suites = Buffer.concat([0x1301, 0x1302, 0x1303].map(u16));
  const body = Buffer.concat([u16(0x0303), crypto.randomBytes(32), Buffer.from([32]), crypto.randomBytes(32), u16(suites.length), suites, Buffer.from([1, 0]), u16(e.length), e]);
  const hs = Buffer.concat([Buffer.from([1]), u24(body.length), body]);
  return Buffer.concat([Buffer.from([22, 3, 1]), u16(hs.length), hs]);
}
function ask(host, port, hello, timeout) {
  return new Promise(res => {
    const s = net.connect({ host, port }); let buf = Buffer.alloc(0), done = false;
    const end = r => { if (!done) { done = true; s.destroy(); res(r); } };
    s.setTimeout(timeout, () => end({ outcome: 'no-answer', detail: 'no reply within ' + timeout + ' ms' }));
    s.on('connect', () => s.write(hello)); s.on('error', e => end({ outcome: 'no-answer', detail: e.code || e.message }));
    s.on('close', () => end(buf.length ? parse(buf) : { outcome: 'closed', detail: 'the server closed the connection without any TLS reply' }));
    s.on('data', d => { buf = Buffer.concat([buf, d]); const r = parse(buf); if (r.outcome !== 'partial') end(r); });
  });
}
function parse(b) {
  if (b.length < 5) return { outcome: 'partial' };
  const ct = b[0], len = b.readUInt16BE(3); if (b.length < 5 + len) return { outcome: 'partial' };
  const body = b.subarray(5, 5 + len);
  if (ct === 21) return { outcome: 'alert', alert: body[1], alert_name: ALERTS[body[1]] || ('alert ' + body[1]) };
  if (ct === 22 && body[0] === 2) {
    const l = body.readUIntBE(1, 3); let s; try { s = serverHello(body.subarray(4, 4 + l)); } catch (e) { return { outcome: 'malformed' }; }
    const g = s.group == null ? null : (T.group(s.group) || T.hex4(s.group));
    return s.hrr ? { outcome: 'retry', group: g, version: T.ver(s.ver), detail: 'HelloRetryRequest: the server asked for group ' + g } : { outcome: 'server-hello', group: g, version: T.ver(s.ver), suite: T.cipher(s.suite) };
  }
  return { outcome: 'not-tls', detail: 'the reply is not a TLS record' };
}
async function probe(host, port, timeout) {
  timeout = timeout || 5000; const x = x25519Pub(), pq = Buffer.concat([mlkem768Ek(), x25519Pub()]);
  const control = await ask(host, port, clientHello(host, [{ group: 0x001d, share: x }]), timeout);
  const r = { host, port, performed: true, control, tests: [] };
  if (control.outcome !== 'server-hello' || control.version !== 'TLSv1.3') {
    r.verdict = 'NOT ACCEPTED: this endpoint did not complete a TLS 1.3 negotiation with a plain X25519 offer (' + (control.outcome === 'server-hello' ? 'it chose ' + control.version : control.outcome + (control.alert_name ? ' ' + control.alert_name : '')) + '). Post-quantum key exchange in TLS exists only in TLS 1.3, so it cannot be in use here.';
    r.accepted = false; return r;
  }
  const only = await ask(host, port, clientHello(host, [{ group: 0x11ec, share: pq }]), timeout);
  const both = await ask(host, port, clientHello(host, [{ group: 0x11ec, share: pq }, { group: 0x001d, share: x }]), timeout);
  r.tests.push({ name: 'offer only X25519MLKEM768', result: only }, { name: 'offer X25519MLKEM768 and X25519 together', result: both });
  const accepts = only.outcome === 'server-hello' && only.group === 'X25519MLKEM768';
  r.accepted = accepts; r.preferred_when_both = both.group || null;
  r.verdict = accepts ? 'ACCEPTED: when offered only X25519MLKEM768 the server answered with a ServerHello selecting X25519MLKEM768. Offered both, it chose ' + (both.group || both.outcome) + '.'
    : 'NOT ACCEPTED: offered only X25519MLKEM768 the server answered ' + (only.outcome === 'alert' ? 'with alert ' + only.alert_name : only.outcome === 'retry' ? 'with a HelloRetryRequest for ' + only.group + ' (it falls back to a classical group)' : only.outcome) + '. Offered both, it chose ' + (both.group || both.outcome) + (both.group && both.group !== 'X25519MLKEM768' ? ': it silently falls back to a classical group.' : '.');
  return r;
}
module.exports = { probe, parse, clientHello, mlkem768Ek, ask };
