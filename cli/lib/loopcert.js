// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// A throwaway TLS identity for the loopback probe, made in memory for this process and never
// written anywhere. It protects nothing: it exists only so a server on 127.0.0.1 can start and
// this client can complete a handshake at a given protocol version. The client pins the exact
// certificate generated here, so it verifies the peer it is talking to and refuses any other
// certificate. No key material is stored in this file or in the build.
const crypto = require('crypto');

// ---- the little of DER an X.509 v3 certificate needs ----
const len = n => {
  if (n < 128) return Buffer.from([n]);
  const b = []; let v = n;
  while (v > 0) { b.unshift(v & 255); v = Math.floor(v / 256); }
  return Buffer.from([0x80 | b.length, ...b]);
};
const tlv = (tag, body) => Buffer.concat([Buffer.from([tag]), len(body.length), body]);
const seq = (...i) => tlv(0x30, Buffer.concat(i));
const set = (...i) => tlv(0x31, Buffer.concat(i));
const oid = s => {
  const p = s.split('.').map(Number), b = [40 * p[0] + p[1]];
  for (const x of p.slice(2)) {
    const t = []; let v = x;
    do { t.unshift(v & 127); v = Math.floor(v / 128); } while (v > 0);
    for (let i = 0; i < t.length - 1; i++) t[i] |= 0x80;
    b.push(...t);
  }
  return tlv(0x06, Buffer.from(b));
};
const utf8 = s => tlv(0x0c, Buffer.from(s, 'utf8'));
const integer = n => {
  const b = []; let v = n;
  do { b.unshift(v & 255); v = Math.floor(v / 256); } while (v > 0);
  if (b[0] & 0x80) b.unshift(0);
  return tlv(0x02, Buffer.from(b));
};
const utc = d => {
  const p = n => String(n).padStart(2, '0');
  return tlv(0x17, Buffer.from(p(d.getUTCFullYear() % 100) + p(d.getUTCMonth() + 1) + p(d.getUTCDate())
    + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z', 'ascii'));
};
const bool = v => tlv(0x01, Buffer.from([v ? 0xff : 0]));
const octet = b => tlv(0x04, b);
const bitstr = (b, unused = 0) => tlv(0x03, Buffer.concat([Buffer.from([unused]), b]));
const ctx = (n, body) => tlv(0xa0 + n, body);
const ext = (id, critical, inner) => seq(oid(id), ...(critical ? [bool(true)] : []), octet(inner));

// A self-signed server certificate for CN=localhost with SAN DNS:localhost and IP:127.0.0.1,
// valid from an hour ago to a day from now. CA:FALSE: it signs nothing, it is only a leaf.
function make() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const name = seq(set(seq(oid('2.5.4.3'), utf8('localhost'))));
  // A DER INTEGER is minimal: a leading 0x00 is only legal when the next byte has its high bit set.
// Masking the first byte to 0x7f could leave 0x00 followed by a byte below 0x80, which OpenSSL rejects
// (about 1 pair in 256), so a zeroed first byte becomes 1 instead.
const serial = Buffer.from([...crypto.randomBytes(8)].map((b, i) => (i === 0 ? (b & 0x7f) || 1 : b)));
  const sigAlg = seq(oid('1.2.840.113549.1.1.11'), Buffer.from([0x05, 0x00]));
  const exts = [
    ext('2.5.29.19', true, seq(bool(false))),                        // basicConstraints: CA:FALSE
    ext('2.5.29.15', true, bitstr(Buffer.from([0xa0]), 5)),          // digitalSignature + keyEncipherment
    ext('2.5.29.37', false, seq(oid('1.3.6.1.5.5.7.3.1'))),          // extKeyUsage: serverAuth
    ext('2.5.29.17', false, seq(tlv(0x82, Buffer.from('localhost')), tlv(0x87, Buffer.from([127, 0, 0, 1])))),
  ];
  const tbs = seq(
    ctx(0, integer(2)),                                              // version: v3
    tlv(0x02, serial), sigAlg, name,
    seq(utc(new Date(Date.now() - 3600 * 1000)), utc(new Date(Date.now() + 24 * 3600 * 1000))),
    name, publicKey.export({ type: 'spki', format: 'der' }),
    ctx(3, seq(...exts)));
  const der = seq(tbs, sigAlg, bitstr(crypto.sign('sha256', tbs, privateKey)));
  const x509 = new crypto.X509Certificate(der);
  return {
    key: privateKey.export({ type: 'pkcs8', format: 'pem' }),
    cert: x509.toString(),
    der,
    fingerprint: x509.fingerprint256,
  };
}

let cached = null;
// One pair per process, made on first use and reused after that. A second process gets a different
// key: nothing is shared between runs and nothing is read from disk.
function loopKeyPair() {
  if (!cached) cached = make();
  return cached;
}

// newPair() makes a fresh identity that is not the cached one: a test that needs a second peer uses it.
module.exports = { loopKeyPair, newPair: make };
