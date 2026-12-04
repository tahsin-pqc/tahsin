// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Just enough DER to read the signature algorithm and public key of a certificate. No network, no eval.
const OID = { '1.2.840.113549.1.1.1': 'rsaEncryption', '1.2.840.113549.1.1.4': 'md5WithRSAEncryption', '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'RSASSA-PSS', '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption', '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption', '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.10045.2.1': 'id-ecPublicKey', '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448', '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
  '1.2.840.10040.4.1': 'DSA', '1.2.840.10040.4.3': 'dsa-with-SHA1' };
const CURVE = { '1.2.840.10045.3.1.7': ['prime256v1', 256], '1.3.132.0.34': ['secp384r1', 384], '1.3.132.0.35': ['secp521r1', 521] };
function tlv(b, p) {
  if (p + 2 > b.length) throw new Error('der');
  const tag = b[p]; let len = b[p + 1], q = p + 2;
  if (len & 0x80) { const n = len & 0x7f; if (!n || n > 4 || q + n > b.length) throw new Error('der'); len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[q++]; }
  if (q + len > b.length) throw new Error('der');
  return { tag, start: q, end: q + len, next: q + len };
}
const kids = (b, t) => { const o = []; let p = t.start; while (p < t.end) { const k = tlv(b, p); o.push(k); p = k.next; } return o; };
function oid(b, t) {
  const v = b.subarray(t.start, t.end), o = [Math.floor(v[0] / 40), v[0] % 40]; let x = 0;
  for (let i = 1; i < v.length; i++) { x = x * 128 + (v[i] & 0x7f); if (!(v[i] & 0x80)) { o.push(x); x = 0; } }
  return o.join('.');
}
function certInfo(der) {
  const b = Buffer.isBuffer(der) ? der : Buffer.from(der);
  const cert = tlv(b, 0), top = kids(b, cert), tbs = kids(b, top[0]);
  let i = 0; if (tbs[0].tag === 0xa0) i = 1;
  const sigOid = oid(b, kids(b, tbs[i + 1])[0]);
  const spki = kids(b, tbs[i + 5]), alg = kids(b, spki[0]), kOid = oid(b, alg[0]);
  const out = { sig: OID[sigOid] || sigOid, pkAlg: OID[kOid] || kOid, bits: 0, curve: '' };
  if (kOid === '1.2.840.113549.1.1.1') {
    const bs = spki[1], inner = tlv(b, bs.start + 1), mod = kids(b, inner)[0];
    let n = mod.end - mod.start; if (b[mod.start] === 0) n--; out.bits = n * 8;
  } else if (kOid === '1.2.840.10045.2.1' && alg[1]) {
    const c = CURVE[oid(b, alg[1])]; if (c) { out.curve = c[0]; out.bits = c[1]; }
  }
  return out;
}
// The asset names the engine already classifies: same shapes nmap's ssl-cert import produces.
function certItems(info, where) {
  const it = [];
  if (/^[A-Za-z0-9-]{3,60}$/.test(info.sig)) it.push({ text: info.sig, type: 'certificate', where, roleHint: 'sig' });
  if (info.pkAlg === 'rsaEncryption' && info.bits) it.push({ text: 'rsaEncryption ' + info.bits, type: 'certificate', where });
  else if (info.pkAlg === 'id-ecPublicKey' && info.bits) it.push({ text: 'id-ecPublicKey ' + info.bits, type: 'certificate', where });
  else if (info.pkAlg && /^[A-Za-z0-9-]{3,40}$/.test(info.pkAlg)) it.push({ text: info.pkAlg, type: 'certificate', where });
  return it;
}
module.exports = { certInfo, certItems };
