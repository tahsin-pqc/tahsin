// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// ML-DSA-65 signatures for Tahsin's own artefacts (signed commitments, evidence packs).
// Browser: exposes window.TahsinPQ. Node: module.exports (used by tests/pqsign.test.js).
//
// The algorithm is the vendored @noble/post-quantum tree, bundled into vendor/noble/tahsin-dsa.bundle.js,
// which must be loaded first: it defines globalThis.TAHSIN_DSA. Nothing here touches the network.
//
// What this file adds is the encoding a verifier outside the browser needs. The raw algorithm returns byte
// strings; a bank's tooling wants a DER SubjectPublicKeyInfo it can load with OpenSSL, BouncyCastle or
// python-cryptography, and the signature as a plain file. Both are produced here.
(function (root) {
  'use strict';
  var ALG = 'ML-DSA-65', FIPS = 'FIPS 204';
  // 2.16.840.1.101.3.4.3.18, id-ml-dsa-65 (NIST CSOR). Encoded as an OID body, without the tag or length.
  var OID = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
  var PK_BYTES = 1952, SIG_BYTES = 3309, SK_BYTES = 4032;

  function impl() { return root.TAHSIN_DSA || null; }
  function available() { var d = impl(); return !!(d && typeof d.keygen === 'function' && typeof d.sign === 'function' && typeof d.verify === 'function'); }

  function cat(parts) {
    var n = 0, i; for (i = 0; i < parts.length; i++) n += parts[i].length;
    var o = new Uint8Array(n), p = 0; for (i = 0; i < parts.length; i++) { o.set(parts[i], p); p += parts[i].length; }
    return o;
  }
  function tlv(tag, body) { return cat([new Uint8Array([tag]), derLen(body.length), body]); }
  function derLen(n) {
    if (n < 0x80) return new Uint8Array([n]);
    var b = []; while (n > 0) { b.unshift(n & 0xff); n = Math.floor(n / 256); }
    return new Uint8Array([0x80 | b.length].concat(b));
  }
  // SubjectPublicKeyInfo ::= SEQUENCE { AlgorithmIdentifier, BIT STRING }
  // AlgorithmIdentifier ::= SEQUENCE { OID id-ml-dsa-65 }, parameters absent as FIPS 204 requires.
  function spki(pk) {
    if (!pk || pk.length !== PK_BYTES) throw new Error('not an ML-DSA-65 public key');
    var oid = tlv(0x06, new Uint8Array(OID));
    var algId = tlv(0x30, oid);
    var bits = tlv(0x03, cat([new Uint8Array([0]), pk]));
    return tlv(0x30, cat([algId, bits]));
  }
  function b64(u8) { var s = '', i; for (i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s); }
  function unb64(s) {
    if (typeof s !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(s.replace(/\s+/g, ''))) throw new Error('not base64');
    var b = atob(s.replace(/\s+/g, '')), u = new Uint8Array(b.length), i;
    for (i = 0; i < b.length; i++) u[i] = b.charCodeAt(i);
    return u;
  }
  function hex(u8) { var s = '', i; for (i = 0; i < u8.length; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16); return s; }
  function pem(pk) {
    var b = b64(spki(pk)).match(/.{1,64}/g).join('\n');
    return '-----BEGIN PUBLIC KEY-----\n' + b + '\n-----END PUBLIC KEY-----\n';
  }
  async function sha256(u8) {
    var s = root.crypto && root.crypto.subtle;
    if (!s) { var nc = typeof require === 'function' ? require('crypto') : null; if (!nc) throw new Error('no sha256'); s = nc.webcrypto.subtle; }
    return new Uint8Array(await s.digest('SHA-256', u8));
  }
  // The key ID is SHA-256 of the DER public key, so it names the same bytes a verifier loads.
  async function keyId(pk) { return hex(await sha256(spki(pk))); }
  function keygen(seed) {
    var d = impl(); if (!d) throw new Error('ML-DSA is not loaded');
    if (seed !== undefined && !(seed instanceof Uint8Array && seed.length === 32)) throw new Error('seed must be 32 bytes');
    var kp = d.keygen(seed);
    if (!kp || kp.publicKey.length !== PK_BYTES || kp.secretKey.length !== SK_BYTES) throw new Error('unexpected key length');
    return { publicKey: kp.publicKey, secretKey: kp.secretKey };
  }
  function sign(msg, secretKey) {
    var d = impl(); if (!d) throw new Error('ML-DSA is not loaded');
    if (!(msg instanceof Uint8Array)) throw new Error('message must be bytes');
    if (!(secretKey instanceof Uint8Array) || secretKey.length !== SK_BYTES) throw new Error('not an ML-DSA-65 secret key');
    var sig = d.sign(msg, secretKey);
    if (!(sig instanceof Uint8Array) || sig.length !== SIG_BYTES) throw new Error('unexpected signature length');
    return sig;
  }
  function verify(sig, msg, publicKey) {
    var d = impl();
    if (!d || !(sig instanceof Uint8Array) || !(msg instanceof Uint8Array) || !(publicKey instanceof Uint8Array)) return false;
    try { return d.verify(sig, msg, publicKey) === true; } catch (e) { return false; }
  }
  // A key file the page can hand back to its owner. The secret key never leaves the browser unless the
  // visitor downloads it, and the page does not keep it after it is closed.
  function keyFile(kp) {
    return { format: 'tahsin-mldsa-key/1', alg: ALG, fips: FIPS,
      public_key_b64: b64(kp.publicKey), secret_key_b64: b64(kp.secretKey),
      note: 'Private. Whoever holds secret_key_b64 can sign as this key.' };
  }
  function readKeyFile(o) {
    if (!o || o.format !== 'tahsin-mldsa-key/1' || o.alg !== ALG) throw new Error('not an ML-DSA key file');
    var sk = unb64(o.secret_key_b64), pk = unb64(o.public_key_b64);
    if (sk.length !== SK_BYTES || pk.length !== PK_BYTES) throw new Error('wrong key length');
    return { secretKey: sk, publicKey: pk };
  }

  var api = { ALG: ALG, FIPS: FIPS, PK_BYTES: PK_BYTES, SIG_BYTES: SIG_BYTES, SK_BYTES: SK_BYTES,
    available: available, keygen: keygen, sign: sign, verify: verify, spki: spki, pem: pem, keyId: keyId,
    b64: b64, unb64: unb64, hex: hex, keyFile: keyFile, readKeyFile: readKeyFile };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.TahsinPQ = api;
})(typeof window !== 'undefined' ? window : globalThis);
