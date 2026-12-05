// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Signing and checking code for the readiness attestation (/attestation/).
// Browser: exposes window.TahsinAttest. Node: module.exports (used by tests/attestation.test.js).
// attestation-build.js inlines this file, unchanged, into the page.
//
// Two formats, and the difference between them is the whole point:
//   tahsin-attestation/1  ECDSA P-256 with SHA-256 over the canonical payload. Every file made before this
//                         code existed. It keeps verifying exactly as it did, and the result says in words
//                         that it is not post-quantum signed.
//   tahsin-attestation/2  The same payload and the same ECDSA signature, plus an ML-DSA-65 (FIPS 204)
//                         signature over the very same bytes. Both are made in one pass, in the page, when
//                         the file is created. Nothing here adds a second signature to an existing file: the
//                         chain hashes whole files, so a file that changed after signing must fail as changed.
// A verifier that meets a format it does not know refuses it. It never verifies half a file and calls it good.
(function (root) {
  'use strict';
  var subtle;
  if (root.crypto && root.crypto.subtle) subtle = root.crypto.subtle;
  else if (typeof require === 'function') subtle = require('crypto').webcrypto.subtle;
  var enc = new TextEncoder();

  var FORMAT = { v1: 'tahsin-attestation/1', v2: 'tahsin-attestation/2' };
  var ALG = 'ECDSA-P256-SHA256', PQ_ALG = 'ML-DSA-65', PQ_FIPS = 'FIPS 204';
  var EC = { name: 'ECDSA', namedCurve: 'P-256' }, SIG = { name: 'ECDSA', hash: 'SHA-256' };

  // The canonical byte form that is signed. This is the same function, byte for byte, that tahsin-attestation/1
  // files were signed with, so those files verify here without a translation step. Do not "improve" it.
  function canon(v) {
    if (v === null || typeof v !== 'object') return JSON.stringify(v);
    if (Array.isArray(v)) return '[' + v.map(canon).join(',') + ']';
    return '{' + Object.keys(v).sort().map(function (k) { return JSON.stringify(k) + ':' + canon(v[k]); }).join(',') + '}';
  }
  function hex(buf) { var u = new Uint8Array(buf), s = ''; for (var i = 0; i < u.length; i++) s += (u[i] < 16 ? '0' : '') + u[i].toString(16); return s; }
  function b64u(buf) { var s = '', u = new Uint8Array(buf); for (var i = 0; i < u.length; i++) s += String.fromCharCode(u[i]); return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''); }
  function unb64u(s) { s = String(s).replace(/-/g, '+').replace(/_/g, '/'); while (s.length % 4) s += '='; var r = atob(s), u = new Uint8Array(r.length); for (var i = 0; i < r.length; i++) u[i] = r.charCodeAt(i); return u; }
  async function sha256hex(buf) { return hex(await subtle.digest('SHA-256', buf)); }
  async function fingerprint(jwk) { return sha256hex(enc.encode(canon({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y }))); }
  function pubJwk(jwk) { return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }; }
  function pqReady() { return root.TahsinPQ && root.TahsinPQ.available() ? root.TahsinPQ : null; }

  // ---- create ----
  // keys = { privateKey: CryptoKey, jwk: public JWK, pq: { secretKey, publicKey } | null }
  // With an ML-DSA key present the file is /2 and carries both signatures over the same bytes; without one it
  // is /1, exactly as before. The post-quantum key id is inside the signed payload, so a file whose ML-DSA
  // signature was removed after signing is caught rather than passing on its ECDSA half.
  async function sign(payload, keys) {
    var P = pqReady();
    var pq = keys && keys.pq && keys.pq.secretKey && keys.pq.publicKey && P ? keys.pq : null;
    var body = {}; Object.keys(payload).forEach(function (k) { body[k] = payload[k]; });
    if (pq) body.pqSignerKeyId = await P.keyId(pq.publicKey);
    var bytes = enc.encode(canon(body));
    var sig = await subtle.sign(SIG, keys.privateKey, bytes);
    var doc = { format: pq ? FORMAT.v2 : FORMAT.v1, algorithm: ALG, payload: body, publicKey: pubJwk(keys.jwk), signature: b64u(sig) };
    if (pq) {
      var out = { format: doc.format, algorithm: doc.algorithm, pqAlgorithm: PQ_ALG, payload: doc.payload, publicKey: doc.publicKey };
      out.publicKeyPq = P.b64(pq.publicKey);
      out.signature = doc.signature;
      out.signaturePq = P.b64(P.sign(bytes, pq.secretKey));
      return out;
    }
    return doc;
  }

  // ---- check ----
  // Returns {st:'ok'|'bad'|'nv', why, p (payload), fp (ECDSA key fingerprint), format, ecdsa, pq, pqId}
  // pq is null for /1: there is no post-quantum signature to report, and the caller must say so in words.
  async function check(doc) {
    if (!doc || typeof doc !== 'object') return { st: 'nv', why: 'x_nv_fmt' };
    if (doc.format !== FORMAT.v1 && doc.format !== FORMAT.v2) return { st: 'nv', why: 'x_nv_fmt' };
    if (doc.algorithm !== ALG || !doc.payload || typeof doc.payload !== 'object') return { st: 'nv', why: 'x_nv_fmt' };
    var k = doc.publicKey;
    if (!k || k.kty !== 'EC' || k.crv !== 'P-256' || typeof k.x !== 'string' || typeof k.y !== 'string' || typeof doc.signature !== 'string') return { st: 'nv', why: 'x_nv_key' };
    var isV2 = doc.format === FORMAT.v2;
    var P = pqReady();
    if (isV2) {
      if (doc.pqAlgorithm !== PQ_ALG) return { st: 'nv', why: 'x_nv_fmt' };
      if (typeof doc.publicKeyPq !== 'string' || typeof doc.signaturePq !== 'string') return { st: 'nv', why: 'x_pq_key' };
    }
    var pub, sig;
    try { sig = unb64u(doc.signature); pub = await subtle.importKey('jwk', { kty: 'EC', crv: 'P-256', x: k.x, y: k.y, ext: true }, EC, true, ['verify']); }
    catch (e) { return { st: 'nv', why: 'x_nv_key' }; }
    if (sig.length !== 64) return { st: 'nv', why: 'x_nv_key' };
    var bytes = enc.encode(canon(doc.payload)), ecdsaOk;
    try { ecdsaOk = await subtle.verify(SIG, pub, sig, bytes); } catch (e2) { return { st: 'nv', why: 'x_nv_crypto' }; }
    var fp = await fingerprint(k);
    var base = { p: doc.payload, fp: fp, format: doc.format, ecdsa: { ok: ecdsaOk } };

    // A payload that names a post-quantum signer but carries no post-quantum signature has had that signature
    // taken off after signing. The ECDSA signature still verifies, because it never covered the missing field's
    // bytes. That is the failure this page exists to catch, so it fails here and not silently.
    if (!isV2) {
      if (doc.payload.pqSignerKeyId) return { st: 'bad', why: 'x_pq_stripped', pq: null, ...base };
      if (!ecdsaOk) return { st: 'bad', why: 'x_sig', pq: null, ...base };
      return { st: 'ok', why: null, pq: null, ...base };
    }
    if (!P) return { st: 'nv', why: 'x_nv_crypto', pq: { ok: false, reason: 'unavailable' }, ...base };
    var pqres, pqId = null;
    try {
      var ppk = P.unb64(doc.publicKeyPq);
      pqId = await P.keyId(ppk);
      var pqOk = P.verify(P.unb64(doc.signaturePq), bytes, ppk);
      var idOk = !doc.payload.pqSignerKeyId || doc.payload.pqSignerKeyId === pqId;
      pqres = { ok: !!(pqOk && idOk), keyId: pqId, idMatches: idOk };
    } catch (e3) { pqres = { ok: false, reason: 'signature' }; }
    if (!ecdsaOk) return { st: 'bad', why: 'x_sig', pq: pqres, pqId: pqId, ...base };
    if (!pqres.ok) return { st: 'bad', why: pqres.idMatches === false ? 'x_pq_key' : 'x_pq', pq: pqres, pqId: pqId, ...base };
    return { st: 'ok', why: null, pq: pqres, pqId: pqId, ...base };
  }

  // The file as text, in one shape, so two calls can be compared byte for byte.
  function text(doc) { return JSON.stringify(doc, null, 2); }

  var api = {
    FORMAT: FORMAT, ALG: ALG, PQ_ALG: PQ_ALG, PQ_FIPS: PQ_FIPS, EC: EC, SIG: SIG,
    canon: canon, hex: hex, b64u: b64u, unb64u: unb64u, sha256hex: sha256hex, fingerprint: fingerprint,
    pubJwk: pubJwk, pqReady: pqReady, sign: sign, check: check, text: text
  };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.TahsinAttest = api;
})(typeof globalThis !== 'undefined' ? globalThis : this);
