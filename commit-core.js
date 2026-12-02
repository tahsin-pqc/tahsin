// Shared tree and signing code for the Signed commitment and Selective disclosure pages.
// Browser: exposes window.TahsinCommit. Node: module.exports (used by tests/commit-core.test.js).
// No network, no storage. SHA-256 and ECDSA come from the platform WebCrypto implementation.
// commit-build.js inlines this file, unchanged, into both pages.
(function (root) {
  'use strict';
  var subtle, rnd;
  if (root.crypto && root.crypto.subtle) { subtle = root.crypto.subtle; rnd = function (a) { return root.crypto.getRandomValues(a); }; }
  else if (typeof require === 'function') { var nc = require('crypto'); subtle = nc.webcrypto.subtle; rnd = function (a) { return nc.webcrypto.getRandomValues(a); }; }
  var enc = new TextEncoder();
  var FORMAT = { commitment: 'tahsin-commitment/1', bundle: 'tahsin-commitment-private/1', proof: 'tahsin-proof/1' };
  var MAX_RECORDS = 50000, SALT_BYTES = 16;
  var PARAMS = {
    hash: 'SHA-256',
    leaf: 'SHA256(0x00 || salt[16] || UTF-8(canonical JSON of record))',
    node: 'SHA256(0x01 || left || right)',
    tree: 'RFC 6962 Merkle tree hash over leaves sorted by leaf hash',
    root: 'SHA256(0x02 || count as 8-byte big-endian || tree hash)'
  };

  function hex(u8) { var s = ''; for (var i = 0; i < u8.length; i++) s += (u8[i] < 16 ? '0' : '') + u8[i].toString(16); return s; }
  function unhex(h, len) {
    if (typeof h !== 'string' || !/^[0-9a-f]*$/.test(h) || h.length % 2 || (len && h.length !== len * 2)) throw new Error('bad hex');
    var u = new Uint8Array(h.length / 2); for (var i = 0; i < u.length; i++) u[i] = parseInt(h.substr(i * 2, 2), 16); return u;
  }
  function b64(u8) { var s = ''; for (var i = 0; i < u8.length; i++) s += String.fromCharCode(u8[i]); return btoa(s); }
  function unb64(s) { var b = atob(s), u = new Uint8Array(b.length); for (var i = 0; i < b.length; i++) u[i] = b.charCodeAt(i); return u; }
  function cat() { var n = 0, i; for (i = 0; i < arguments.length; i++) n += arguments[i].length; var o = new Uint8Array(n), p = 0; for (i = 0; i < arguments.length; i++) { o.set(arguments[i], p); p += arguments[i].length; } return o; }
  async function sha256(u8) { return new Uint8Array(await subtle.digest('SHA-256', u8)); }

  // Sorted-key JSON. Strings are NFC-normalised. This is the byte form that gets hashed and signed.
  function norm(v) {
    if (typeof v === 'string') return v.normalize('NFC');
    if (Array.isArray(v)) return v.map(norm);
    if (v && typeof v === 'object') { var o = Object.create(null); Object.keys(v).sort().forEach(function (k) { o[k.normalize('NFC')] = norm(v[k]); }); return o; }
    return v;
  }
  function canonical(v) { return JSON.stringify(norm(v)); }

  // ---- input ----
  function parseCSV(text) {
    var delim = /\t/.test(text.split(/\r?\n/)[0]) && !/,/.test(text.split(/\r?\n/)[0]) ? '\t' : ',';
    var rows = [], row = [], f = '', q = false, i = 0, c;
    text = text.replace(/^\uFEFF/, '');
    for (; i < text.length; i++) {
      c = text[i];
      if (q) { if (c === '"') { if (text[i + 1] === '"') { f += '"'; i++; } else q = false; } else f += c; }
      else if (c === '"' && f === '') q = true;
      else if (c === delim) { row.push(f); f = ''; }
      else if (c === '\n' || c === '\r') { if (c === '\r' && text[i + 1] === '\n') i++; row.push(f); f = ''; if (row.length > 1 || row[0] !== '') rows.push(row); row = []; }
      else f += c;
    }
    if (f !== '' || row.length) { row.push(f); if (row.length > 1 || row[0] !== '') rows.push(row); }
    return rows;
  }
  // Returns { records, fields, dropped:{empty,duplicate}, error? }. Records are plain objects, trimmed and NFC.
  function parseRecords(text) {
    text = String(text || '').trim();
    var recs = [], err = null;
    if (!text) return { records: [], fields: [], dropped: { empty: 0, duplicate: 0 }, error: 'empty' };
    if (text[0] === '[' || text[0] === '{') {
      var j; try { j = JSON.parse(text); } catch (e) { return { records: [], fields: [], dropped: { empty: 0, duplicate: 0 }, error: 'json' }; }
      if (!Array.isArray(j)) { if (j && Array.isArray(j.records)) j = j.records; else return { records: [], fields: [], dropped: { empty: 0, duplicate: 0 }, error: 'json-shape' }; }
      recs = j;
    } else {
      var rows = parseCSV(text);
      if (rows.length < 2) return { records: [], fields: [], dropped: { empty: 0, duplicate: 0 }, error: 'csv-header' };
      var head = rows[0].map(function (h) { return h.trim(); });
      if (head.some(function (h) { return !h; }) || new Set(head).size !== head.length) return { records: [], fields: [], dropped: { empty: 0, duplicate: 0 }, error: 'csv-header' };
      for (var r = 1; r < rows.length; r++) { var o = Object.create(null); head.forEach(function (h, k) { o[h] = rows[r][k] === undefined ? '' : rows[r][k]; }); recs.push(o); }
    }
    var seen = new Set(), out = [], dropped = { empty: 0, duplicate: 0 }, fields = new Set();
    for (var n = 0; n < recs.length; n++) {
      var x = recs[n];
      if (!x || typeof x !== 'object' || Array.isArray(x)) return { records: [], fields: [], dropped: dropped, error: 'json-shape' };
      var t = Object.create(null); Object.keys(x).forEach(function (k) { t[k.trim()] = typeof x[k] === 'string' ? x[k].trim() : x[k]; });
      if (!Object.keys(t).some(function (k) { return t[k] !== '' && t[k] !== null; })) { dropped.empty++; continue; }
      var cs = canonical(t); if (seen.has(cs)) { dropped.duplicate++; continue; } seen.add(cs);
      out.push(norm(t)); Object.keys(t).forEach(function (k) { fields.add(k.normalize('NFC')); });
    }
    if (out.length > MAX_RECORDS) err = 'too-many';
    return { records: out, fields: Array.from(fields), dropped: dropped, error: err };
  }

  // ---- tree ----
  async function leafHash(record, saltHex) { return sha256(cat(new Uint8Array([0]), unhex(saltHex, SALT_BYTES), enc.encode(canonical(record)))); }
  async function nodeHash(l, r) { return sha256(cat(new Uint8Array([1]), l, r)); }
  async function bindRoot(count, treeHash) {
    var c = new Uint8Array(8), v = new DataView(c.buffer); v.setUint32(0, Math.floor(count / 4294967296)); v.setUint32(4, count >>> 0);
    return sha256(cat(new Uint8Array([2]), c, treeHash));
  }
  function split(n) { var k = 1; while (k * 2 < n) k *= 2; return k; } // largest power of two < n (n >= 2)

  // Builds leaves with fresh random salts (or the supplied salts), sorts them by leaf hash, returns the tree.
  async function build(records, salts) {
    if (!records.length) throw new Error('no records');
    if (records.length > MAX_RECORDS) throw new Error('too many records');
    var items = [];
    for (var i = 0; i < records.length; i++) {
      var s = salts ? salts[i] : hex(rnd(new Uint8Array(SALT_BYTES)));
      items.push({ record: norm(records[i]), salt: s, hash: await leafHash(records[i], s) });
    }
    items.sort(function (a, b) { var x = hex(a.hash), y = hex(b.hash); return x < y ? -1 : x > y ? 1 : 0; });
    return fromItems(items);
  }
  async function fromItems(items) {
    var memo = new Map();
    async function mth(a, b) {
      if (b - a === 1) return items[a].hash;
      var key = a + ':' + b; if (memo.has(key)) return memo.get(key);
      var k = split(b - a), v = await nodeHash(await mth(a, a + k), await mth(a + k, b));
      memo.set(key, v); return v;
    }
    var treeHash = await mth(0, items.length);
    return { items: items, count: items.length, root: hex(await bindRoot(items.length, treeHash)), treeRoot: hex(treeHash), mth: mth };
  }
  function height(n) { var h = 0, x = n - 1; while (x > 0) { h++; x >>= 1; } return h; }
  // RFC 6962 audit path for leaf m, as hex strings, bottom to top.
  async function auditPath(tree, m) {
    var out = [];
    async function path(m, a, b) {
      if (b - a === 1) return;
      var k = split(b - a);
      if (m < a + k) { await path(m, a, a + k); out.push(hex(await tree.mth(a + k, b))); }
      else { await path(m, a + k, b); out.push(hex(await tree.mth(a, a + k))); }
    }
    await path(m, 0, tree.count);
    return out;
  }
  // RFC 9162 section 2.1.3.2 verification, with the position checked as well. Returns the tree hash it computed; verifyProof binds the count and compares.
  async function verifyPath(leaf, index, size, path, rootHex) {
    var steps = [];
    if (!Number.isInteger(index) || !Number.isInteger(size) || size < 1 || index < 0 || index >= size) return { ok: false, reason: 'index', steps: steps };
    if (!Array.isArray(path) || path.length > 64) return { ok: false, reason: 'path', steps: steps };
    var fn = index, sn = size - 1, r = leaf, p;
    for (var i = 0; i < path.length; i++) {
      try { p = unhex(path[i], 32); } catch (e) { return { ok: false, reason: 'path', steps: steps }; }
      if (sn === 0) return { ok: false, reason: 'path-length', steps: steps };
      var right = (fn & 1) === 1 || fn === sn;
      if (right) { r = await nodeHash(p, r); if (!(fn & 1)) { while (!(fn & 1) && fn !== 0) { fn >>= 1; sn >>= 1; } } }
      else r = await nodeHash(r, p);
      fn >>= 1; sn >>= 1;
      steps.push({ sibling: path[i], side: right ? 'left' : 'right', hash: hex(r) });
    }
    if (sn !== 0) return { ok: false, reason: 'path-length', steps: steps };
    return { ok: rootHex ? hex(r) === rootHex : true, reason: !rootHex || hex(r) === rootHex ? null : 'root', computed: hex(r), steps: steps };
  }

  // ---- aggregates ----
  function aggregates(records, fields) {
    var out = Object.create(null), small = false;
    fields.forEach(function (f) {
      var m = Object.create(null);
      records.forEach(function (r) { var v = r[f] === undefined || r[f] === null ? '(none)' : String(r[f]); m[v] = (m[v] || 0) + 1; });
      var o = Object.create(null); Object.keys(m).sort().forEach(function (k) { o[k] = m[k]; if (m[k] < 3) small = true; });
      out[f] = o;
    });
    return { counts: out, small: small };
  }

  // ---- statement and signature ----
  function statement(o) {
    return { format: FORMAT.commitment, hash: PARAMS.hash, leaf: PARAMS.leaf, node: PARAMS.node, tree: PARAMS.tree,
      root: o.root, count: o.count, aggregate_fields: o.fields || [], aggregates: o.aggregates || {}, label: o.label || '', created: o.created || '' };
  }
  var ALG = { name: 'ECDSA', namedCurve: 'P-256' }, SIG = { name: 'ECDSA', hash: 'SHA-256' };
  function pubJwk(j) { return { crv: 'P-256', kty: 'EC', x: j.x, y: j.y }; }
  async function keyId(jwk) { return hex(await sha256(enc.encode(canonical(pubJwk(jwk))))); }
  async function generateKey() {
    var k = await subtle.generateKey(ALG, true, ['sign', 'verify']);
    var priv = await subtle.exportKey('jwk', k.privateKey);
    var pkcs8 = new Uint8Array(await subtle.exportKey('pkcs8', k.privateKey));
    return { privateKey: k.privateKey, jwk: priv, pem: toPem(pkcs8) };
  }
  function toPem(u8) { var b = b64(u8).match(/.{1,64}/g).join('\n'); return '-----BEGIN PRIVATE KEY-----\n' + b + '\n-----END PRIVATE KEY-----\n'; }
  // Accepts a PKCS#8 PEM ("BEGIN PRIVATE KEY") or a JWK JSON for an EC P-256 private key.
  async function importPrivate(text) {
    text = String(text || '').trim();
    var key, jwk;
    if (text[0] === '{') {
      jwk = JSON.parse(text);
      if (jwk.kty !== 'EC' || jwk.crv !== 'P-256' || !jwk.d) throw new Error('not a P-256 private JWK');
      key = await subtle.importKey('jwk', jwk, ALG, true, ['sign']);
    } else {
      var m = /-----BEGIN PRIVATE KEY-----([\s\S]+?)-----END PRIVATE KEY-----/.exec(text);
      if (!m) throw new Error('not a PKCS#8 PEM');
      key = await subtle.importKey('pkcs8', unb64(m[1].replace(/\s+/g, '')), ALG, true, ['sign']);
    }
    var full = await subtle.exportKey('jwk', key);
    return { privateKey: key, jwk: full };
  }
  async function sign(stmt, priv) {
    var kid0 = await keyId(pubJwk(priv.jwk));
    var body = {}; Object.keys(stmt).forEach(function (k) { body[k] = stmt[k]; });
    body.signer_key_id = kid0; // signed, so it cannot be forged without breaking the signature
    stmt = body;
    var sig = new Uint8Array(await subtle.sign(SIG, priv.privateKey, enc.encode(canonical(stmt))));
    var pj = pubJwk(priv.jwk);
    var out = {}; Object.keys(stmt).forEach(function (k) { out[k] = stmt[k]; });
    out.signature = { alg: 'ECDSA-P256-SHA256', encoding: 'raw r||s, base64', sig: b64(sig), public_key: pj, key_id: await keyId(pj) };
    return out;
  }
  // Checks a signed commitment document. Does not say who holds the key: compare key_id out of band.
  async function verifySigned(doc) {
    if (!doc || doc.format !== FORMAT.commitment || !doc.signature || doc.signature.alg !== 'ECDSA-P256-SHA256') return { ok: false, reason: 'format' };
    var stmt = {}; Object.keys(doc).forEach(function (k) { if (k !== 'signature') stmt[k] = doc[k]; });
    try {
      var pk = await subtle.importKey('jwk', pubJwk(doc.signature.public_key), ALG, false, ['verify']);
      var ok = await subtle.verify(SIG, pk, unb64(doc.signature.sig), enc.encode(canonical(stmt)));
      var kid = await keyId(doc.signature.public_key);
      if (ok && stmt.signer_key_id && stmt.signer_key_id !== kid) { ok = false; }
      return { ok: ok, reason: ok ? null : 'signature', keyId: kid, keyIdMatches: kid === doc.signature.key_id, signerKeyId: stmt.signer_key_id || null, statement: stmt };
    } catch (e) { return { ok: false, reason: 'key' }; }
  }

  // ---- private bundle and proof ----
  function bundle(tree, label) {
    return { format: FORMAT.bundle, note: 'PRIVATE. Contains every record and its salt. Anyone holding this file can read all of them.', root: tree.root, count: tree.count, label: label || '',
      leaves: tree.items.map(function (it) { return { salt: it.salt, record: it.record }; }) };
  }
  async function treeFromBundle(b) {
    if (!b || b.format !== FORMAT.bundle || !Array.isArray(b.leaves) || !b.leaves.length) throw new Error('not a private bundle');
    if (b.leaves.length > MAX_RECORDS) throw new Error('too many records');
    var items = [];
    for (var i = 0; i < b.leaves.length; i++) { var l = b.leaves[i]; items.push({ record: norm(l.record), salt: l.salt, hash: await leafHash(l.record, l.salt) }); }
    var t = await fromItems(items);
    return t;
  }
  async function makeProof(tree, m) {
    return { format: FORMAT.proof, hash: PARAMS.hash, leaf: PARAMS.leaf, node: PARAMS.node, tree: PARAMS.tree,
      root: tree.root, count: tree.count, index: m, disclosed: { record: tree.items[m].record, salt: tree.items[m].salt }, path: await auditPath(tree, m) };
  }
  // Checks a proof against a root the verifier obtained separately.
  async function verifyProof(proof, publishedRoot) {
    if (!proof || proof.format !== FORMAT.proof || !proof.disclosed || typeof proof.disclosed.record !== 'object' || proof.disclosed.record === null) return { ok: false, reason: 'format' };
    if (!/^[0-9a-f]{64}$/.test(publishedRoot || '')) return { ok: false, reason: 'root-format' };
    var leaf;
    try { leaf = await leafHash(proof.disclosed.record, proof.disclosed.salt); } catch (e) { return { ok: false, reason: 'salt' }; }
    var v = await verifyPath(leaf, proof.index, proof.count, proof.path, null);
    if (v.computed) { var bound = hex(await bindRoot(proof.count, unhex(v.computed, 32))); v.treeRoot = v.computed; v.computed = bound; v.ok = bound === publishedRoot; v.reason = v.ok ? null : 'root'; }
    v.leaf = hex(leaf); v.claimedRootMatches = proof.root === publishedRoot;
    return v;
  }

  var api = { FORMAT: FORMAT, PARAMS: PARAMS, MAX_RECORDS: MAX_RECORDS, hex: hex, unhex: unhex, b64: b64, unb64: unb64, sha256: sha256, canonical: canonical,
    parseRecords: parseRecords, build: build, height: height, auditPath: auditPath, verifyPath: verifyPath, aggregates: aggregates, statement: statement,
    generateKey: generateKey, importPrivate: importPrivate, sign: sign, verifySigned: verifySigned, keyId: keyId, bundle: bundle, treeFromBundle: treeFromBundle,
    makeProof: makeProof, verifyProof: verifyProof, leafHash: leafHash, nodeHash: nodeHash };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.TahsinCommit = api;
})(typeof window !== 'undefined' ? window : globalThis);
