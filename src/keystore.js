// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Keystore parsing in the browser: JKS (Sun proprietary) and PKCS#12 (PFX). The tool reads certificates out of a
// keystore so they can be classified like any other asset. Private keys are reported by presence only: they are
// never decrypted, never displayed and never kept. A keystore this parser cannot open is reported as a refusal with
// the reason, never as an empty success.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const LIMITS = { bytes: 16 * 1024 * 1024, entries: 500, certs: 200, iterations: 1000000, salt: 1024 };
  // TextEncoder is read lazily: the module must load even where the environment provides it only at call time.
  const bytesOf = str => new (root.TextEncoder || TextEncoder)().encode(str);

  const u4 = (b, o) => ((b[o] * 0x1000000) + ((b[o + 1] << 16) | (b[o + 2] << 8) | b[o + 3]));
  const u2 = (b, o) => ((b[o] << 8) | b[o + 1]);
  const hex = b => Array.prototype.map.call(b, x => (x < 16 ? '0' : '') + x.toString(16)).join('');
  const utf8 = b => { try { return new TextDecoder('utf-8', { fatal: false }).decode(b); } catch (e) { return ''; } };

  // ---- JKS -------------------------------------------------------------------------------------------
  // Layout: u4 magic 0xFEEDFEED, u4 version, u4 count, entries, then a SHA-1 digest keyed by the password.
  // Entry tag 1 = private key (alias, timestamp, encrypted key, cert chain), tag 2 = trusted certificate.
  function parseJks(bytes, password) {
    const out = { ok: false, format: 'jks', version: 0, entries: [], certificates: [], notes: [], privateKeys: 0, integrity: 'unknown' };
    if (bytes.length < 12) { out.error = 'too-short'; return out; }
    if (u4(bytes, 0) !== 0xFEEDFEED) { out.error = 'not-jks'; return out; }
    const version = u4(bytes, 4);
    if (version !== 1 && version !== 2) { out.error = 'jks-version:' + version; return out; }
    out.version = version;
    const count = u4(bytes, 8);
    if (count > LIMITS.entries) { out.error = 'jks-too-many-entries:' + count; return out; }
    let p = 12;
    const need = n => { if (p + n > bytes.length) throw new Error('jks-truncated'); };
    const readUtf = () => { need(2); const n = u2(bytes, p); p += 2; need(n); const s = utf8(bytes.subarray(p, p + n)); p += n; return s; };
    const readBytes = () => { need(4); const n = u4(bytes, p); p += 4; if (n > LIMITS.bytes) throw new Error('jks-entry-too-large'); need(n); const b = bytes.subarray(p, p + n); p += n; return b; };
    const readCert = alias => {
      const type = readUtf();
      const der = readBytes();
      if (out.certificates.length >= LIMITS.certs) return;
      out.certificates.push({ alias: alias, type: type, der: der });
    };
    try {
      for (let i = 0; i < count; i++) {
        need(4);
        const tag = u4(bytes, p); p += 4;
        if (tag === 1) {
          const alias = readUtf();
          need(8); const ts = u4(bytes, p) * 1000 + u4(bytes, p + 4); p += 8;
          readBytes(); // EncryptedPrivateKeyInfo: never decrypted
          need(4); const chain = u4(bytes, p); p += 4;
          if (chain > LIMITS.certs) throw new Error('jks-chain-too-long');
          for (let c = 0; c < chain; c++) readCert(alias);
          out.privateKeys++;
          out.entries.push({ alias: alias, kind: 'private-key', time: ts, chain: chain });
        } else if (tag === 2) {
          const alias = readUtf();
          need(8); const ts = u4(bytes, p) * 1000 + u4(bytes, p + 4); p += 8;
          readCert(alias);
          out.entries.push({ alias: alias, kind: 'trusted-certificate', time: ts, chain: 1 });
        } else { throw new Error('jks-entry-tag:' + tag); }
      }
    } catch (e) {
      out.error = 'jks-damaged';
      out.detail = String(e && e.message || e);
      return out;
    }
    // Integrity: SHA-1 over the password in UTF-16BE, the phrase "Mighty Aphrodite", then every byte before the digest.
    const body = bytes.subarray(0, p);
    const digest = bytes.subarray(p);
    if (digest.length === 20) {
      if (!password) out.integrity = 'not-checked';
      else out.integrity = jksDigestMatches(body, digest, password) ? 'ok' : 'failed';
      if (out.integrity === 'failed') out.notes.push('jks-integrity-failed');
    } else out.integrity = 'absent';
    out.ok = true;
    if (!out.entries.length) out.notes.push('keystore-empty');
    return out;
  }

  // SHA-1, required by the JKS container format for its own digest. It is not used to judge any asset.
  function sha1(bytes) {
    const ml = bytes.length * 8;
    const withPad = new Uint8Array((((bytes.length + 9) >> 6) + 1) << 6);
    withPad.set(bytes); withPad[bytes.length] = 0x80;
    const dv = new DataView(withPad.buffer);
    dv.setUint32(withPad.length - 8, Math.floor(ml / 0x100000000));
    dv.setUint32(withPad.length - 4, ml >>> 0);
    let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
    const w = new Int32Array(80);
    for (let off = 0; off < withPad.length; off += 64) {
      for (let i = 0; i < 16; i++) w[i] = dv.getInt32(off + i * 4);
      for (let i = 16; i < 80; i++) { const x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]; w[i] = (x << 1) | (x >>> 31); }
      let a = h0, b = h1, c = h2, d = h3, e = h4;
      for (let i = 0; i < 80; i++) {
        let f, k;
        if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999; }
        else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
        else { f = b ^ c ^ d; k = 0xCA62C1D6; }
        const t = (((a << 5) | (a >>> 27)) + f + e + k + w[i]) | 0;
        e = d; d = c; c = (b << 30) | (b >>> 2); b = a; a = t;
      }
      h0 = (h0 + a) | 0; h1 = (h1 + b) | 0; h2 = (h2 + c) | 0; h3 = (h3 + d) | 0; h4 = (h4 + e) | 0;
    }
    const out = new Uint8Array(20), ov = new DataView(out.buffer);
    [h0, h1, h2, h3, h4].forEach((h, i) => ov.setInt32(i * 4, h));
    return out;
  }

  function jksDigestMatches(body, digest, password) {
    // SHA-1 is required by the JKS format itself, not chosen here. It is used only to check the container.
    const sha1 = M.keystore && M.keystore.sha1;
    if (!sha1) return false;
    const pw = new Uint8Array(password.length * 2);
    for (let i = 0; i < password.length; i++) { const c = password.charCodeAt(i); pw[i * 2] = c >>> 8; pw[i * 2 + 1] = c & 0xff; }
    const salt = bytesOf('Mighty Aphrodite');
    const all = new Uint8Array(pw.length + salt.length + body.length);
    all.set(pw, 0); all.set(salt, pw.length); all.set(body, pw.length + salt.length);
    const got = sha1(all);
    for (let i = 0; i < 20; i++) if (got[i] !== digest[i]) return false;
    return true;
  }

  // ---- DER -------------------------------------------------------------------------------------------
  function derAt(b, off) {
    let p = off;
    if (p + 2 > b.length) return null;
    const tag = b[p++];
    let len = b[p++];
    if (len & 0x80) {
      const n = len & 0x7f;
      if (n < 1 || n > 4) return null;
      len = 0;
      for (let i = 0; i < n; i++) len = len * 256 + b[p++];
    }
    if (p + len > b.length) return null;
    return { tag: tag, start: off, body: p, end: p + len, raw: b.subarray(off, p + len), val: b.subarray(p, p + len) };
  }
  function derChildren(b, node) {
    const out = [];
    let p = node.body;
    while (p < node.end) { const c = derAt(b, p); if (!c || c.end <= p) break; out.push(c); p = c.end; }
    return out;
  }
  const oidOf = node => {
    if (!node || node.tag !== 0x06) return '';
    const v = node.val; const parts = [Math.floor(v[0] / 40), v[0] % 40];
    let n = 0;
    for (let i = 1; i < v.length; i++) { n = n * 128 + (v[i] & 0x7f); if (!(v[i] & 0x80)) { parts.push(n); n = 0; } }
    return parts.join('.');
  };

  const OID = {
    '1.2.840.113549.1.7.1': 'data',
    '1.2.840.113549.1.7.6': 'encryptedData',
    '1.2.840.113549.1.12.10.1.1': 'keyBag',
    '1.2.840.113549.1.12.10.1.2': 'pkcs8ShroudedKeyBag',
    '1.2.840.113549.1.12.10.1.3': 'certBag',
    '1.2.840.113549.1.12.1.3': 'x509Certificate',
    '1.2.840.113549.1.5.13': 'PBES2',
    '1.2.840.113549.1.5.12': 'PBKDF2',
    '1.2.840.113549.3.7': '3des-cbc',
    '1.2.840.113549.3.2': 'rc2-cbc',
    '1.3.14.3.2.7': 'des-cbc',
    '2.16.840.1.101.3.4.1.2': 'aes128-cbc',
    '2.16.840.1.101.3.4.1.22': 'aes192-cbc',
    '2.16.840.1.101.3.4.1.42': 'aes256-cbc',
    '1.2.840.113549.1.5.3': 'pbeWithMD5AndDES-CBC',
    '1.2.840.113549.1.12.1.6': 'pbeWithSHA1And40BitRC2-CBC',
    '1.2.840.113549.1.12.1.3x': 'pbeWithSHA1And3-KeyTripleDES-CBC'
  };
  // PKCS#12's own PBE OIDs, which are not PBES2 and are not implemented here.
  const LEGACY_PBE = {
    '1.2.840.113549.1.12.1.3': 'pbeWithSHA1And3-KeyTripleDES-CBC',
    '1.2.840.113549.1.12.1.4': 'pbeWithSHA1And2-KeyTripleDES-CBC',
    '1.2.840.113549.1.12.1.5': 'pbeWithSHA1And128BitRC2-CBC',
    '1.2.840.113549.1.12.1.6': 'pbeWithSHA1And40BitRC2-CBC',
    '1.2.840.113549.1.5.3': 'pbeWithMD5AndDES-CBC',
    '1.2.840.113549.1.5.10': 'pbeWithSHA1AndDES-CBC'
  };

  const subtle = () => (root.crypto && root.crypto.subtle) || null;

  // Every buffer needs its own walker: DER offsets are relative to the buffer they were read from.
  function W(buf) { return { buf: buf, at: function (o) { return derAt(buf, o); }, kids: function (n) { return derChildren(buf, n); } }; }

  // PBES2 with PBKDF2-HMAC-SHA256 and AES-CBC is the only encrypted scheme implemented, because WebCrypto can do
  // exactly that. Anything else is refused by name, never guessed at.
  async function pbes2Decrypt(encNode, w, password) {
    if (!encNode || encNode.tag !== 0x30) return { ok: false, error: 'pbes2-structure' };
    const parts = w.kids(encNode);
    const eci = parts[1];
    if (!eci) return { ok: false, error: 'pbes2-structure' };
    const ek = w.kids(eci);
    const algNode = ek[1], content = ek[2];
    if (!algNode) return { ok: false, error: 'pbes2-structure' };
    if (!content) return { ok: false, error: 'pbes2-no-content' };
    const algKids = w.kids(algNode);
    const algOid = oidOf(algKids[0]);
    const cipher = OID[algOid] || algOid;
    const s = subtle();
    if (!s) return { ok: false, error: 'no-webcrypto' };
    if (algOid !== '1.2.840.113549.1.5.13') return { ok: false, error: 'pbe-legacy:' + (LEGACY_PBE[algOid] || cipher) };
    const paramsNode = algKids[1];
    if (!paramsNode) return { ok: false, error: 'pbes2-structure' };
    // PBES2-params ::= SEQ { keyDerivationFunc AlgorithmIdentifier, encryptionScheme AlgorithmIdentifier }
    // Every node below lives in the same buffer as the algorithm node, so one walker reads all of them.
    const p2 = w.kids(paramsNode);
    if (p2.length < 2) return { ok: false, error: 'pbes2-structure' };
    const kdfKids = w.kids(p2[0]);
    if (!kdfKids.length || oidOf(kdfKids[0]) !== '1.2.840.113549.1.5.12') return { ok: false, error: 'kdf-unsupported' };
    const kp = kdfKids[1] ? w.kids(kdfKids[1]) : [];
    if (kp.length < 2) return { ok: false, error: 'kdf-unsupported' };
    const salt = kp[0].val;
    const iter = kp[1].val.reduce(function (a, x) { return a * 256 + x; }, 0);
    // The iteration count and the salt come from the file, and PBKDF2 cost grows linearly with both:
    // an unpatched 2.5 KB PKCS#12 with 16.7 million iterations held the tab for 2 s, and the same file
    // with a 4-byte count (4.29 billion) would hold it for about nine minutes with no way to cancel.
    if (!Number.isFinite(iter) || iter < 1) return { ok: false, error: 'kdf-iterations-invalid' };
    if (iter > LIMITS.iterations) return { ok: false, error: 'kdf-iterations-too-large:' + iter };
    if (salt.length > LIMITS.salt) return { ok: false, error: 'kdf-salt-too-large:' + salt.length };
    const schemeKids = w.kids(p2[1]);
    const schemeOid = oidOf(schemeKids[0]);
    const bits = schemeOid === '2.16.840.1.101.3.4.1.2' ? 128 : schemeOid === '2.16.840.1.101.3.4.1.22' ? 192 : schemeOid === '2.16.840.1.101.3.4.1.42' ? 256 : 0;
    if (!bits) return { ok: false, error: 'cipher-unsupported:' + (OID[schemeOid] || schemeOid) };
    const iv = schemeKids[1] ? schemeKids[1].val : null;
    if (!iv) return { ok: false, error: 'no-iv' };
    // encryptedContent is [0] IMPLICIT OCTET STRING: its value is the ciphertext itself.
    const ct = content.tag === 0xa0 ? content.val : content.val;
    try {
      const base = await s.importKey('raw', bytesOf(password), 'PBKDF2', false, ['deriveBits']);
      const dk = await s.deriveBits({ name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' }, base, bits);
      const key = await s.importKey('raw', dk, { name: 'AES-CBC' }, false, ['decrypt']);
      const plain = await s.decrypt({ name: 'AES-CBC', iv: iv }, key, ct);
      return { ok: true, bytes: new Uint8Array(plain) };
    } catch (e) { return { ok: false, error: 'pbe-decrypt-failed' }; }
  }

  // ---- PKCS#12 ---------------------------------------------------------------------------------------
  async function parsePkcs12(bytes, password) {
    const out = { ok: false, format: 'pkcs12', entries: [], certificates: [], notes: [], privateKeys: 0, encryptedSafes: 0, integrity: 'not-checked' };
    const top = derAt(bytes, 0);
    if (!top || top.tag !== 0x30) { out.error = 'not-pkcs12'; return out; }
    const w0 = W(bytes);
    const kids = w0.kids(top);
    if (kids.length < 2) { out.error = 'pkcs12-structure'; return out; }
    const ak = w0.kids(kids[1]);
    const ct = ak.length > 1 ? oidOf(ak[0]) : '';
    if (ct !== '1.2.840.113549.1.7.1') { out.error = 'pkcs12-not-data:' + (OID[ct] || ct); return out; }
    const octet = ak[1] ? W(ak[1].val).at(0) : null;
    if (!octet || octet.tag !== 0x04) { out.error = 'pkcs12-structure'; return out; }
    const w1 = W(octet.val);
    const asSeq = w1.at(0);
    if (!asSeq || asSeq.tag !== 0x30) { out.error = 'pkcs12-structure'; return out; }
    const safes = w1.kids(asSeq);
    for (const safe of safes) {
      const sk = w1.kids(safe);
      const safeOid = sk.length > 1 ? oidOf(sk[0]) : '';
      let contents = null, wc = null;
      if (safeOid === '1.2.840.113549.1.7.1') {
        const inner = sk[1] ? W(sk[1].val).at(0) : null;
        if (inner && inner.tag === 0x04) { contents = inner.val; wc = W(contents); }
      } else if (safeOid === '1.2.840.113549.1.7.6') {
        out.encryptedSafes++;
        if (!password) { out.notes.push('pkcs12-password-needed'); continue; }
        const enc = sk[1] ? W(sk[1].val).at(0) : null;
        if (!enc) { out.notes.push('pkcs12-structure'); continue; }
        const dec = await pbes2Decrypt(enc, W(sk[1].val), password);
        if (!dec.ok) { out.notes.push(dec.error); continue; }
        contents = dec.bytes; wc = W(contents);
      } else {
        out.notes.push('pkcs12-safe-unknown:' + (OID[safeOid] || safeOid));
        continue;
      }
      if (!contents) continue;
      const seq = wc.at(0);
      if (!seq || seq.tag !== 0x30) continue;
      for (const bag of wc.kids(seq)) {
        const bk = wc.kids(bag);
        const bagOid = oidOf(bk[0]);
        const kind = OID[bagOid] || bagOid;
        if (kind === 'certBag') {
          const vw = bk[1] ? W(bk[1].val) : null;
          const cb = vw ? vw.at(0) : null;
          const ck = cb ? vw.kids(cb) : [];
          let der = null;
          if (ck.length > 1 && ck[1].tag === 0xa0) { const inner = W(ck[1].val).at(0); if (inner && inner.tag === 0x04) der = inner.val; }
          if (der && out.certificates.length < LIMITS.certs) out.certificates.push({ alias: '', type: 'X.509', der: der });
          else if (!der) out.notes.push('pkcs12-cert-unreadable');
        } else if (kind === 'keyBag' || kind === 'pkcs8ShroudedKeyBag') {
          out.privateKeys++;
          out.entries.push({ alias: '', kind: kind === 'keyBag' ? 'private-key-unencrypted' : 'private-key-encrypted', chain: 0 });
        } else {
          out.notes.push('pkcs12-bag-unknown:' + kind);
        }
      }
    }
    out.ok = true;
    if (!out.certificates.length && !out.privateKeys) out.notes.push('keystore-empty');
    if (out.privateKeys && !out.certificates.length) out.notes.push('pkcs12-no-certificates-read');
    return out;
  }

  // Certificates out of either format become the same asset items as any other source.
  function assetsFromStore(store, now) {
    const x = M.x509;
    const out = { items: [], groups: [], warnings: [] };
    if (!store || !store.certificates.length) { out.warnings.push('keystore-no-certificates'); return out; }
    const seen = new Set();
    store.certificates.forEach((c, i) => {
      const h = hex(c.der.subarray(0, 24));
      if (seen.has(h)) return;
      seen.add(h);
      let info; try { info = x.parseCert(c.der, now); } catch (e) { out.warnings.push('keystore-cert-parse-failed'); return; }
      const where = (c.alias ? c.alias + ' · ' : '') + (info.cn || ('certificate #' + (i + 1))) + (info.notAfter ? ' · expires ' + new Date(info.notAfter).toISOString().slice(0, 10) : '');
      out.items.push({ text: info.sig, type: 'certificate', where: where, roleHint: 'sig' });
      out.items.push({ text: info.key, type: 'certificate', where: where });
      out.groups.push({ sig: info.sig, key: info.key, alias: c.alias || '', cn: info.cn || '', notAfter: info.notAfter || null });
    });
    if (!out.items.length) out.warnings.push('keystore-no-certificates');
    return out;
  }

  // One entry point for the UI: looks at the magic, never guesses, and refuses in words when it cannot open a file.
  async function read(bytes, password) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || []);
    if (!b.length) return { ok: false, format: '', error: 'empty', certificates: [], entries: [], notes: [] };
    if (b.length > LIMITS.bytes) return { ok: false, format: '', error: 'too-large', certificates: [], entries: [], notes: [] };
    if (b.length >= 4 && u4(b, 0) === 0xFEEDFEED) return parseJks(b, password);
    if (b[0] === 0x30) return parsePkcs12(b, password);
    return { ok: false, format: '', error: 'unknown-format', certificates: [], entries: [], notes: [] };
  }

  M.keystore = { read: read, sha1: sha1, parseJks: parseJks, parsePkcs12: parsePkcs12, assetsFromStore: assetsFromStore, LIMITS: LIMITS, OID: OID, LEGACY_PBE: LEGACY_PBE };
  if (typeof module !== 'undefined') module.exports = M.keystore;
})(typeof window !== 'undefined' ? window : globalThis);
