// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// X.509 certificate analyzer (roadmap phase 1.2). Parses PEM certificates client-side with a
// bounded, dependency-free DER walker: signature algorithm, public key algorithm + size/curve,
// validity dates, CN, SAN hostnames, CA flag. Private keys are refused upstream (parsers.SECRET);
// nothing here reads or keeps key material.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const OID = {
    '1.2.840.113549.1.1.1': 'rsaEncryption', '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
    '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
    '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption', '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption', '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
    '1.2.840.10045.2.1': 'id-ecPublicKey', '1.2.840.10045.3.1.7': 'P-256', '1.3.132.0.34': 'P-384', '1.3.132.0.35': 'P-521',
    '1.2.840.10045.4.3.1': 'ecdsa-with-SHA224', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384', '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
    '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
    '1.2.840.10040.4.1': 'DSA', '1.2.840.10040.4.3': 'dsa-with-sha1',
    '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
    '2.5.4.3': 'CN'
  };

  // Minimal DER TLV walker over a Uint8Array. Bounded: depth 12, 4000 nodes, lengths checked.
  function derWalker(b) {
    let nodes = 0;
    function tlv(pos, depth) {
      if (++nodes > 4000) throw new Error('too-many-nodes');
      if (depth > 12) throw new Error('too-deep');
      if (pos + 2 > b.length) throw new Error('truncated');
      const tag = b[pos]; let len = b[pos + 1], hdr = 2;
      if (len & 0x80) {
        const n = len & 0x7f; if (n < 1 || n > 4 || pos + 2 + n > b.length) throw new Error('bad-length');
        len = 0; for (let i = 0; i < n; i++) len = len * 256 + b[pos + 2 + i]; hdr = 2 + n;
      }
      const start = pos + hdr, end = start + len;
      if (len < 0 || end > b.length) throw new Error('bad-length');
      return { tag, start, end, hdr };
    }
    function children(t, depth) {
      const out = []; let p = t.start;
      while (p < t.end) { const c = tlv(p, depth + 1); out.push(c); p = c.end; }
      if (p !== t.end) throw new Error('misaligned');
      return out;
    }
    return { tlv, children, slice: t => b.subarray(t.start, t.end) };
  }

  function oidOf(w, t) {
    const s = w.slice(t); if (!s.length) throw new Error('empty-oid');
    const parts = [Math.floor(s[0] / 40), s[0] % 40]; let v = 0;
    for (let i = 1; i < s.length; i++) {
      v = v * 128 + (s[i] & 0x7f);
      if (!(s[i] & 0x80)) { parts.push(v); v = 0; }
    }
    return parts.join('.');
  }
  const ascii = (w, t) => Array.from(w.slice(t)).map(c => (c >= 32 && c < 127) ? String.fromCharCode(c) : ' ').join('').replace(/\s+/g, ' ').trim();
  function timeOf(w, t) {
    const s = w.slice(t), str = Array.from(s).map(c => String.fromCharCode(c)).join('');
    let m;
    if (t.tag === 0x17) { // UTCTime YYMMDDHHMMSSZ
      m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z/.exec(str); if (!m) return null;
      const yy = +m[1]; return Date.UTC(yy >= 50 ? 1900 + yy : 2000 + yy, +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    }
    if (t.tag === 0x18) { // GeneralizedTime YYYYMMDDHHMMSSZ
      m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})Z/.exec(str); if (!m) return null;
      return Date.UTC(+m[1], +m[2] - 1, +m[3], +m[4], +m[5], +m[6]);
    }
    return null;
  }
  function cnOf(w, name) {
    // RDNSequence: SETs of SEQ{ OID, value }. Returns the first CN value, printable.
    try {
      for (const set of w.children(name, 1)) for (const atv of w.children(set, 2)) {
        const pair = w.children(atv, 3);
        if (pair.length >= 2 && pair[0].tag === 0x06 && oidOf(w, pair[0]) === '2.5.4.3') return ascii(w, pair[1]).slice(0, 80);
      }
    } catch (e) {}
    return '';
  }
  function intBits(bytes) {
    let i = 0; while (i < bytes.length && bytes[i] === 0) i++;
    if (i >= bytes.length) return 0;
    const lead = bytes[i];
    return (bytes.length - i - 1) * 8 + (32 - Math.clz32(lead));
  }

  // Parses one DER certificate. Returns { sig, key, cn, sans, ca, notBefore, notAfter }.
  function parseCert(bytes) {
    const w = derWalker(bytes);
    const cert = w.tlv(0, 0);
    if (cert.tag !== 0x30 || cert.end !== bytes.length) throw new Error('not-a-certificate');
    const top = w.children(cert, 0);
    if (top.length < 2) throw new Error('short-certificate');
    const tbs = top[0];
    const sigAlgOuter = top[1];
    const sigOid = oidOf(w, w.children(sigAlgOuter, 1)[0]);
    const kids = w.children(tbs, 1);
    let i = 0;
    if (kids[i] && kids[i].tag === 0xa0) i++; // [0] version
    i++; // serial
    i++; // tbs signature alg (same as outer)
    const issuer = kids[i++];
    const validity = kids[i++];
    const subject = kids[i++];
    const spki = kids[i++];
    const vt = w.children(validity, 2);
    const notBefore = timeOf(w, vt[0]), notAfter = timeOf(w, vt[1]);
    const sk = w.children(spki, 2);
    const algKids = w.children(sk[0], 3);
    const keyOid = oidOf(w, algKids[0]);
    let key = OID[keyOid] || 'OID ' + keyOid;
    const keyAlg = keyOid;
    if (keyOid === '1.2.840.113549.1.1.1') { // RSA: modulus length from the BIT STRING's inner SEQ
      const bs = w.slice(sk[1]);
      const inner = derWalker(bs[0] === 0 ? bs.subarray(1) : bs);
      const seq = inner.tlv(0, 0);
      const nums = inner.children(seq, 0);
      const bits = intBits(inner.slice(nums[0]));
      if (bits) key += ' ' + bits;
    } else if (keyOid === '1.2.840.10045.2.1') { // EC: curve OID is the params element
      if (algKids[1] && algKids[1].tag === 0x06) { const cv = OID[oidOf(w, algKids[1])]; if (cv) key = 'id-ecPublicKey ' + cv; }
    }
    // extensions: SAN hostnames and basicConstraints CA flag
    const sans = []; let ca = false;
    for (let k = i; k < kids.length; k++) {
      if (kids[k].tag !== 0xa3) continue;
      let exts; try { exts = w.children(w.children(kids[k], 2)[0], 3); } catch (e) { continue; }
      for (const ext of exts) {
        let parts; try { parts = w.children(ext, 4); } catch (e) { continue; }
        if (!parts.length || parts[0].tag !== 0x06) continue;
        const eo = oidOf(w, parts[0]);
        const val = parts[parts.length - 1]; // OCTET STRING wrapping the extension body
        if (val.tag !== 0x04) continue;
        try {
          const w2 = derWalker(w.slice(val));
          const body = w2.tlv(0, 0);
          if (eo === '2.5.29.17') { // SAN: GeneralNames; dNSName is context tag [2] = 0x82
            w2.children(body, 0).forEach(g => { if (g.tag === 0x82 && sans.length < 16) sans.push(ascii(w2, g).slice(0, 80)); });
          } else if (eo === '2.5.29.19') { // basicConstraints: SEQ { BOOLEAN ca }
            const bc = w2.children(body, 0);
            if (bc.length && bc[0].tag === 0x01) ca = w2.slice(bc[0])[0] !== 0;
          }
        } catch (e) {}
      }
    }
    // issuer: the CN of the issuing CA, read from the same DER. Additive; nothing else reads it yet.
    let issuerCn = '';
    try { issuerCn = cnOf(w, issuer) || ''; } catch (e) { issuerCn = ''; }
    return { sig: OID[sigOid] || 'OID ' + sigOid, sigOid, key, keyOid, cn: cnOf(w, subject), issuer: issuerCn, sans, ca, notBefore, notAfter };
  }

  const clean = s => String(s || '').replace(/[^A-Za-z0-9._* -]/g, '').trim().slice(0, 80);

  // Parses every PEM certificate in `text`. now = ms epoch for expiry math (injectable for tests).
  // Returns { items, warnings, certs } or null when no PEM block is present.
  function parsePemAll(text, now) {
    const blocks = [...String(text).matchAll(/-----BEGIN CERTIFICATE-----\s*([A-Za-z0-9+/=\s]+?)\s*-----END CERTIFICATE-----/g)];
    if (!blocks.length) return null;
    now = now == null ? Date.now() : now;
    const out = { items: [], warnings: [], certs: [] };
    blocks.slice(0, 100).forEach((m, bi) => {
      const b64 = m[1].replace(/\s+/g, '');
      if (b64.length > 700000) { out.warnings.push('cert-too-large'); return; }
      let bin; try { bin = atob(b64); } catch (e) { out.warnings.push('cert-bad-base64'); return; }
      const bytes = new Uint8Array(bin.length); for (let k = 0; k < bin.length; k++) bytes[k] = bin.charCodeAt(k);
      let info; try { info = parseCert(bytes); } catch (e) { out.warnings.push('cert-parse-failed'); return; }
      out.certs.push(info);
      const cn = clean(info.cn) || ('certificate #' + (bi + 1));
      const where = 'cert ' + cn + (info.ca ? ' (CA)' : '') + (info.sans.length ? ' · ' + info.sans.slice(0, 3).map(clean).join(', ') : '');
      // certKey and issuer are additive: they let the blast-radius page join the two items of one certificate and name its CA. where is the certificate's own name here, not a host.
      const certKey = 'pem#' + bi, issuer = clean(info.issuer);
      out.items.push({ text: info.sig, type: 'certificate', where, roleHint: 'sig', certKey, issuer, whereIsCert: true });
      out.items.push({ text: info.key, type: 'certificate', where, certKey, issuer, whereIsCert: true });
      if (info.notAfter != null) {
        const days = Math.ceil((info.notAfter - now) / 86400000);
        if (days < 0) out.warnings.push('cert-expired:' + cn);
        else if (days <= 30) out.warnings.push('cert-expiring:' + days + ' · ' + cn);
      }
    });
    if (blocks.length > 100) out.warnings.push('too-many-certs');
    return out;
  }

  M.x509 = { parsePemAll, parseCert, OID };
})(typeof window !== 'undefined' ? window : globalThis);
