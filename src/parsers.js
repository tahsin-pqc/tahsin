// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Input parsers: CycloneDX CBOM, testssl JSON, openssl / testssl / sslscan text, plain list.
// Every parser returns { mode, items:[{text,type,where,roleHint?}], warnings:[code], errors:[code] }. Codes are translated by the UI.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const P = M.core;
  const LIMITS = { maxBytes: 2 * 1024 * 1024, lineChars: 4096, maxFileText: 32 * 1024 * 1024, maxItems: 20000, exts: ['xml', 'json', 'txt', 'log', 'csv', 'cbom', 'out', 'md', 'text', 'pem', 'crt', 'cer', 'conf', 'cnf', 'cfg', 'key', 'yaml', 'yml', 'ini', ''] };
  // maxBytes = pasted text. maxFileText = JSON/XML FILES (read fully, then parsed; the parse, not
  // the read, is the memory cost). Line-oriented file formats stream with no size cap (src/stream.js).
  const TEXT_EXT = ['txt', 'log', 'csv', 'out', 'md', 'text', 'pem', 'crt', 'cer', 'conf', 'cnf', 'cfg', 'key', 'yaml', 'yml', 'ini', ''], STRUCT_EXT = ['json', 'xml', 'cbom'];
  const SUPPORTED_CDX = ['1.6', '1.7'];
  // The older IBM CBOM dialect, published as a CycloneDX 1.4 extension at github.com/IBM/CBOM. It is
  // read, not refused: Santander's cryptobom-forge is the only bank-authored CBOM generator found in
  // the wild and it writes this dialect, so a bank's own artifact has to go through the same path a
  // CycloneDX file takes. The version is the only one the schema was published for; a document that
  // claims CBOM with another one is refused by name rather than read as if it were this one.
  const IBM_CBOM_VERSION = '1.4-cbom-1.0';
  const IBM_ASSET_TYPES = ['algorithm', 'certificate', 'protocol', 'relatedCryptoMaterial'];
  const isIbmCbom = d => /^cbom$/i.test(String((d && d.bomFormat) || ''));
  const TOK = /TLS_[A-Z0-9_]+|(?:ECDHE|DHE|ECDH|DH)-[A-Z0-9-]+|DES-CBC3-SHA|[A-Za-z0-9]{1,64}WithRSA\w{0,32}|ecdsa-with-SHA\d+|rsaEncryption|id-ecPublicKey|TLSv?1\.\d|SSLv\d|X25519\w*|secp\d+r1|prime256v1|ML-?KEM-?\d*|Kyber\d*|ML-?DSA-?\d*|Dilithium\d*|SLH-?DSA\S*|AES-?(?:128|192|256)-?[A-Z0-9-]*|CHACHA20-POLY1305|SHA-?(?:1|224|256|384|512)\b|MD5/gi;
  // Lines that say something is absent or safe must not create findings ("SSLv2 not offered (OK)", sslscan "disabled").
  const NEG = /(not offered|\bno [a-z ]{0,20}offered|\bdisabled\b|not vulnerable|not supported|not present|\bno support|\bno (?:ssl|tls)v?\d)/i;
  const PROTO_ID = { SSLv2: 'SSLv2', SSLv3: 'SSLv3', TLS1: 'TLSv1.0', TLS1_1: 'TLSv1.1', TLS1_2: 'TLSv1.2', TLS1_3: 'TLSv1.3' };
  // Best-effort secret patterns (not a guarantee): PEM/OpenSSH private keys, common provider tokens, secret-like JSON fields, key=value assignments.
  // JWTs are NOT secrets here: they are audited by header algorithm and discarded (see jwtItems), never stored.
  const SECRET = new RegExp([
    '-----BEGIN [A-Z ]*PRIVATE KEY-----', '-----BEGIN PGP PRIVATE KEY BLOCK-----',
    '\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b', '\\bgh[pousr]_[A-Za-z0-9]{30,}', '\\bgithub_pat_[A-Za-z0-9_]{30,}', '\\bxox[abprs]-[A-Za-z0-9-]{10,}', '\\bAIza[0-9A-Za-z_-]{30,}', '\\bsk_(?:live|test)_[0-9A-Za-z]{16,}', '\\bsk-[A-Za-z0-9]{32,}',
    '"(?:private[_-]?key|password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)"\\s*:\\s*"[^"]{4,}"',
    '(?:^|[\\s;,])(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\\s*[=:]\\s*[^\\s"\']{6,}'
  ].join('|'), 'im');

  // ---- JWT / JWK audit (never keeps tokens) ----
  // A JWT is three base64url segments; the header alone is decoded for its "alg" and the token is
  // then dropped. The payload and signature are never copied into items, wheres, notices or logs.
  const JWTPAT = /\beyJ[A-Za-z0-9_-]{2,4000}\.[A-Za-z0-9_-]{0,4000}\.[A-Za-z0-9_-]{0,4000}/g;
  // base64url padding: a length of 2 mod 4 needs two '=' and 3 mod 4 needs one. '==='.slice(p) gave a
  // single '=' for p=2, so atob() refused the string and every header of that length was counted as
  // an unreadable header instead of having its alg read (a quarter of all header lengths).
  function b64url(s) {
    s = String(s).replace(/-/g, '+').replace(/_/g, '/'); const p = s.length % 4;
    if (p === 2) s += '=='; else if (p === 3) s += '=';
    try { return atob(s); } catch (e) { return null; }
  }
  // Returns the alg string, or null when the header cannot be decoded as JSON.
  function jwtAlgOf(tok) {
    const h = String(tok).split('.')[0];
    if (!h || h.length > 4000) return null;
    const raw = b64url(h); if (raw == null) return null;
    let o; try { o = JSON.parse(raw); } catch (e) { return null; }
    const a = o && typeof o.alg === 'string' ? o.alg : null;
    return a && /^[A-Za-z0-9_-]{1,24}$/.test(a) ? a : null;
  }
  const JWS = { RS256: 'RSA-SHA256 signature', RS384: 'RSA-SHA384 signature', RS512: 'RSA-SHA512 signature', PS256: 'RSA-PSS-SHA256 signature', PS384: 'RSA-PSS-SHA384 signature', PS512: 'RSA-PSS-SHA512 signature', ES256: 'ECDSA P-256 signature', ES384: 'ECDSA P-384 signature', ES512: 'ECDSA P-521 signature', EdDSA: 'Ed25519 signature', HS256: 'HMAC-SHA-256 symmetric', HS384: 'HMAC-SHA-384 symmetric', HS512: 'HMAC-SHA-512 symmetric' };
  function jwsText(alg) {
    if (alg === 'none') return 'JWT none (unsigned JWT, alg "none")';
    const m = JWS[alg];
    return m ? 'JWT ' + alg + ' (' + m + ')' : 'JWT ' + String(alg).replace(/[^A-Za-z0-9_-]/g, '').slice(0, 24);
  }
  // Aggregated items: one per distinct alg with the token count in `where`. No token material anywhere.
  function jwtItems(map, bad) {
    const out = [];
    for (const [alg, n] of map) out.push({ text: jwsText(alg), type: 'key', where: 'JWT header alg · ' + n + ' token(s); tokens discarded after reading the header, never stored' });
    if (bad) out.push({ text: 'JWT (unreadable header)', type: 'key', where: bad + ' token(s) with an undecodable header; discarded' });
    return out;
  }
  // The pattern rescans up to 4000 characters from every "eyJ" start, and '-' both sits inside the
  // character class and counts as a word boundary, so a line of "eyJ-" costs about a thousand steps
  // per byte: 1 MB took ~2 s of blocked main thread, and a streamed file has no size cap (a 16 MB
  // line, the maximum a single line may be, took about half a minute). A maximal token is 12 KB, so
  // the scan is confined to a fixed window per line and the rest of the line is left as it was.
  const JWT_WINDOW = 16 * 1024;
  function collectJwt(state, line) {
    if (line.indexOf('eyJ') < 0) return line;
    const scan = m => { const a = jwtAlgOf(m); if (a === null) state.jwtBad++; else state.jwt.set(a, (state.jwt.get(a) || 0) + 1); return ' '; };
    if (line.length <= JWT_WINDOW) return line.replace(JWTPAT, scan);
    if (line.indexOf('eyJ', JWT_WINDOW) >= 0 && !state.jwtCut) {
      state.jwtCut = true;
      if (state.warnings) state.warnings.push('jwt-scan-truncated');
    }
    return line.slice(0, JWT_WINDOW).replace(JWTPAT, scan) + line.slice(JWT_WINDOW);
  }
  const cleanTok = (v, n) => String(v == null ? '' : v).replace(/[^A-Za-z0-9_.-]/g, '').slice(0, n || 24);
  // JWK public metadata only: kty/crv/RSA bit length. n/e/x/y/k values are never copied out.
  function jwkName(k) {
    const kty = String(k.kty || '');
    if (kty === 'RSA') {
      const n = typeof k.n === 'string' ? k.n : '';
      if (n.length >= 100) { const bits = Math.floor(n.length * 3 / 4) * 8; return 'JWK RSA ' + bits; }
      return 'JWK RSA';
    }
    if (kty === 'EC') { const c = cleanTok(k.crv); return c ? 'JWK EC ' + c : 'JWK EC'; }
    if (kty === 'OKP') { const c = cleanTok(k.crv); return c ? 'JWK ' + c : 'JWK OKP'; }
    if (kty === 'oct') return 'JWK symmetric key (oct)';
    return 'JWK kty ' + (cleanTok(kty, 16) || 'unknown');
  }
  function jwksItems(data) {
    const keys = Array.isArray(data.keys) ? data.keys : (data && typeof data.kty === 'string' ? [data] : null);
    if (!keys || !keys.some(k => k && typeof k.kty === 'string')) return null;
    const seen = new Map();
    keys.slice(0, 5000).forEach(k => { if (!k || typeof k.kty !== 'string') return; const nm = jwkName(k); seen.set(nm, (seen.get(nm) || 0) + 1); });
    return [...seen].map(([nm, n]) => ({ text: nm, type: 'key', where: 'JWKS public metadata' + (n > 1 ? ' · ' + n + ' keys' : '') + '; key material never read' }));
  }

  // One line of the text scanner. state = { out, lastRsa, jwt, jwtBad }; nextLine is used for the
  // testssl "heading then ' - ' beneath" rule. Kept separate so the streaming reader
  // (src/stream.js) gets byte-for-byte identical results to the whole-text path.
  function textScanLine(state, line, nextLine) {
    line = collectJwt(state, line); // the JWT audit reads the whole line, however long it is
    // Everything below is classification, and it reads at most LIMITS.lineChars of the line. The
    // algorithm pattern was quadratic on a long run of word characters: one pasted 324,711-character
    // line among ordinary testssl output cost 42 seconds in a browser tab (scripts/fuzz-parsers.js,
    // seed 1, iteration 118). The cap is reported with the line's full length, because the tool has to
    // say what it did not analyse rather than read less than it appears to.
    if (line.length > LIMITS.lineChars) line = line.slice(0, LIMITS.lineChars);
    const out = state.out;
    // testssl lists a protocol heading with " - " beneath it when nothing is offered
    if (/^\s*(SSLv\d|TLSv?1(\.\d)?)\b[^:]*$/i.test(line) && String(nextLine || '').trim() === '-') return;
    if (/make sure you don't use|enabled services/i.test(line)) return;
    const pk = line.match(/Public-Key:\s*\((\d+)\s*bit\)/i) || line.match(/RSA Key Strength:\s*(\d+)/i) || line.match(/Server key size\s+RSA\s+(\d+)\s*bits/i);
    if (NEG.test(line)) return;
    const pm = line.match(/^\s*(SSLv2|SSLv3|TLS 1(?:\.[123])?)\s+offered/i);
    if (pm) { const n = pm[1].replace(/^TLS 1$/i, 'TLSv1.0').replace(/^TLS (1\.[123])$/i, 'TLSv$1'); out.push({ text: n, type: 'protocol', where: '' }); return; }
    if (pk && state.lastRsa) { state.lastRsa.text += ' ' + pk[1]; state.lastRsa = null; return; }
    if (pk && /Server key size|RSA Key Strength/i.test(line) && !state.lastRsa) { out.push({ text: 'rsaEncryption ' + pk[1], type: 'certificate', where: '' }); return; }
    (line.match(TOK) || []).forEach(m => {
      const it = { text: m, type: /with/i.test(m) ? 'certificate' : /^tls_|-/i.test(m) && /cbc|gcm|sha|chacha/i.test(m) ? 'cipher suite' : /^(tls|ssl)v?\d/i.test(m) ? 'protocol' : /with|encryption|publickey/i.test(m) ? 'certificate' : 'algorithm', where: '' };
      out.push(it); state.lastRsa = /^rsaencryption$/i.test(m) ? it : null;
    });
  }
  // Stateful streaming scanner: push lines, end() flushes and returns items.
  function createTextScan() {
    const state = { out: [], lastRsa: null, jwt: new Map(), jwtBad: 0, jwtCut: false, warnings: [], longLines: 0, longestLine: 0 }; let prev = null;
    return {
      push(line) {
        if (line.length > LIMITS.lineChars) { state.longLines++; if (line.length > state.longestLine) state.longestLine = line.length; }
        if (prev !== null) textScanLine(state, prev, line); prev = line;
      },
      count() { return state.out.length; },
      end() {
        if (prev !== null) { textScanLine(state, prev, ''); prev = null; }
        state.out.push(...jwtItems(state.jwt, state.jwtBad));
        state.out.warnings = state.warnings; // scan notices (e.g. jwt-scan-truncated) travel with the items
        if (state.longLines) { state.out.skippedLines = state.longLines; state.out.longestLine = state.longestLine; }
        return state.out;
      }
    };
  }
  function textScanLines(iter) { const s = createTextScan(); for (const line of iter) s.push(line); return s.end(); }
  function textScan(input) { return textScanLines(String(input).split(/\r?\n/)); }


  // nmap -oX XML (client-side, no DOM parser, no network). nmap itself runs on the user's machine; this only reads its XML.
  // DOCTYPE, ENTITY and CDATA are refused (XXE and entity-expansion defence). Only the five predefined entities are decoded.
  function xmlTree(text) {
    const src = text.replace(/<\?[\s\S]*?\?>/g, '').replace(/<!--[\s\S]*?-->/g, '');
    const root = { tag: '#root', attrs: {}, kids: [], text: '' }, stack = [root];
    const dec = v => String(v).replace(/&(lt|gt|quot|apos|amp);/g, (m, n) => ({ lt: '<', gt: '>', quot: '"', apos: "'", amp: '&' }[n]));
    const re = /<(\/?)([A-Za-z_][\w:.-]*)((?:\s+[\w:.-]+\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>|([^<]+)/g; let m, n = 0, pos = 0;
    while ((m = re.exec(src))) {
      if (m.index !== pos) throw new Error('junk'); pos = re.lastIndex;
      if (++n > 400000) throw new Error('too-many-nodes');
      if (m[5] !== undefined) { stack[stack.length - 1].text += dec(m[5]); continue; }
      if (m[1]) { if (stack.length > 1 && stack[stack.length - 1].tag === m[2]) stack.pop(); else throw new Error('mismatch'); continue; }
      const attrs = {}; (m[3] || '').replace(/([\w:.-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')/g, (a, k, v1, v2) => { attrs[k] = dec(v1 !== undefined ? v1 : v2); return ''; });
      const node = { tag: m[2], attrs, kids: [], text: '' }; stack[stack.length - 1].kids.push(node);
      if (!m[4]) { stack.push(node); if (stack.length > 60) throw new Error('too-deep'); }
    }
    if (stack.length !== 1 || !root.kids.length) throw new Error('unclosed');
    if (pos !== src.length) throw new Error('trailing');
    return root.kids[0];
  }
  const kids = (n, tag) => n.kids.filter(k => k.tag === tag);
  const TLSV = { SSLv3: 'SSLv3', 'TLSv1.0': 'TLSv1.0', 'TLSv1.1': 'TLSv1.1', 'TLSv1.2': 'TLSv1.2', 'TLSv1.3': 'TLSv1.3' };
  function nmapScan(text) {
    const res = { mode: 'nmap-xml', items: [], warnings: [], errors: [] };
    // nmap itself writes the bare line <!DOCTYPE nmaprun> (no internal subset). That one line is allowed; any other DOCTYPE is refused.
    text = text.replace(/<!DOCTYPE\s+nmaprun\s*>/, '');
    if (/<!\s*(DOCTYPE|ENTITY)|<!\[CDATA\[/i.test(text)) { res.mode = 'error'; res.errors.push('xml-doctype'); return res; }
    let root; try { root = xmlTree(text); } catch (e) { res.mode = 'error'; res.errors.push('bad-xml'); return res; }
    if (root.tag !== 'nmaprun') { res.mode = 'error'; res.errors.push('not-nmap'); return res; }
    let tlsNoScript = 0;
    kids(root, 'host').forEach(h => {
      const a = kids(h, 'address')[0], addr = (a && a.attrs.addr) || '?';
      kids(kids(h, 'ports')[0] || { kids: [] }, 'port').forEach(pt => {
        const st = kids(pt, 'state')[0]; if (!st || st.attrs.state !== 'open') return;
        const where = addr + ':' + (pt.attrs.portid || '?'), sv = kids(pt, 'service')[0], scripts = kids(pt, 'script');
        const enums = scripts.filter(x => x.attrs.id === 'ssl-enum-ciphers'), certs = scripts.filter(x => x.attrs.id === 'ssl-cert');
        const isTls = (sv && (sv.attrs.tunnel === 'ssl' || /^(https|ssl)/.test(sv.attrs.name || ''))) || enums.length || certs.length;
        if (isTls && !enums.length && !certs.length) tlsNoScript++;
        enums.forEach(sc => kids(sc, 'table').forEach(vt => {
          const v = TLSV[vt.attrs.key]; if (!v) return;
          res.items.push({ text: v, type: 'protocol', where });
          kids(vt, 'table').filter(t => t.attrs.key === 'ciphers').forEach(ct => kids(ct, 'table').forEach(c => {
            const nm = kids(c, 'elem').find(e => e.attrs.key === 'name'); const name = nm && nm.text.trim();
            if (name && /^[A-Za-z0-9_.-]{3,80}$/.test(name)) res.items.push({ text: name, type: 'cipher suite', where });
          }));
        }));
        certs.forEach(sc => {
          const pk = kids(sc, 'table').find(t => t.attrs.key === 'pubkey'), el = (n, k) => { const e = n && kids(n, 'elem').find(x => x.attrs.key === k); return e ? e.text.trim() : ''; };
          const sig = el(sc, 'sig_algo') || el(kids(sc, 'table').find(t => t.attrs.key === 'sig_algo') , 'name'), bits = el(pk, 'bits'), ty = el(pk, 'type');
          // certKey names the certificate (one per port here) and issuer is the issuing CA's commonName as the scan printed it. Both are additive; the blast-radius page reads them.
          const isu = el(kids(sc, 'table').find(t => t.attrs.key === 'issuer'), 'commonName').replace(/[^A-Za-z0-9._* -]/g, '').trim().slice(0, 80), certKey = where + '#cert';
          if (/^[A-Za-z0-9-]{3,60}$/.test(sig)) res.items.push({ text: sig, type: 'certificate', where, roleHint: 'sig', certKey, issuer: isu });
          if (/^(rsa|ec|dsa)$/i.test(ty) && /^\d{2,5}$/.test(bits)) res.items.push({ text: (ty.toLowerCase() === 'rsa' ? 'rsaEncryption ' : ty.toLowerCase() === 'ec' ? 'id-ecPublicKey ' : 'DSA ') + bits, type: 'certificate', where, certKey, issuer: isu });
        });
      });
    });
    if (tlsNoScript) res.warnings.push('nmap-no-tls-script');
    if (!res.items.length) res.warnings.push('no-assets');
    return res;
  }

  // Structural check of a CBOM in the older IBM dialect. Every failure names the field it found, because
  // "this document is broken" and "this document has no crypto in it" are different answers and only one
  // of them is worth acting on. A document that claims the dialect and is malformed is refused with the
  // reason; it is never read as far as an empty asset list, which would look like a clean result.
  function validateIbmCbom(d) {
    const w = [], e = [];
    // A value copied out of the document into a notice is cleaned first: the code travels to a terminal
    // and into a report, and a control character from a hand-edited file must not ride along.
    const shown = v => String(v).replace(/[^\x20-\x7e]/g, '').trim().slice(0, 40);
    const v = shown(d.specVersion == null ? '' : d.specVersion);
    if (v !== IBM_CBOM_VERSION) { e.push('cbom-1.0-version:' + (v || 'missing')); return { warnings: w, errors: e }; }
    // The schema requires version; the tree still reads a document without it, because every asset in
    // it is readable and refusing it would lose a real inventory over a bookkeeping field.
    if (d.version == null) w.push('no-doc-version');
    const bad = (code) => { e.push('cbom-1.0-malformed:' + code); return { warnings: w, errors: e }; };
    const walk = (list, depth) => {
      if (depth > 50) return '';
      for (const c of list) {
        if (!c || typeof c !== 'object' || Array.isArray(c)) return 'component';
        if (typeof c.name !== 'string' || !c.name.trim() || typeof c.type !== 'string' || !c.type.trim()) return 'component';
        const cp = c.cryptoProperties;
        if (cp === undefined || cp === null) {
          if (c.type === 'crypto-asset') return 'crypto-properties';
        } else {
          if (typeof cp !== 'object' || Array.isArray(cp)) return 'crypto-properties';
          const at = String(cp.assetType == null ? '' : cp.assetType);
          if (!IBM_ASSET_TYPES.includes(at)) return 'asset-type:' + (shown(at) || 'missing');
        }
        if (Array.isArray(c.components)) {
          const r = walk(c.components, depth + 1); if (r) return r;
        } else if (c.components !== undefined) return 'components';
      }
      return '';
    };
    if (d.components !== undefined && !Array.isArray(d.components)) return bad('components');
    if (Array.isArray(d.components)) { const r = walk(d.components, 0); if (r) return bad(r); }
    return { warnings: w, errors: e };
  }

  // Validate a CBOM. Returns warnings/errors; never throws.
  function validateCbom(d) {
    // Two dialects reach this reader. CycloneDX 1.6/1.7 is the current one; the older IBM dialect
    // (bomFormat "CBOM", specVersion "1.4-cbom-1.0") is the one Santander's cryptobom-forge writes,
    // and it is read on the same path rather than converted first. Anything else that calls itself a
    // CBOM is named, with the version it claims, instead of being reported as "not-cyclonedx".
    if (isIbmCbom(d)) return validateIbmCbom(d);
    const w = [], e = [];
    if (d.bomFormat !== 'CycloneDX') e.push('not-cyclonedx');
    else {
      const v = String(d.specVersion || '');
      if (!v) w.push('no-spec-version'); else if (!SUPPORTED_CDX.includes(v)) w.push('spec-version:' + v);
      if (!Array.isArray(d.components) && !Array.isArray(d.services)) w.push('no-components');
    }
    return { warnings: w, errors: e };
  }
  function countAssets(d) { let n = 0; const arr = x => Array.isArray(x) ? x : []; const walk = (c, k) => { if (!c || typeof c !== 'object' || k > 50) return; if (c.cryptoProperties) n++; arr(c.components).forEach(x => walk(x, k + 1)); }; arr(d.components).concat(arr(d.services)).forEach(x => walk(x, 0)); return n; }

  // Never throws: any unexpected input becomes the error code 'invalid-cbom'.
  // Scanner heading words ("Cipher:", "Public Key Algorithm:", "Protocols offered: A, B") are labels, not part of the asset name.
  // A protocol list becomes one line per version so each version is its own asset.
  function stripHeading(line) {
    const pl = /^\s*(?:Protocols? offered|Protocols|Supported protocols)\s*:\s*(.+)$/i.exec(line);
    if (pl) return pl[1].split(/[,\s]+/).filter(Boolean);
    const m = /^\s*(?:Ciphers?|Preferred|Accepted|Public Key Algorithm|Signature Algorithm|Key exchange group|Key exchange|Certificate)\s*:\s*(\S.*)$/i.exec(line);
    return [m && !/^\(/.test(m[1]) ? m[1].trim() : line];
  }
  // Input hygiene (L4): ANSI colour codes (testssl without --color 0) are stripped before parsing, a source that is
  // mostly non-printable bytes is refused instead of being read as a list of names, and a line only becomes an asset
  // when it names something recognisable. Prose, "null" and "[1,2,3]" used to arrive as fake assets with no notice.
  const ANSI = /\u001b\[[0-9;?]*[ -\/]*[@-~]/g;
  const CTRL = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f\ufffd]/g;
  function nonPrintableRatio(s) { const m = String(s).match(CTRL); return m ? m.length / String(s).length : 0; }
  const JSONLIT = /^(null|true|false|undefined|nan|none|n\/a|nil)$/i;
  // Names are short, contain letters (Latin or Arabic), and are not bare JSON literals or punctuation/numbers.
  function looksLikeName(s) {
    const v = String(s == null ? '' : s).trim();
    if (v.length < 2 || v.length > 200) return false;
    if (JSONLIT.test(v)) return false;
    if (!/[A-Za-z\u0600-\u06FF]/.test(v)) return false;
    return P.classify(v).status !== 'review';
  }
  // Keep only real names; report how many lines named nothing recognised.
  function nameItems(list) {
    const keep = [], drop = [];
    (list || []).forEach(i => (looksLikeName(i.text) ? keep : drop).push(i));
    return { keep, dropped: drop.length };
  }
  function parseSource(input, opts) {
    try { return parseSource0(input, opts); } catch (e) { return { mode: 'error', items: [], warnings: [], errors: ['invalid-cbom'] }; }
  }
  function parseSource0(input, opts) {
    opts = opts || {};
    const text = String(input == null ? '' : input);
    const res = { mode: 'list', items: [], warnings: [], errors: [] };
    if (!text.trim()) { res.errors.push('empty'); return res; }
    if (text.length > (opts.maxBytes || LIMITS.maxBytes)) { res.errors.push('too-large'); return res; }
    if (SECRET.test(text)) { res.errors.push('secret'); return res; }
    const clean = text.replace(ANSI, '');
    if (clean.length >= 256 && nonPrintableRatio(clean) > 0.02) { res.mode = 'error'; res.errors.push('binary-input'); return res; }
    const t = clean.trim();
    // JWT audit: read each token's header alg, drop the token, keep only the aggregated result.
    const jwtAcc = { jwt: new Map(), jwtBad: 0, jwtCut: false, warnings: res.warnings };
    const stripped = collectJwt(jwtAcc, clean);
    const jwtExtra = jwtItems(jwtAcc.jwt, jwtAcc.jwtBad);
    if (/^(<\?xml|<!--|<!|<nmaprun|<)/i.test(t)) return finish(nmapScan(stripped), jwtExtra);
    let data = null, jsonFailed = false;
    if (/^[\[{]/.test(t)) { try { data = JSON.parse(t); } catch (e) { jsonFailed = true; } }
    if (jsonFailed) { res.mode = 'error'; res.errors.push('invalid-json'); return res; }
    if (data && typeof data === 'object' && !Array.isArray(data)) {
      const jwks = jwksItems(data);
      if (jwks) {
        res.mode = 'jwks'; res.items = jwks;
        if (!res.items.length) res.warnings.push('no-assets');
        return finish(res, jwtExtra);
      }
    }
    if (data && Array.isArray(data) && data.length && data.every(x => x && typeof x === 'object')) {
      if (data.some(x => 'finding' in x && 'id' in x)) { // testssl --jsonfile
        res.mode = 'testssl-json';
        const lines = data.map(x => {
          const id = String(x.id || ''), f = String(x.finding || '');
          if (PROTO_ID[id]) return /^offered/i.test(f) ? PROTO_ID[id] + ' offered' : '';
          if (/^(DROWN_hint|TLS_extensions|TLS_session_ticket|TLS_timestamp|TLS_misses|TLS_FALLBACK|scanTime|engine_problem|banner|HSTS|HPKP|cookie)/i.test(id) || /^(sim_|rating|DNS|security_headers)/i.test(id)) return '';
          return f;
        }).filter(Boolean);
        res.items = textScan(lines.join('\n'));
        if (!res.items.length) res.warnings.push('no-assets');
        return finish(res, jwtExtra);
      }
    }
    if (data && Array.isArray(data) && data.length && data.every(x => typeof x === 'string' || typeof x === 'number')) {
      // A JSON array of names (["RSA-2048","ECDSA P-256"]): each value is one name, not the raw JSON text.
      const r = nameItems(data.slice(0, LIMITS.maxItems).map(x => ({ text: String(x).trim(), type: 'asset', where: '' })));
      res.mode = 'list'; res.items = r.keep;
      if (r.dropped && r.keep.length) res.warnings.push('unrecognised-lines-ignored');
      if (!r.keep.length) res.warnings.push(r.dropped ? 'no-recognised-algorithm' : 'no-assets');
      return finish(res, jwtExtra);
    }
    if (data && typeof data === 'object' && !Array.isArray(data)) {
      const v = validateCbom(data); res.warnings.push(...v.warnings);
      if (v.errors.length) { res.mode = 'error'; res.errors.push(...v.errors); return res; }
      // The dialect is named in the notice, because the docs promise CycloneDX 1.6/1.7 and a reader
      // whose file was read as something else should be told which something else.
      const ibm = isIbmCbom(data);
      if (ibm) { res.dialect = IBM_CBOM_VERSION; res.warnings.push('dialect:' + IBM_CBOM_VERSION); }
      res.mode = 'cbom'; res.items = P.parse(stripped, ibm ? { dialect: IBM_CBOM_VERSION } : undefined); if (res.items.skipped) res.warnings.push('key-material-skipped'); if (res.items.tooDeep) res.warnings.push('too-deep'); res.unparsed = res.items.unparsed || []; res.nonCrypto = res.items.nonCrypto || 0;
      if (!res.items.length) res.warnings.push(countAssets(data) ? 'no-assets' : 'cbom-without-crypto');
      return finish(res, jwtExtra);
    }
    if (/-----BEGIN CERTIFICATE-----/.test(stripped) && M.x509) {
      const x = M.x509.parsePemAll(stripped, Date.now());
      if (x) {
        res.mode = 'x509-pem'; res.items = x.items; res.warnings.push(...x.warnings);
        if (!res.items.length) res.warnings.push('no-assets');
        return finish(res, jwtExtra);
      }
    }
    if (M.confscan && M.confscan.isTlsConfig(stripped)) {
      const r = M.confscan.scanTlsConfig(stripped);
      res.mode = 'tls-config'; res.items = r.items; res.warnings.push(...r.warnings);
      if (!res.items.length) res.warnings.push('no-assets');
      return finish(res, jwtExtra);
    }
    if (M.confscan && M.confscan.isSshConfig(stripped)) {
      const r = M.confscan.scanSsh(stripped);
      res.mode = 'ssh-audit'; res.items = r.items; res.warnings.push(...r.warnings);
      if (!res.items.length) res.warnings.push('no-assets');
      return finish(res, jwtExtra);
    }
    if (/(Signature Algorithm|Public Key Algorithm|Public-Key|Accepted|Preferred|Cipher|TLSv|SSLv|Protocol|testssl|sslscan|Certificate|Server key size)/i.test(stripped)) {
      res.mode = 'scan'; res.items = textScan(stripped);
      if (res.items.skippedLines) { res.warnings.push('lines-too-long'); res.skippedLines = res.items.skippedLines; res.longestLine = res.items.longestLine; }
      // Keep the union with the plain-list reading: lines like "RSA-1024" or "ECDSA P-256" must not be lost
      // just because another line (e.g. "TLSv1.2") made the input look like scanner output.
      try {
        const nk = x => String(x).toLowerCase().replace(/\s+\d{3,5}$/, ''); // "rsaEncryption 2048" and "rsaEncryption" are one asset
        const have = new Set(res.items.map(i => nk(i.text)));
        const ls = String(stripped).split(/\r?\n/), keep = ls.filter((l, i) => !NEG.test(l) && !/make sure you don't use|enabled services/i.test(l) && !(/^\s*(SSLv\d|TLSv?1(\.\d)?)\b[^:]*$/i.test(l) && String(ls[i + 1] || '').trim() === '-')).flatMap(stripHeading).join('\n');
        const extra = (P.parse(keep) || []).filter(i => !have.has(nk(i.text)) && looksLikeName(i.text));
        if (extra.length) { res.items = res.items.concat(extra); res.warnings.push('plain-lines-merged'); }
      } catch (e) {}
      if (!res.items.length) res.warnings.push('no-assets');
      return finish(res, jwtExtra);
    }
    // Plain list: one name per line. A line that names nothing recognised is dropped and reported, never
    // turned into an asset of its own (prose and JSON leftovers used to become fake assets).
    const r = nameItems(P.parse(stripped));
    res.items = r.keep;
    if (r.dropped && r.keep.length) res.warnings.push('unrecognised-lines-ignored');
    if (!r.keep.length) res.warnings.push(r.dropped ? 'no-recognised-algorithm' : 'no-assets');
    return finish(res, jwtExtra);
  }
  function finish(res, extra) {
    if (extra && extra.length) res.items = res.items.concat(extra);
    // A JWT-only source has its text emptied before parsing, so the empty-source notice must not survive
    // next to the JWT assets it does produce (L5: one asset and "no assets" shown at the same time).
    if (res.items.length) res.warnings = res.warnings.filter(w => w !== 'no-assets');
    if (res.items.length > LIMITS.maxItems) { res.items = res.items.slice(0, LIMITS.maxItems); res.warnings.push('truncated'); }
    return res;
  }
  // Checks a File-like object before reading it. Returns an error code or ''.
  // Line-oriented formats stream (no size cap); JSON/XML are read whole then parsed, so they keep a 32 MB cap.
  function checkFile(f) {
    if (!f) return 'no-file';
    const ext = (String(f.name || '').split('.').pop() || '').toLowerCase();
    if (f.name && f.name.indexOf('.') > -1 && !LIMITS.exts.includes(ext)) return 'bad-type';
    if (f.type && !/^(text\/|application\/(json|xml|octet-stream)|$)/.test(f.type)) return 'bad-type';
    if (STRUCT_EXT.includes(ext) && f.size > LIMITS.maxFileText) return 'structured-too-large';
    return '';
  }
  M.parsers = { nmapScan, LIMITS, TEXT_EXT, STRUCT_EXT, SUPPORTED_CDX, IBM_CBOM_VERSION, IBM_ASSET_TYPES, isIbmCbom, validateIbmCbom, textScan, textScanLine, textScanLines, createTextScan, SECRET, JWTPAT, jwtAlgOf, jwsText, jwksItems, jwkName, parseSource, validateCbom, checkFile };
})(typeof window !== 'undefined' ? window : globalThis);
