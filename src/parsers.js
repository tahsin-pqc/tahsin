// Input parsers: CycloneDX CBOM, testssl JSON, openssl / testssl / sslscan text, plain list.
// Every parser returns { mode, items:[{text,type,where,roleHint?}], warnings:[code], errors:[code] }. Codes are translated by the UI.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const P = M.core;
  const LIMITS = { maxBytes: 2 * 1024 * 1024, maxItems: 20000, exts: ['json', 'txt', 'log', 'csv', 'cbom', 'out', 'md', 'text', ''] };
  const SUPPORTED_CDX = ['1.6', '1.7'];
  const TOK = /TLS_[A-Z0-9_]+|(?:ECDHE|DHE|ECDH|DH)-[A-Z0-9-]+|DES-CBC3-SHA|[A-Za-z0-9]+WithRSA\w*|ecdsa-with-SHA\d+|rsaEncryption|id-ecPublicKey|TLSv?1\.\d|SSLv\d|X25519\w*|secp\d+r1|prime256v1|ML-?KEM-?\d*|Kyber\d*|ML-?DSA-?\d*|Dilithium\d*|SLH-?DSA\S*|AES-?(?:128|192|256)-?[A-Z0-9-]*|CHACHA20-POLY1305|SHA-?(?:1|224|256|384|512)\b|MD5/gi;
  // Lines that say something is absent or safe must not create findings ("SSLv2 not offered (OK)", sslscan "disabled").
  const NEG = /(not offered|\bno [a-z ]{0,20}offered|\bdisabled\b|not vulnerable|not supported|not present|\bno support|\bno (?:ssl|tls)v?\d)/i;
  const PROTO_ID = { SSLv2: 'SSLv2', SSLv3: 'SSLv3', TLS1: 'TLSv1.0', TLS1_1: 'TLSv1.1', TLS1_2: 'TLSv1.2', TLS1_3: 'TLSv1.3' };
  // Best-effort secret patterns (not a guarantee): PEM/OpenSSH private keys, JWTs, common provider tokens, secret-like JSON fields, key=value assignments.
  const SECRET = new RegExp([
    '-----BEGIN [A-Z ]*PRIVATE KEY-----', '-----BEGIN PGP PRIVATE KEY BLOCK-----',
    '\\beyJ[A-Za-z0-9_-]{8,}\\.eyJ[A-Za-z0-9_-]{8,}\\.[A-Za-z0-9_-]{4,}',
    '\\b(?:AKIA|ASIA)[A-Z0-9]{16}\\b', '\\bgh[pousr]_[A-Za-z0-9]{30,}', '\\bgithub_pat_[A-Za-z0-9_]{30,}', '\\bxox[abprs]-[A-Za-z0-9-]{10,}', '\\bAIza[0-9A-Za-z_-]{30,}', '\\bsk_(?:live|test)_[0-9A-Za-z]{16,}', '\\bsk-[A-Za-z0-9]{32,}',
    '"(?:private[_-]?key|password|passwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)"\\s*:\\s*"[^"]{4,}"',
    '(?:^|[\\s;,])(?:password|passwd|secret|api[_-]?key|access[_-]?token|client[_-]?secret)\\s*[=:]\\s*[^\\s"\']{6,}'
  ].join('|'), 'im');

  function textScan(input) {
    const out = []; let lastRsa = null;
    const all = String(input).split(/\r?\n/);
    all.forEach((line, li) => {
      // testssl lists a protocol heading with " - " beneath it when nothing is offered
      if (/^\s*(SSLv\d|TLSv?1(\.\d)?)\b[^:]*$/i.test(line) && String(all[li + 1] || '').trim() === '-') return;
      if (/make sure you don't use|enabled services/i.test(line)) return;
      const pk = line.match(/Public-Key:\s*\((\d+)\s*bit\)/i) || line.match(/RSA Key Strength:\s*(\d+)/i) || line.match(/Server key size\s+RSA\s+(\d+)\s*bits/i);
      if (NEG.test(line)) return;
      const pm = line.match(/^\s*(SSLv2|SSLv3|TLS 1(?:\.[123])?)\s+offered/i);
      if (pm) { const n = pm[1].replace(/^TLS 1$/i, 'TLSv1.0').replace(/^TLS (1\.[123])$/i, 'TLSv$1'); out.push({ text: n, type: 'protocol', where: '' }); return; }
      if (pk && lastRsa) { lastRsa.text += ' ' + pk[1]; lastRsa = null; return; }
      if (pk && /Server key size|RSA Key Strength/i.test(line) && !lastRsa) { out.push({ text: 'rsaEncryption ' + pk[1], type: 'certificate', where: '' }); return; }
      (line.match(TOK) || []).forEach(m => {
        const it = { text: m, type: /with/i.test(m) ? 'certificate' : /^tls_|-/i.test(m) && /cbc|gcm|sha|chacha/i.test(m) ? 'cipher suite' : /^(tls|ssl)v?\d/i.test(m) ? 'protocol' : /with|encryption|publickey/i.test(m) ? 'certificate' : 'algorithm', where: '' };
        out.push(it); lastRsa = /^rsaencryption$/i.test(m) ? it : null;
      });
    });
    return out;
  }

  // Validate a CycloneDX document. Returns warnings/errors; never throws.
  function validateCbom(d) {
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
  function parseSource(input, opts) {
    try { return parseSource0(input, opts); } catch (e) { return { mode: 'error', items: [], warnings: [], errors: ['invalid-cbom'] }; }
  }
  function parseSource0(input, opts) {
    opts = opts || {};
    const text = String(input == null ? '' : input);
    const res = { mode: 'list', items: [], warnings: [], errors: [] };
    if (!text.trim()) { res.errors.push('empty'); return res; }
    if (text.length > LIMITS.maxBytes) { res.errors.push('too-large'); return res; }
    if (SECRET.test(text)) { res.errors.push('secret'); return res; }
    const t = text.trim();
    let data = null, jsonFailed = false;
    if (/^[\[{]/.test(t)) { try { data = JSON.parse(t); } catch (e) { jsonFailed = true; } }
    if (jsonFailed) { res.mode = 'error'; res.errors.push('invalid-json'); return res; }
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
        return finish(res);
      }
    }
    if (data && typeof data === 'object' && !Array.isArray(data)) {
      const v = validateCbom(data); res.warnings.push(...v.warnings);
      if (v.errors.length) { res.mode = 'error'; res.errors.push(...v.errors); return res; }
      res.mode = 'cbom'; res.items = P.parse(t); if (res.items.skipped) res.warnings.push('key-material-skipped'); if (res.items.tooDeep) res.warnings.push('too-deep'); res.unparsed = res.items.unparsed || []; res.nonCrypto = res.items.nonCrypto || 0;
      if (!res.items.length) res.warnings.push(countAssets(data) ? 'no-assets' : 'cbom-without-crypto');
      return finish(res);
    }
    if (/(Signature Algorithm|Public Key Algorithm|Public-Key|Accepted|Preferred|Cipher|TLSv|SSLv|Protocol|testssl|sslscan|Certificate|Server key size)/i.test(text)) {
      res.mode = 'scan'; res.items = textScan(text);
      // Keep the union with the plain-list reading: lines like "RSA-1024" or "ECDSA P-256" must not be lost
      // just because another line (e.g. "TLSv1.2") made the input look like scanner output.
      try {
        const have = new Set(res.items.map(i => String(i.text).toLowerCase()));
        const ls = String(text).split(/\r?\n/), keep = ls.filter((l, i) => !NEG.test(l) && !/make sure you don't use|enabled services/i.test(l) && !(/^\s*(SSLv\d|TLSv?1(\.\d)?)\b[^:]*$/i.test(l) && String(ls[i + 1] || '').trim() === '-')).join('\n');
        const extra = (P.parse(keep) || []).filter(i => !have.has(String(i.text).toLowerCase()) && P.classify(i.text).status !== 'review');
        if (extra.length) { res.items = res.items.concat(extra); res.warnings.push('plain-lines-merged'); }
      } catch (e) {}
      if (!res.items.length) res.warnings.push('no-assets');
      return finish(res);
    }
    res.items = P.parse(text);
    if (!res.items.length) res.warnings.push('no-assets');
    return finish(res);
  }
  function finish(res) {
    if (res.items.length > LIMITS.maxItems) { res.items = res.items.slice(0, LIMITS.maxItems); res.warnings.push('truncated'); }
    return res;
  }
  // Checks a File-like object before reading it. Returns an error code or ''.
  function checkFile(f) {
    if (!f) return 'no-file';
    if (f.size > LIMITS.maxBytes) return 'too-large';
    const ext = (String(f.name || '').split('.').pop() || '').toLowerCase();
    if (f.name && f.name.indexOf('.') > -1 && !LIMITS.exts.includes(ext)) return 'bad-type';
    if (f.type && !/^(text\/|application\/(json|xml|octet-stream)|$)/.test(f.type)) return 'bad-type';
    return '';
  }
  M.parsers = { LIMITS, SUPPORTED_CDX, textScan, parseSource, validateCbom, checkFile };
})(typeof window !== 'undefined' ? window : globalThis);
