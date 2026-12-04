// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Static hints for crypto API calls in JavaScript and TypeScript, in the browser, with no parser and no data flow.
// This is a text scan: it finds API names and algorithm literals on a line and reports the line number. It does not
// follow variables, imports, types or minified aliases, so a finding is a hint to check by hand, never proof, and a
// missing finding is not proof of absence. Only JavaScript and TypeScript files are read.
(function (root) {
  const M = root.PQCM = root.PQCM || {};
  const LIMITS = { bytes: 4 * 1024 * 1024, lines: 200000, findings: 500 };
  const EXT = /\.(js|mjs|cjs|jsx|ts|mts|cts|tsx)$/i;

  // Every rule names the API it recognises. `needsAlg` marks the calls whose algorithm argument decides the finding.
  const RULES = [
    { id: 'webcrypto', api: 'WebCrypto subtle', re: /crypto\s*\.\s*subtle\s*\.\s*(generateKey|importKey|deriveKey|deriveBits|encrypt|decrypt|sign|verify|digest|wrapKey|unwrapKey)\s*\(/g, needsAlg: true },
    { id: 'node-crypto', api: 'Node crypto', re: /\b(createCipheriv|createDecipheriv|createSign|createVerify|createHash|createHmac|generateKeyPair|generateKeyPairSync|generateKeySync|createDiffieHellman|createECDH|createPrivateKey|createPublicKey)\s*\(/g, needsAlg: true },
    { id: 'jwt', api: 'JWT sign/verify', re: /\b(?:jwt\s*\.\s*)?(sign|verify)\s*\([^)]*algorithm\s*:\s*['"]([A-Za-z0-9_-]+)['"]/, algGroup: 2 },
    { id: 'jwt-none', api: 'JWT without an algorithm', re: /algorithm\s*:\s*['"]none['"]/gi, fixedAlg: 'none' },
    { id: 'forge-rsa', api: 'node-forge RSA', re: /forge\s*\.\s*pki\s*\.\s*rsa\s*\.\s*generateKeyPair/ },
    { id: 'forge-aes', api: 'node-forge cipher', re: /forge\s*\.\s*cipher\s*\.\s*createCipher/ },
    { id: 'bcrypt', api: 'bcrypt', re: /\bbcrypt(?:js)?\s*\.\s*(?:hash|hashSync|compare|compareSync)\s*\(/ },
    { id: 'sodium', api: 'libsodium', re: /\bsodium\s*\.\s*(?:crypto_|generichash|secretbox|sign|box_)/ },
    { id: 'math-random', api: 'Math.random', re: /Math\s*\.\s*random\s*\(\s*\)/, hint: 'weak-random' },
    { id: 'tls-min', api: 'TLS minVersion', re: /minVersion\s*:\s*['"](TLSv1|TLSv1\.1|SSLv3)['"]/, hint: 'tls-old' },
    { id: 'tls-noverify', api: 'rejectUnauthorized', re: /rejectUnauthorized\s*:\s*false/, hint: 'tls-no-verify' },
    { id: 'crypto-random', api: 'crypto.randomBytes / getRandomValues', re: /\b(randomBytes|randomFillSync|getRandomValues|randomUUID)\s*\(/ }
  ];

  // Algorithm names that may appear as a quoted literal on a crypto line. Matching is on the literal, never inferred.
  const ALG = /(['"])((?:[a-z0-9]+[-_])*(?:rsa|aes|des|3des|rc2|rc4|ecdsa|ecdh|ed25519|ed448|x25519|dh|dsa|md5|sha1|sha-?1|sha-?256|sha-?384|sha-?512|hmac|chacha20|ml-kem|mlkem|kyber|ml-dsa|mldsa|dilithium|slh-dsa|sphincs|rsa-oaep|rsassa-pkcs1-v1_5)(?:[-_][a-z0-9]+)*)\1/gi;

  function algorithmsOn(line) {
    const out = [];
    let m;
    ALG.lastIndex = 0;
    while ((m = ALG.exec(line))) {
      const v = m[2].toLowerCase();
      if (!out.includes(v)) out.push(v);
      if (out.length >= 6) break;
    }
    return out;
  }

  // Scans one file. Returns findings with line numbers and the algorithm literals found on the same line.
  function scanText(text, name) {
    const out = { file: name || '', ok: false, error: '', findings: [], items: [], notes: [], lines: 0 };
    if (typeof text !== 'string' || !text.trim()) { out.error = 'empty'; return out; }
    if (text.length > LIMITS.bytes) { out.error = 'too-large'; return out; }
    if (name && !EXT.test(name)) { out.error = 'not-js'; return out; }
    if (name && EXT.test(name) === false) { out.error = 'not-js'; return out; }
    const lines = text.split(/\r?\n/);
    out.lines = lines.length;
    if (lines.length > LIMITS.lines) { out.error = 'too-many-lines'; return out; }
    const seen = new Set();
    // The cap is a cap on the work and on the report. It used to sit inside the per-line rule loop and
    // returned from that one rule, so the next line carried on adding findings and a file could report
    // any number of them. Now the scan stops at the cap and says that it stopped.
    let full = false;
    lines.forEach((line, i) => {
      if (full) return;
      if (line.length > 4000) line = line.slice(0, 4000);
      if (/^\s*(\/\/|\*|\/\*)/.test(line)) return; // a comment line is not a call
      for (const r of RULES) {
        r.re.lastIndex = 0;
        const m = r.re.exec(line);
        if (!m) continue;
        const alg = r.fixedAlg ? [r.fixedAlg] : (r.algGroup ? [String(m[r.algGroup] || '').toLowerCase()].filter(Boolean) : algorithmsOn(line));
        const key = r.id + ':' + i;
        if (seen.has(key)) continue;
        seen.add(key);
        const f = { line: i + 1, rule: r.id, api: r.api, algorithm: alg[0] || '', algorithms: alg, hint: r.hint || '' };
        if (!alg.length && r.needsAlg) f.hint = f.hint || 'algorithm-dynamic';
        out.findings.push(f);
        alg.forEach(a => out.items.push({ text: a, type: 'code', where: (name || 'snippet') + ':' + (i + 1) }));
        if (out.findings.length >= LIMITS.findings) { full = true; break; }
      }
    });
    out.ok = true;
    if (full) out.notes.push('js-findings-truncated');
    if (!out.findings.length) out.notes.push('js-no-crypto-calls');
    if (out.findings.some(f => f.hint === 'algorithm-dynamic')) out.notes.push('js-dynamic-algorithm');
    if (out.findings.some(f => f.rule === 'math-random')) out.notes.push('js-weak-random');
    // Deduplicate assets by text so one algorithm repeated in a file is one asset with a count.
    const byText = new Map();
    out.items.forEach(it => {
      const k = it.text;
      const g = byText.get(k);
      if (g) { g.count++; if (g.count <= 3) g.where += ', ' + it.where.split(':').pop(); }
      else byText.set(k, { text: it.text, type: it.type, where: it.where, count: 1 });
    });
    out.items = [...byText.values()].map(g => ({ text: g.text, type: g.type, where: g.where + (g.count > 1 ? ' · ' + g.count + ' hits' : '') }));
    return out;
  }

  function scanFiles(files) {
    const out = { ok: false, error: '', findings: [], items: [], notes: [], files: [] };
    if (!files || !files.length) { out.error = 'empty'; return out; }
    files.forEach(f => {
      const r = scanText(f.text, f.name);
      out.files.push({ name: f.name, ok: r.ok, error: r.error, lines: r.lines, findings: r.findings.length });
      if (!r.ok) { if (r.error) out.notes.push('js-file-failed:' + (f.name || 'snippet')); return; }
      out.findings = out.findings.concat(r.findings.map(x => Object.assign({ file: f.name || '' }, x)));
      out.items = out.items.concat(r.items);
      out.notes = out.notes.concat(r.notes);
    });
    out.ok = out.findings.length > 0;
    out.notes = [...new Set(out.notes)];
    return out;
  }

  M.jscrypto = { scanText: scanText, scanFiles: scanFiles, algorithmsOn: algorithmsOn, RULES: RULES, LIMITS: LIMITS, EXT: EXT };
  if (typeof module !== 'undefined') module.exports = M.jscrypto;
})(typeof window !== 'undefined' ? window : globalThis);
