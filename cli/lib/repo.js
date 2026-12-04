// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// pqcheck repo: count where a source tree uses quantum-vulnerable public-key crypto. Pure text matching; nothing is executed or sent anywhere.
const fs = require('fs'), path = require('path'), { sha256 } = require('./util');
const SKIP = new Set(['.git', 'node_modules', 'vendor', 'third_party', 'third-party', 'dist', 'build', 'target', '__pycache__', '.venv', 'venv', 'site-packages', 'Pods']);
const DOCS = /\.(md|markdown|rst|txt|adoc|html?)$/i, GEN = /(\.min\.js|\.bundle\.js|\.pb\.go|_pb2\.py|\.generated\.\w+)$/i;
const TESTPATH = /(^|\/)(tests?|__tests__|specs?|e2e|fixtures?|testdata|mocks?)(\/|$)|\.(test|spec)\.\w+$|(^|\/)test_[^/]*$|_test\.\w+$/i;
const COMMENT = /^\s*(\/\/|#|\*|\/\*|--|;|<!--)/;
// a line that is only a string or an object/table entry is data, not a call
const DATALIKE = /^\s*(['"`]|[\w$'"-]+\s*:\s*['"`{\[]|\{\s*['"\w]+\s*:)/;
const SRC = /\.(js|mjs|cjs|ts|tsx|jsx|py|go|java|kt|rs|c|h|cc|cpp|hpp|cs|rb|php|swift|sh)$/i;
// Each pattern is a plain regex over source text. It counts mentions that look like use, not proof of a reachable call.
const FAMILIES = [
  { id: 'RSA', re: /\b(RSA[_.-]?(?:generate|encrypt|decrypt|sign|verify|public|private|key)|rsa\.(?:Generate|Encrypt|Decrypt|Sign|Verify)|generateKeyPair(?:Sync)?\(\s*['"]rsa|RSA\/ECB|RSA_PKCS|SHA\d*withRSA|rsa-sha|RS256|RS384|RS512|PS256|ssh-rsa|-newkey rsa|genrsa)/gi },
  { id: 'ECDSA', re: /\b(ECDSA|ecdsa\.|ES256|ES384|ES512|SHA\d*withECDSA|ecdsa-sha2|generateKeyPair(?:Sync)?\(\s*['"]ec['"]|secp256r1|secp384r1|secp256k1|prime256v1|P-256|P-384|Ed25519|ed25519)/g },
  { id: 'ECDH', re: /\b(ECDH|ecdh\.|createECDH|X25519|x25519|X448|curve25519|Curve25519)/g },
  { id: 'DH', re: /\b(DiffieHellman|createDiffieHellman|DH_generate|dh\.generate|modp\d{3,4}|ffdhe\d{4}|DHE-RSA|DHE_RSA)/g },
];
const DEPS = [
  ['package.json', /"(node-forge|jsrsasign|elliptic|node-rsa|jsonwebtoken|jose|tweetnacl|@noble\/curves|@noble\/secp256k1|ssh2|crypto-js)"/g],
  ['requirements.txt', /^(cryptography|pycryptodome|pycryptodomex|rsa|ecdsa|paramiko|pyjwt|pyopenssl|pynacl)\b/gim],
  ['pyproject.toml', /\b(cryptography|pycryptodome|pycryptodomex|ecdsa|paramiko|pyjwt|pyopenssl|pynacl)\b/gi],
  ['go.mod', /(golang\.org\/x\/crypto|github\.com\/golang-jwt|github\.com\/dgrijalva\/jwt-go)/g],
  ['Cargo.toml', /^(rsa|p256|p384|k256|ed25519-dalek|x25519-dalek|ring|openssl)\s*=/gim],
  ['pom.xml', /<artifactId>(bcprov[^<]*|bcpkix[^<]*|jjwt[^<]*|nimbus-jose-jwt)<\/artifactId>/g],
];
function walk(dir, out, cap, inc) { let ents; try { ents = fs.readdirSync(dir, { withFileTypes: true }); } catch (e) { return; }
  for (const e of ents) { if (out.length >= cap) return; if (e.isSymbolicLink()) continue; const p = path.join(dir, e.name);
    if (e.isDirectory()) { if (inc || !SKIP.has(e.name)) walk(p, out, cap, inc); } else if (e.isFile()) out.push(p); } }
function scan(root, o) {
  o = o || {}; const files = []; const cap = o.maxFiles || 20000; walk(root, files, cap, o.includeVendored);
  const CATS = ['code', 'test', 'docs', 'data']; const fam = {}; FAMILIES.forEach(f => { fam[f.id] = { by: { code: 0, test: 0, docs: 0, data: 0 }, files: new Set(), examples: [], locations: [] }; });
  const certs = [], deps = [], skipped = []; let src = 0;
  for (const f of files) {
    const rel = path.relative(root, f), base = path.basename(f);
    let st; try { st = fs.statSync(f); } catch (e) { continue; }
    if (st.size > 2 * 1024 * 1024) { if (SRC.test(f)) skipped.push(rel + ' (over 2 MB)'); continue; }
    const isDep = DEPS.find(d => d[0] === base);
    if (!SRC.test(f) && !DOCS.test(f) && !isDep && !/\.(pem|crt|cer)$/i.test(f)) continue;
    if (!o.includeVendored && GEN.test(f)) { skipped.push(rel + ' (generated)'); continue; }
    let t; try { t = fs.readFileSync(f, 'utf8'); } catch (e) { continue; }
    if (/\.(pem|crt|cer)$/i.test(f)) { const n = (t.match(/-----BEGIN CERTIFICATE-----/g) || []).length; if (n) certs.push({ file: rel, certificates: n }); continue; }
    if (isDep) { const names = [...new Set([...t.matchAll(isDep[1])].map(m => (m[1] || m[0]).trim()))]; if (names.length) deps.push({ file: rel, libraries: names.sort() }); continue; }
    src++; const isDoc = DOCS.test(f), isTest = TESTPATH.test(rel);
    t.split('\n').forEach((line, i) => { FAMILIES.forEach(F => { F.re.lastIndex = 0; const m = line.match(F.re); if (m) { const s = fam[F.id];
      const cat = isDoc ? 'docs' : COMMENT.test(line) ? 'docs' : isTest ? 'test' : DATALIKE.test(line) ? 'data' : 'code';
      s.by[cat] += m.length; s.files.add(rel); if (s.examples.length < 5 && cat === 'code') s.examples.push(rel + ':' + (i + 1)); s.locations.push({ at: rel + ':' + (i + 1), category: cat, matches: m.length, text: line.trim().slice(0, 160) }); } }); });
  }
  const out = FAMILIES.map(F => ({ family: F.id, call_sites: fam[F.id].by.code, by_category: fam[F.id].by, files: fam[F.id].files.size, examples: fam[F.id].examples, locations: fam[F.id].locations }));
  const total = out.reduce((n, x) => n + x.call_sites, 0), cat = c => out.reduce((n, x) => n + x.by_category[c], 0);
  // Effort: counts are measured. Hours per call site is an operator-editable assumption; there is no source for a default, so none is invented.
  let effort = { basis: 'code call sites only (tests, documentation and data-like lines excluded)', hours_per_call_site: null, total_hours: null, note: 'cost unknown: pass --hours-per-site N to see total = call sites x N. Tahsin has no sourced figure for migration effort and does not supply one.' };
  if (o.hoursPerSite != null && isFinite(o.hoursPerSite)) effort = { basis: 'code call sites only (tests, documentation and data-like lines excluded)', hours_per_call_site: +o.hoursPerSite, total_hours: +(total * o.hoursPerSite).toFixed(1), note: 'ASSUMPTION supplied by the operator (--hours-per-site); not a measurement. total = ' + total + ' call sites x ' + o.hoursPerSite + ' h.' };
  return { format: 'tahsin-repo-counts/1', root: path.basename(path.resolve(root)), files_walked: files.length, source_files_read: src, skipped,
    method: 'regex match per line, then each match is filed as code, test (test/fixture paths), docs (documentation files and comment lines) or data (a line that is only a string or table entry). Only code is a call site. The sorting is by path and line shape, not by parsing, so a string literal inside real code can still be counted as code. Matching files: ' + SRC.source + '; counts mentions that look like RSA/ECDSA/ECDH/DH use, not proof they are reachable. Skipped directories: ' + [...SKIP].join(', ') + '.',
    families: out, total_call_sites: total, totals: { code: total, test: cat('test'), docs_and_comments: cat('docs'), data_like: cat('data') }, vendored_included: !!o.includeVendored, certificates: certs, certificate_count: certs.reduce((n, c) => n + c.certificates, 0), dependencies: deps, effort,
    would_sharpen: ['an AST-based or CodeQL pass for reachable calls', 'a CBOM from the build (pqcheck import accepts CBOM)', 'the operator\'s own hours per call site'] };
}
module.exports = { scan };
