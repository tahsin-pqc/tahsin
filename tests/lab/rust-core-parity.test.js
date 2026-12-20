// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Parity: the Rust/WASM reader must read a document exactly as src/parsers.js and src/core.js do.
//
// This is the same comparison as rust/parity.cjs, run as a test so a change to either side fails a
// command instead of a hand-run script. The JavaScript is the oracle: the WASM module is only worth
// having if it agrees with it on real files and on damaged ones.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..', '..');
const PQCM = require(path.join(root, 'src/index.js'));
require(path.join(root, 'src/wasm-core.js'));

const WASM = path.join(root, 'rust', 'core.wasm');
const MISSING = 'rust/core.wasm is not built: run npm run test:wasm:rust, which builds it first ' +
  '(it needs cargo and rustup target add wasm32-unknown-unknown). This file is outside npm test on purpose; see tests/lab/README.md.';

function normItem(i) {
  const o = {};
  for (const k of ['text', 'cname', 'type', 'where', 'roleHint', 'certKey', 'issuer', 'sizeKnown']) if (i[k] !== undefined) o[k] = i[k];
  return o;
}
function normRes(r) {
  const o = { mode: r.mode, items: (r.items || []).map(normItem), warnings: r.warnings || [], errors: r.errors || [] };
  if (r.dialect !== undefined) o.dialect = r.dialect;
  if (r.skippedLines !== undefined) o.skippedLines = r.skippedLines;
  if (r.longestLine !== undefined) o.longestLine = r.longestLine;
  return o;
}
function normClassify(c) {
  const o = { status: c.status, sev: c.sev, ruleIds: c.ruleIds || (c.rules || []).map(r => r.id), cls: c.cls, family: c.family, pqStatus: c.pqStatus === undefined ? null : c.pqStatus, name: c.name };
  if (c.mixed) o.mixed = true;
  if (c.weakRsa !== undefined) o.weakRsa = c.weakRsa;
  if (c.preStandard) o.preStandard = true;
  return o;
}
function normParse(p) {
  const o = { items: p.map(normItem) };
  if (p.skipped !== undefined) o.skipped = p.skipped;
  if (p.unparsed !== undefined) o.unparsed = p.unparsed;
  if (p.nonCrypto !== undefined) o.nonCrypto = p.nonCrypto;
  o.tooDeep = !!p.tooDeep;
  return o;
}

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else out.push(p);
  }
  return out;
}

function documents() {
  const files = [];
  for (const d of ['tests/corpus', 'tests/fixtures']) {
    const p = path.join(root, d);
    if (fs.existsSync(p)) walk(p, files);
  }
  for (const f of ['sample-cbom.json', 'sample-scan.txt', 'tahsin.cdx.json']) files.push(path.join(root, f));
  const out = [];
  for (const f of files) {
    if (!/\.(json|txt|xml|conf|cfg|in|cf|log|md|pem|crt|key)$/i.test(f)) continue;
    let txt; try { txt = fs.readFileSync(f, 'utf8'); } catch { continue; }
    if (txt.length > 4 * 1024 * 1024) continue;
    out.push({ name: path.relative(root, f), text: txt });
  }
  // Damaged input matters as much as clean input: the reader is the first thing a hostile file touches.
  let seed = 20261220;
  const rnd = k => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed % k; };
  const ALPH = ['<', '>', '"', '{', '}', '[', ']', ',', ':', '\\', '/', '\n', '\t', ' ', '-', '0', '9', 'a', 'Z', 'ا', '😀', '\u0000', '\u001b', 'eyJ', 'RSA-', 'TLSv1.', '3DES', 'SHA-1'];
  const base = out.slice();
  for (let i = 0; i < 200; i++) {
    const b = base[rnd(base.length)];
    if (!b) continue;
    let t = b.text;
    for (let k = 0; k < 1 + rnd(3); k++) {
      const pos = rnd(t.length + 1);
      t = rnd(2) === 0 ? t.slice(0, pos) + ALPH[rnd(ALPH.length)] + t.slice(pos) : t.slice(0, pos) + t.slice(Math.min(t.length, pos + 1 + rnd(20)));
    }
    out.push({ name: 'mutated:' + b.name + '#' + i, text: t.slice(0, 200000) });
  }
  return out;
}

function names(n) {
  const T = ['RSA', 'rsa-2048', 'RSA-1024', 'ECDSA', 'P-256', 'secp384r1', 'X25519', 'x448', 'SM2', 'ElGamal', 'Ed25519', 'DH', 'DHE', 'DSA', 'ML-KEM-768', 'ML-DSA-65', 'Kyber768', 'Dilithium3', 'SLH-DSA', 'XMSS', 'LMS', 'Falcon-512', 'HQC', 'sntrup761', 'AES-128', 'AES-256-GCM', 'ChaCha20', 'SHA-1', 'SHA-256', 'MD5', 'HMAC', 'HKDF', 'DES', '3DES', 'RC4', 'Blowfish', 'SSLv3', 'TLSv1', 'TLS 1.0', 'TLSv1.2', 'TLS 1.3', 'TLS_AES_128_GCM_SHA256', 'ECDHE', 'sha1WithRSAEncryption', 'AES128-SHA', 'RSA-OAEP-SHA512', 'hmac-sha-1', 'ssh-rsa', 'jwt none', 'SHA-224', 'pbkdf2', 'ML-KEM', 'Kyber', 'RS256'];
  const SEP = ['-', '_', ' ', '', '/', '+', ':', '\t', '.'];
  let seed = 424242;
  const rnd = k => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed % k; };
  const out = T.slice();
  for (let i = 0; i < n; i++) {
    let s = ''; const k = 1 + rnd(4);
    for (let j = 0; j < k; j++) { let t = T[rnd(T.length)]; if (rnd(3) === 0) t = t.toUpperCase(); else if (rnd(3) === 0) t = t.toLowerCase(); s += (j ? SEP[rnd(SEP.length)] : '') + t; }
    out.push(s);
  }
  return out;
}

// Places where the JavaScript engine and a general-purpose one differ on purpose: ASCII \b and \w, and
// the lookaheads in the RSA-size and HMAC-SHA1 patterns. They are here so a backend change shows up.
// Assembled from parts: this file is scanned by tests/build-secrets.test.js.
const AWS = 'AKIA' + 'IOSFODNN7EXAMPLE';
const PROBES = ['SHA-256تش', 'تشSHA-256', AWS + 'تش', 'hmac-sha-12', 'hmac-sha-1', 'rsa-10240', 'rsa-1024',
  'RSA-1024تش', 'eyJhbGciOiJub25lIn0.eyJhIjoxfQ.تش', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384تش'];

const has = fs.existsSync(WASM);

test('the Rust reader agrees with the JavaScript reader on every document and every name', async () => {
  assert.ok(has, MISSING);
  const ok = await PQCM.wasmCore.install({ bytes: new Uint8Array(fs.readFileSync(WASM)) });
  assert.ok(ok, 'wasm install failed: ' + PQCM.wasmCore.status.reason);
  assert.equal(PQCM.wasmCore.status.version, PQCM.wasmCore.CORE_VERSION, 'rust/core.wasm is a different version than src/wasm-core.js');
  PQCM.wasmCore.enabled = true;

  const docs = documents();
  const parseBad = [], coreBad = [];
  for (const c of docs) {
    const a = JSON.stringify(normRes(PQCM.parsers.parseSource(c.text)));
    const b = JSON.stringify(normRes(PQCM.wasmCore.parseSource(c.text)));
    if (a !== b) parseBad.push(c.name + '\n  js:   ' + a.slice(0, 300) + '\n  wasm: ' + b.slice(0, 300));
    const p = JSON.stringify(normParse(PQCM.core.parse(c.text)));
    const q = JSON.stringify(normParse(PQCM.wasmCore.parse(c.text)));
    if (p !== q) coreBad.push(c.name + '\n  js:   ' + p.slice(0, 300) + '\n  wasm: ' + q.slice(0, 300));
  }
  assert.deepEqual(parseBad.slice(0, 5), [], parseBad.length + ' of ' + docs.length + ' documents read differently by parseSource');
  assert.deepEqual(coreBad.slice(0, 5), [], coreBad.length + ' of ' + docs.length + ' documents read differently by parse');

  const classBad = [];
  for (const s of names(3000).concat(PROBES)) {
    const a = JSON.stringify(normClassify(PQCM.core.classify(s)));
    const b = JSON.stringify(normClassify(PQCM.wasmCore.classify(s)));
    if (a !== b) classBad.push(s + '\n  js:   ' + a + '\n  wasm: ' + b);
  }
  assert.deepEqual(classBad.slice(0, 5), [], classBad.length + ' names classified differently');
  assert.ok(docs.length > 40, 'corpus size ' + docs.length);
});

test('the WASM path falls back to JavaScript when it is not installed or not enabled', () => {
  const before = PQCM.wasmCore.enabled;
  PQCM.wasmCore.enabled = false;
  const t = 'RSA-1024\nECDSA P-256\n';
  assert.equal(JSON.stringify(normRes(PQCM.wasmCore.parseSource(t))), JSON.stringify(normRes(PQCM.parsers.parseSource(t))));
  assert.equal(PQCM.wasmCore.classify('RSA-1024').status, PQCM.core.classify('RSA-1024').status);
  PQCM.wasmCore.enabled = before;
});

test('the three input modes that stay in JavaScript are handed back, not guessed at', async () => {
  assert.ok(has, MISSING);
  await PQCM.wasmCore.install({ bytes: new Uint8Array(fs.readFileSync(WASM)) });
  PQCM.wasmCore.enabled = true;
  const conf = fs.readFileSync(path.join(root, 'tests/fixtures/nginx-default-nginx.conf'), 'utf8');
  const r = PQCM.wasmCore.parseSource(conf);
  assert.equal(r.mode, PQCM.parsers.parseSource(conf).mode, 'a TLS config must produce the JavaScript mode');
  const pem = '-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n';
  assert.equal(PQCM.wasmCore.parseSource(pem).mode, PQCM.parsers.parseSource(pem).mode);
});
