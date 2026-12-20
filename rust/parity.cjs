#!/usr/bin/env node
// Parity harness: the Rust/WASM reader against the JavaScript it replaces.
//
//   node rust/parity.cjs <path-to.wasm> [--verbose] [--limit N]
//
// The JavaScript side is the oracle: every input is read twice, once by src/parsers.js and src/core.js
// and once by the WASM module, and any difference is printed with the input that produced it.
// Read-only: nothing here writes to the repo.
const fs = require('fs');
const path = require('path');
const root = path.join(__dirname, '..');
const PQCM = require(path.join(root, 'src/index.js'));
require(path.join(root, 'src/wasm-core.js'));

const wasmPath = process.argv[2];
const verbose = process.argv.includes('--verbose');
if (!wasmPath) { console.error('usage: node rust/parity.cjs <path-to.wasm>'); process.exit(2); }
const bytes = fs.readFileSync(wasmPath);

let mem, ex;
function load() {
  const mod = new WebAssembly.Module(bytes);
  const inst = new WebAssembly.Instance(mod, {});
  ex = inst.exports; mem = ex.memory;
}
function call(fn, s, extra) {
  const b = Buffer.from(s, 'utf8');
  const p = ex.alloc(b.length);
  new Uint8Array(mem.buffer, p, b.length).set(b);
  const n = extra === undefined ? ex[fn](p, b.length) : ex[fn](p, b.length, extra);
  const out = Buffer.from(new Uint8Array(mem.buffer, ex.result_ptr(), n)).toString('utf8');
  ex.dealloc(p, b.length);
  return JSON.parse(out);
}

function normItem(i) {
  const o = {};
  for (const k of ['text', 'cname', 'type', 'where', 'roleHint', 'certKey', 'issuer', 'sizeKnown']) {
    if (i[k] !== undefined) o[k] = i[k];
  }
  return o;
}
function normRes(r) {
  const o = {
    mode: r.mode,
    items: (r.items || []).map(normItem),
    warnings: r.warnings || [],
    errors: r.errors || [],
  };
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
function j(x) { return JSON.stringify(x); }

// ---------------------------------------------------------------- inputs
function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else out.push(p);
  }
  return out;
}
function corpus() {
  const files = [];
  for (const d of ['tests/corpus', 'tests/fixtures', 'examples', 'docs']) {
    const p = path.join(root, d);
    if (fs.existsSync(p)) walk(p, files);
  }
  for (const f of ['sample-cbom.json', 'sample-scan.txt', 'tahsin.cdx.json']) files.push(path.join(root, f));
  const out = [];
  for (const f of files) {
    let st; try { st = fs.statSync(f); } catch { continue; }
    if (st.size > 4 * 1024 * 1024) continue;
    if (!/\.(json|txt|xml|conf|cfg|in|cf|log|md|pem|crt|csr|key|yaml|yml|ini|out)$/i.test(f)) continue;
    let txt; try { txt = fs.readFileSync(f, 'utf8'); } catch { continue; }
    out.push({ name: path.relative(root, f), text: txt });
  }
  return out;
}
function generated() {
  const out = [];
  const push = (name, text) => out.push({ name, text });
  push('empty', '');
  push('spaces', '   \n\t\n  ');
  push('one-name', 'RSA-1024');
  push('list', 'RSA-2048\nECDSA P-256\n# comment\nAES-128-GCM\nhello world\nnull');
  push('list-crlf', 'RSA-2048\r\nECDSA P-256\r\n');
  push('list-csv', 'rsaEncryption,host-1\nsha256WithRSAEncryption;host-2\nDSA\tport-3');
  push('json-bad', '{"components": [}');
  push('json-array-strings', '["RSA-2048","ECDSA P-256","nothing here"]');
  push('json-array-numbers', '[1,2,3]');
  push('json-array-mixed', '[1,"RSA-2048"]');
  push('json-empty-obj', '{}');
  push('json-null', 'null');
  push('json-string', '"RSA-1024"');
  push('cbom-min', JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.6', components: [{ type: 'crypto-asset', name: 'RSA-2048', cryptoProperties: { assetType: 'algorithm' } }] }));
  push('cbom-bad-spec', JSON.stringify({ bomFormat: 'CycloneDX', specVersion: '1.9', components: [] }));
  push('cbom-not-cdx', JSON.stringify({ bomFormat: 'SPDX', components: [] }));
  push('cbom-ibm-bad-version', JSON.stringify({ bomFormat: 'CBOM', specVersion: '9.9', components: [] }));
  push('cbom-ibm-min', JSON.stringify({ bomFormat: 'CBOM', specVersion: '1.4-cbom-1.0', version: 1, components: [{ type: 'crypto-asset', name: 'AES', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { variant: 'AES-128-GCM', primitive: 'block-cipher' } } }] }));
  push('jwks', JSON.stringify({ keys: [{ kty: 'RSA', n: 'a'.repeat(120) }, { kty: 'EC', crv: 'P-256' }, { kty: 'oct' }] }));
  push('jwt', 'token ' + 'eyJhbGciOiJSUzI1NiJ9' + '.' + 'eyJzdWIiOiIxIn0' + '.' + 'c2ln');
  push('jwt-none', 'eyJhbGciOiJub25lIn0.eyJhIjoxfQ.');
  push('jwt-bad', 'eyJ!!.eyJhIjoxfQ.sig');
  push('secret-pem', PEM + '\nMIIE\n-----END ' + 'RSA PRIVATE KEY-----');
  push('secret-aws', 'key ' + AWS + ' here');
  push('testssl-json', JSON.stringify([{ id: 'SSLv2', finding: 'offered' }, { id: 'TLS1_3', finding: 'offered' }, { id: 'cipherlist_3DES_IDEA', finding: '3DES offered' }, { id: 'scanTime', finding: 'x' }]));
  push('nmap-min', '<?xml version="1.0"?><nmaprun><host><address addr="1.2.3.4"/><ports><port portid="443"><state state="open"/><service name="https" tunnel="ssl"/><script id="ssl-enum-ciphers"><table key="TLSv1.2"><table key="ciphers"><table><elem key="name">ECDHE-RSA-AES256-GCM-SHA384</elem></table></table></table></script></port></ports></host></nmaprun>');
  push('nmap-doctype', '<!DOCTYPE nmaprun><nmaprun></nmaprun>');
  push('nmap-evil-doctype', '<!DOCTYPE x [<!ENTITY a "b">]><nmaprun></nmaprun>');
  push('nmap-broken', '<nmaprun><host></nmaprun>');
  push('nmap-junk', '<nmaprun>abc<host/></nmaprun>tail');
  push('scan-text', 'Testing protocols via sockets\n SSLv3      not offered (OK)\n TLS 1.2    offered (OK)\n TLS 1.3    offered (OK)\n Cipher: ECDHE-RSA-AES128-GCM-SHA256\n Public-Key: (2048 bit)\n RSA Key Strength: 1024\nProtocols offered: TLSv1.2, TLSv1.3\nPreferred: AES256-GCM-SHA384\n');
  push('scan-heading-dash', 'TLSv1.0\n -\nTLSv1.2 offered\n');
  push('long-line', 'x'.repeat(9000) + ' RSA-1024');
  push('binary', '\u0000\u0001\u0002' + 'a'.repeat(300));
  push('arabic', 'التشفير: RSA-1024\nالتوقيع: ECDSA P-256\n');
  push('emoji', '😀 RSA-1024 😀\n');
  push('uppercase', 'RSA-1024\nECDSA\n');
  push('nested-deep', '{"a":'.repeat(900) + '1' + '}'.repeat(900));
  push('too-large', 'x'.repeat(2 * 1024 * 1024 + 10));
  push('huge-nesting', JSON.stringify({ components: [{ type: 'crypto-asset', name: 'RSA-2048', cryptoProperties: { assetType: 'algorithm' } }] }));
  return out;
}
function fuzz(n) {
  // Mutations of real corpus text: the reader has to agree on damaged input too, not only on clean files.
  const base = corpus().filter(f => f.text.length < 400000);
  const out = [];
  let seed = 20261220;
  const rnd = k => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed % k; };
  const ALPH = ['<', '>', '"', "'", '{', '}', '[', ']', ',', ':', ';', '\\', '/', '\n', '\r', '\t', ' ', '-', '_', '.', '0', '9', 'a', 'Z', 'ا', '😀', '\u0000', '\u001b', 'eyJ', 'RSA-', 'TLSv1.', '3DES', 'SHA-1', 'md5'];
  for (let i = 0; i < n; i++) {
    const b = base[rnd(base.length)];
    if (!b) continue;
    let t = b.text;
    const edits = 1 + rnd(4);
    for (let k = 0; k < edits; k++) {
      const pos = rnd(t.length + 1);
      const op = rnd(3);
      if (op === 0) t = t.slice(0, pos) + ALPH[rnd(ALPH.length)] + t.slice(pos);
      else if (op === 1) t = t.slice(0, pos) + t.slice(Math.min(t.length, pos + 1 + rnd(20)));
      else t = t.slice(0, pos) + ALPH[rnd(ALPH.length)] + t.slice(Math.min(t.length, pos + 1 + rnd(5)));
      if (t.length > 300000) t = t.slice(0, 300000);
    }
    out.push({ name: 'fuzz:' + b.name + '#' + i, text: t });
  }
  return out;
}
// Probes for the places where the three backends genuinely differ, rather than where they agree.
// JavaScript's \b, \w and \d are ASCII; the regex crate's are Unicode-aware unless configured otherwise,
// and neither crate has a lookahead. Each line here is a case those differences can reach.
// Assembled from parts: this file is scanned by tests/build-secrets.test.js, which flags the shapes it
// looks for, so a probe that looks like a credential has to be built at run time.
const AWS = 'AKIA' + 'IOSFODNN7EXAMPLE';
const PEM = '-----BEGIN ' + 'RSA PRIVATE KEY-----';

function probes() {
  return [
    'SHA-256تش', 'تشSHA-256', AWS + 'تش', 'تش' + AWS, 'disabledتش',
    'hmac-sha-12', 'hmac-sha-1x', 'hmac-sha-1', 'rsa-10240', 'rsa-1024', 'rsa-1024x', 'key 10240',
    'RSA-1024تش', 'rsa_2048تش', 'SHA-1تش', 'sha1تش', 'MD5تش', 'aes-128تش', 'TLSv1.2تش',
    'eyJhbGciOiJub25lIn0.eyJhIjoxfQ.تش', 'تشeyJhbGciOiJub25lIn0.eyJhIjoxfQ.',
    'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384تش', 'SHA-512تش', 'sha-512',
  ];
}

function names(n) {
  const T = ['RSA', 'rsa-2048', 'RSA-1024', 'ECDSA', 'P-256', 'secp384r1', 'X25519', 'x448', 'Curve448', 'SM2', 'ElGamal', 'ECIES', 'Ed25519', 'DH', 'DHE', 'DSA', 'ML-KEM-768', 'ML-DSA-65', 'Kyber768', 'Dilithium3', 'SLH-DSA', 'XMSS', 'LMS', 'Falcon-512', 'HQC', 'sntrup761', 'MLKEM768', 'AES-128', 'AES-256-GCM', 'ChaCha20', 'SHA-1', 'SHA-256', 'SHA-3', 'MD5', 'HMAC', 'HKDF', 'DES', '3DES', 'RC4', 'Blowfish', 'SSLv3', 'TLSv1', 'TLS 1.0', 'TLS 1.1', 'TLSv1.2', 'TLS 1.3', 'TLS_AES_128_GCM_SHA256', 'ECDHE', 'WITH', 'camellia128-sha', 'aes128-sha', 'bit', '1024', '4096', 'key', 'cert', 'sha1WithRSAEncryption', 'AES128-SHA', 'RSA-OAEP-SHA512', 'hmac-sha-1', 'hmac-sha-12', 'ssh-rsa', 'jwt none', 'SHA-224', 'AES-192', 'pbkdf2', 'argon2id', 'ML-KEM', 'Kyber', 'RS256'];
  const SEP = ['-', '_', ' ', '', '/', '+', ':', '\t', '.'];
  let seed = 424242;
  const rnd = k => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed % k; };
  const out = [];
  for (const t of T) out.push(t);
  for (let i = 0; i < n; i++) {
    let s = ''; const k = 1 + rnd(4);
    for (let j = 0; j < k; j++) { let t = T[rnd(T.length)]; if (rnd(3) === 0) t = t.toUpperCase(); else if (rnd(3) === 0) t = t.toLowerCase(); s += (j ? SEP[rnd(SEP.length)] : '') + t; }
    out.push(s);
  }
  return out;
}

// ---------------------------------------------------------------- run
PQCM.wasmCore.install({ bytes: new Uint8Array(bytes) }).then(ok => { if (!ok) { console.error('wasm install failed: ' + PQCM.wasmCore.status.reason); process.exit(3); } run(); });
function run() {
PQCM.wasmCore.enabled = true;
const limit = (() => { const i = process.argv.indexOf('--limit'); return i > 0 ? +process.argv[i + 1] : 0; })();
const probeList = probes();
let cases = corpus().concat(generated()).concat(fuzz(600))
  .concat(probeList.map(t => ({ name: 'probe:' + t, text: t })))
  .concat(probeList.map(t => ({ name: 'probe-line:' + t, text: ' Cipher: ' + t + '\nPublic-Key: (2048 bit)\n' })));
if (limit) cases = cases.slice(0, limit);

const fails = { parse: [], classify: [], core: [] };
let nParse = 0, nDelegate = 0, nClassify = 0, nCore = 0;
const t0 = Date.now();

for (const c of cases) {
  // parseSource
  let oracle;
  try { oracle = PQCM.parsers.parseSource(c.text); } catch (e) { oracle = { mode: 'throw', items: [], warnings: [], errors: ['throw:' + e.message] }; }
  let got;
  try { got = PQCM.wasmCore.parseSource(c.text); } catch (e) { got = { mode: 'wasm-throw', items: [], warnings: [], errors: [String(e)] }; }
  if (got.delegate) { nDelegate++; }
  else {
    nParse++;
    const a = j(normRes(oracle)), b = j(normRes(got));
    if (a !== b) fails.parse.push({ name: c.name, oracle: a, got: b, text: c.text });
  }
  // core.parse (CBOM walk only)
  nCore++;
  const o2 = PQCM.core.parse(c.text);
  const g2 = PQCM.wasmCore.parse(c.text);
  const oc = normParse(o2), gc = normParse(g2);
  if (j(oc) !== j(gc)) fails.core.push({ name: c.name, oracle: j(oc), got: j(gc), text: c.text });
}

for (const s of probeList) {
  nClassify++;
  const o = PQCM.core.classify(s);
  const g = PQCM.wasmCore.classify(s);
  if (j(normClassify(o)) !== j(normClassify(g))) fails.classify.push({ name: 'probe:' + s, oracle: j(normClassify(o)), got: j(normClassify(g)) });
  nCore++;
  const oc2 = normParse(PQCM.core.parse(s)), gc2 = normParse(PQCM.wasmCore.parse(s));
  if (j(oc2) !== j(gc2)) fails.core.push({ name: 'probe:' + s, oracle: j(oc2), got: j(gc2) });
}

for (const s of names(3000)) {
  nClassify++;
  const o = PQCM.core.classify(s);
  const g = PQCM.wasmCore.classify(s);
  if (j(normClassify(o)) !== j(normClassify(g))) fails.classify.push({ name: s, oracle: j(normClassify(o)), got: j(normClassify(g)) });
}

const ms = Date.now() - t0;
function show(kind, list) {
  console.log(`\n== ${kind}: ${list.length} mismatch(es)`);
  for (const f of list.slice(0, verbose ? 50 : 6)) {
    console.log(`\n-- ${f.name}`);
    if (f.text !== undefined) console.log('   input: ' + JSON.stringify(f.text.slice(0, 160)) + (f.text.length > 160 ? '…' : ''));
    const a = f.oracle, b = f.got;
    if (typeof a === 'string' && a.length > 400) {
      let i = 0; while (i < Math.min(a.length, b.length) && a[i] === b[i]) i++;
      console.log('   oracle: …' + a.slice(Math.max(0, i - 60), i + 200));
      console.log('   wasm  : …' + b.slice(Math.max(0, i - 60), i + 200));
    } else {
      console.log('   oracle: ' + a);
      console.log('   wasm  : ' + b);
    }
  }
}
console.log(`cases ${cases.length} · parseSource ${nParse} (+${nDelegate} delegated to JS) · classify ${nClassify} · core.parse ${nCore} · ${ms} ms`);
show('parseSource', fails.parse);
show('classify', fails.classify);
show('core.parse', fails.core);
const total = fails.parse.length + fails.classify.length + fails.core.length;
console.log(`\n${total === 0 ? 'PARITY: exact' : 'PARITY: ' + total + ' mismatches'}`);
process.exit(total === 0 ? 0 : 1);
}
