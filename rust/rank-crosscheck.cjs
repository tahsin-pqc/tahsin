#!/usr/bin/env node
// The cross-check behind crosscheck.html: the priority decision computed twice, in JavaScript
// (src/analyze.js) and in Rust (rust/core-wasm/src/rank.rs, compiled to WASM), over the same assets.
//
//   node rust/rank-crosscheck.cjs [--wasm rust/core.wasm] [--out data/crosscheck.json] [--generated 300000]
//
// It writes data/crosscheck.json, and the page prints the numbers from that file: the record counts, the
// mismatch count, the module size and the date. Nothing on the page is typed in by hand.
//
// The JavaScript side is the oracle. A mismatch is printed with the asset that produced it.
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const root = path.join(__dirname, '..');
const PQCM = require(path.join(root, 'src/index.js'));
require(path.join(root, 'src/wasm-core.js'));

const arg = (k, d) => { const i = process.argv.indexOf('--' + k); return i > 0 ? process.argv[i + 1] : d; };
const wasmPath = arg('wasm', path.join(root, 'rust', 'core.wasm'));
const outPath = arg('out', path.join(root, 'data', 'crosscheck.json'));
const GENERATED = +arg('generated', 300000);

const bytes = fs.readFileSync(wasmPath);

function walk(dir, out = []) {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else out.push(p);
  }
  return out;
}

// Every asset the tool extracts from a real document, with the settings that produced its rank.
function realAssets() {
  const files = [];
  for (const d of ['tests/corpus', 'tests/fixtures']) if (fs.existsSync(path.join(root, d))) walk(path.join(root, d), files);
  for (const f of ['sample-cbom.json', 'sample-scan.txt']) files.push(path.join(root, f));
  const out = [];
  for (const f of files) {
    if (!/\.(json|txt|xml|conf|cfg|in|log)$/i.test(f)) continue;
    let text; try { text = fs.readFileSync(f, 'utf8'); } catch { continue; }
    if (text.length > 2 * 1024 * 1024) continue;
    // Every document is ranked under the settings that move the rank: the data set's lifetime,
    // sensitivity and impact. One record is one asset under one setting, which is the decision a
    // reader would see.
    for (const [life, sens, impact] of [[10, 'high', 'medium'], [0, 'high', 'medium'], [25, 'high', 'medium'], [10, 'low', 'medium'], [10, 'high', 'high']]) {
      let res; try { res = PQCM.analyze.analyze({ sources: [{ text, life, sens, impact, label: path.basename(f) }] }); } catch { continue; }
      for (const it of res.items) out.push({ it, settings: { life, sens, impact } });
    }
  }
  return out;
}

// Generated assets: names built from the vocabulary the classifier knows, across the settings that move
// the rank (data-set lifetime, sensitivity, impact, and per-asset lifetime / trust lifetime / effort).
function generatedAssets(n) {
  const T = ['RSA', 'RSA-1024', 'RSA-2048', 'RSA-4096', 'ECDSA', 'P-256', 'secp384r1', 'X25519', 'Ed25519', 'DH', 'DHE', 'ffdhe2048', 'DSA', 'ML-KEM-768', 'ML-DSA-65', 'Kyber768', 'Dilithium3', 'SLH-DSA', 'XMSS', 'LMS', 'Falcon-512', 'HQC', 'sntrup761', 'AES-128', 'AES-256-GCM', 'ChaCha20', 'SHA-1', 'SHA-256', 'SHA-384', 'MD5', 'HMAC-SHA1', 'HMAC-SHA-256', 'HMAC-MD5', 'HKDF', 'PBKDF2', 'DES', '3DES', 'RC4', 'Blowfish', 'SSLv3', 'TLSv1.0', 'TLSv1.2', 'TLSv1.3', 'TLS_AES_128_GCM_SHA256', 'ECDHE-RSA-AES128-GCM-SHA256', 'AES128-SHA', 'DES-CBC3-SHA', 'rsaEncryption', 'sha1WithRSAEncryption', 'ecdsa-with-SHA256', 'RSA key exchange', 'root CA certificate', 'code-signing certificate', 'firmware signing key', 'intermediate CA', 'ECDHE', 'with RSA', 'signature'];
  const TYPES = ['algorithm', 'certificate', 'protocol', 'cipher suite', 'key', 'asset'];
  const LIVES = [0, 5, 10, 15, 25];
  const SENS = ['high', 'medium', 'low'];
  const IMPACT = ['high', 'medium', 'low'];
  const CE = ['', 'config', 'library', 'vendor', 'hardware'];
  let seed = 20261220;
  const rnd = k => { seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0; return seed % k; };
  const out = [];
  for (let i = 0; i < n; i++) {
    const k = 1 + rnd(3);
    let name = '';
    for (let j = 0; j < k; j++) name += (j ? ['-', ' ', '_', '/'][rnd(4)] : '') + T[rnd(T.length)];
    const life = LIVES[rnd(LIVES.length)];
    const sens = SENS[rnd(SENS.length)];
    const impact = IMPACT[rnd(IMPACT.length)];
    const over = {};
    if (rnd(3) === 0) over.cl = [0, 5, 10, 20, 30][rnd(5)];
    if (rnd(3) === 0) over.tl = [0, 5, 10, 20, 30][rnd(5)];
    if (rnd(3) === 0) over.ce = CE[rnd(CE.length)] || undefined;
    out.push({ name, type: TYPES[rnd(TYPES.length)], life, sens, impact, over });
  }
  return out;
}

function rankInput(it, over) {
  const parts = (it.type === 'cipher suite' || it.type === 'asset' || (it.type === 'certificate' && /with/i.test(it.text)))
    ? (PQCM.suites.expand(it.text) || []).map(p => String(p[0])) : [];
  return {
    asset: {
      text: it.text, cname: it.cname || '', type: it.type || '', roleHint: it.roleHint || '',
      longSig: !!it.longSig, sens: it.sens || 'high', impact: it.impact || 'medium', life: it.life == null ? 10 : it.life,
      cl: it.ctx && it.ctx.cl ? it.cl : undefined,
      tl: it.ctx && it.ctx.tl ? it.tl : undefined,
      ce: it.ctx && it.ctx.ce ? it.ce : undefined,
      parts,
    },
    settings: { Z: 15, Y: 5 },
  };
}

(async () => {
  const ok = await PQCM.wasmCore.install({ bytes: new Uint8Array(bytes) });
  if (!ok) { console.error('wasm install failed: ' + PQCM.wasmCore.status.reason); process.exit(2); }
  PQCM.wasmCore.enabled = true;

  const real = realAssets();
  const mismatches = [];
  let checked = 0;
  for (const { it } of real) {
    checked++;
    const got = PQCM.wasmCore.rank(rankInput(it, {}));
    if (got.pr !== it.pr) mismatches.push({ where: 'corpus', text: it.text, type: it.type, js: it.pr, rust: got.pr });
  }

  // Generated cases run in batches: one source per settings combination, so the oracle is the real
  // analyzer and not a reimplementation of it.
  const gen = generatedAssets(GENERATED);
  const batches = new Map();
  for (const g of gen) {
    const key = g.life + '|' + g.sens + '|' + g.impact;
    if (!batches.has(key)) batches.set(key, []);
    batches.get(key).push(g);
  }
  let genChecked = 0;
  for (const [key, list] of batches) {
    const [life, sens, impact] = key.split('|');
    const over = {};
    for (const g of list) if (g.over && Object.keys(g.over).length) over[g.name.toLowerCase().trim()] = g.over;
    // One name per line: the plain-list reader keeps them apart.
    const text = list.map(g => g.name).join('\n');
    let res;
    try { res = PQCM.analyze.analyze({ sources: [{ text, life: +life, sens, impact, label: 'generated' }], over }); } catch (e) { continue; }
    const byText = new Map();
    for (const it of res.items) if (!byText.has(it.text)) byText.set(it.text, it);
    for (const g of list) {
      const it = byText.get(g.name);
      if (!it) continue;
      genChecked++;
      const got = PQCM.wasmCore.rank(rankInput(it, g.over));
      if (got.pr !== it.pr) mismatches.push({ where: 'generated', text: g.name, type: it.type, js: it.pr, rust: got.pr, settings: { life: +life, sens, impact, over: g.over } });
    }
  }

  const size = fs.statSync(wasmPath).size;
  const report = {
    generatedAt: new Date().toISOString().slice(0, 10),
    module: path.relative(root, wasmPath),
    moduleBytes: size,
    moduleSha256: crypto.createHash('sha256').update(bytes).digest('hex'),
    records: checked,
    generatedCases: genChecked,
    mismatches: mismatches.length,
    samples: mismatches.slice(0, 10),
    sources: real.length ? new Set(real.map(r => r.it.src)).size : 0,
  };
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, JSON.stringify(report, null, 1) + '\n');
  console.log(`${checked} real records + ${genChecked} generated cases · ${mismatches.length} mismatch(es) · module ${size} bytes`);
  if (mismatches.length) console.log(JSON.stringify(mismatches.slice(0, 5), null, 1));
  process.exit(mismatches.length ? 1 : 0);
})();
