// Parity: the C++/WASM classifier must give the same status as the JS classifier.
const test = require('node:test'), assert = require('node:assert'), fs = require('fs'), path = require('path');
const root = path.join(__dirname, '..'), core = require(path.join(root, 'src/core.js'));
const NAMES = ['unknown', 'ok', 'pqc', 'hybrid', 'vulnerable', 'weak'];
const JSMAP = { review: 0, ok: 1, pqc: 2, hybrid: 3, vulnerable: 4, weak: 5 };
let wasm;
async function load() {
  if (wasm) return wasm;
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(path.join(root, 'classify.wasm')), {});
  const e = instance.exports; const ptr = e.input();
  wasm = s => { const b = Buffer.from(String(s), 'utf8').subarray(0, 4000); new Uint8Array(e.memory.buffer, ptr, b.length).set(b); return e.classify(b.length); };
  return wasm;
}
const TRICKY = ['RSA-2048', 'RSA-1024', 'rsa 512 bit', 'RSA-OAEP-SHA512', 'ECDSA with SHA-256', 'ecdsa-with-SHA256', 'X25519MLKEM768', 'X25519', 'ML-KEM-768', 'ML-DSA-65', 'SHA-1', 'MD5', 'SHA-256', 'AES-128-GCM', 'AES-256-GCM', 'TLSv1.0', 'TLSv1.3', 'SSLv3', 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384', 'AES128-SHA', 'AES256-GCM-SHA384', 'DHE-RSA-AES128-SHA', 'ffdhe2048', 'DSA', '3DES', 'RC4', 'Ed25519', 'secp256r1', 'prime256v1', 'P-384', 'SLH-DSA-SHA2-128s', 'falcon-512', 'HQC', 'LMS', 'xmss', 'pbkdf2', 'argon2id', 'HKDF', 'MGF1', 'rsaEncryption 1024', 'key 2048 bit', 'RSA + ML-KEM', 'sntrup761x25519-sha512', 'SSLv2 not offered', 'hello world', '', 'EC key', 'ec-', 'Blowfish', 'with RSA', 'sha1WithRSAEncryption', 'sha256WithRSAEncryption', 'RSA 4096'];
function corpus() {
  const out = new Set(TRICKY);
  const dirs = ['tests/fixtures', '.']; 
  for (const d of dirs) for (const f of fs.readdirSync(path.join(root, d))) {
    if (!/\.(json|txt)$/.test(f) || /^package/.test(f)) continue;
    let txt; try { txt = fs.readFileSync(path.join(root, d, f), 'utf8'); } catch (e) { continue; }
    try { for (const i of core.parse(txt).items) out.add(i.cname || i.text); } catch (e) {}
    txt.split(/\r?\n/).slice(0, 4000).forEach(l => { if (l.length < 200) out.add(l.trim()); });
  }
  return [...out];
}
const has = fs.existsSync(path.join(root, 'classify.wasm'));
test('wasm classifier matches the JS classifier on real and tricky inputs', { skip: has ? false : 'classify.wasm not built (run: pip install ziglang && npm run build:wasm)' }, async () => {
  const w = await load(), C = corpus(); let bad = [];
  for (const s of C) { const j = JSMAP[core.classify(s).status]; const x = w(s); if (j !== x) bad.push([s.slice(0, 80), NAMES[j], NAMES[x]]); }
  assert.ok(C.length > 300, 'corpus size ' + C.length);
  assert.deepEqual(bad.slice(0, 15), [], bad.length + ' mismatches out of ' + C.length);
});
