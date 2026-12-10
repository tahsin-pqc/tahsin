// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// Random-mutation fuzzing over the parsers, which are the whole attack surface: everything the tool
// reads arrives as text a stranger wrote, and every format it accepts (CycloneDX CBOM, nmap XML,
// testssl JSON and text, PEM blocks, OpenSSL and SSH configuration) is parsed by hand here.
//
// The harness is deterministic. A seed and an iteration count reproduce the same mutations on any
// machine, so a failure found at 3 a.m. is a failure a test can hold forever: the exact input is
// written to a file and the exit code is 1.
//
// What it asserts, per mutation:
//   1. parseSource never throws, and always answers with the four fields the caller reads.
//   2. The same text parsed twice gives the same answer (no state carried between calls).
//   3. analyze() never throws on the same text, and every finding it returns is a string with a count.
//   4. A private-key header anywhere in the input is refused as a secret before anything else runs.
//   5. Object.prototype is not polluted by a "__proto__" or "constructor" component.
//   6. One iteration stays inside a time budget, so a quadratic parse shows up as a failure rather
//      than as a hung nightly job.
//
// Run: node scripts/fuzz-parsers.js                      (2000 iterations, seed 1)
//      node scripts/fuzz-parsers.js --iterations 50000 --seed 7
//      node scripts/fuzz-parsers.js --only cbom --iterations 20000
//      node scripts/fuzz-parsers.js --keep /tmp/fuzz     (where a failing input is written)
const fs = require('fs');
const path = require('path');

const ROOT = path.join(__dirname, '..');
require(path.join(ROOT, 'src/index.js'));
const M = globalThis.PQCM;

const BUDGET_MS = 2000; // one mutation of one input, generous for a text parser
const SECRET = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/;

// mulberry32: small, fast, and identical everywhere, so a seed means one exact sequence.
function rng(seed) {
  let a = seed >>> 0;
  return function () {
    a = (a + 0x6D2B79F5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const SYNTHETIC = {
  cbom: JSON.stringify({
    bomFormat: 'CycloneDX', specVersion: '1.6',
    components: [
      { type: 'cryptographic-asset', name: 'TLS', cryptoProperties: { assetType: 'protocol', protocolProperties: { type: 'tls', version: '1.2', cipherSuites: [{ name: 'TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256', algorithms: [{ name: 'AES-128-GCM' }] }] } } },
      { type: 'cryptographic-asset', name: 'rsa-2048', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'pke', parameterSetIdentifier: '2048' } } },
      { type: 'library', name: 'openssl' },
    ],
  }, null, 2),
  nmap: '<?xml version="1.0"?><nmaprun><host><ports><port protocol="tcp" portid="443"><script id="ssl-enum-ciphers"><table><elem key="name">TLSv1.2</elem><table key="ciphers"><table><elem key="name">TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384</elem></table></table></script></port></ports></host></nmaprun>',
  testssl: '{"scanResult":[{"id":"cipherlist_standard","finding":["x","TLS_AES_256_GCM_SHA384","ECDHE-RSA-AES128-GCM-SHA256"]}],"protocols":[{"id":"SSLv3","finding":"not offered"}]}',
  scan: 'Testing protocols via sockets except NPN+ALPN\n TLS 1.2  x25519  ECDHE-RSA-AES256-GCM-SHA384  2048 bit RSA\n TLS 1.3  TLS_AES_128_GCM_SHA256\n RSA-1024\n DSA-1024\n',
  pem: '-----BEGIN CERTIFICATE-----\nMIIBszCCAVmgAwIBAgIUJ+1U\n-----END CERTIFICATE-----\n',
  ssh: 'Host *\n  HostKeyAlgorithms ssh-rsa,rsa-sha2-256\n  KexAlgorithms diffie-hellman-group1-sha1\n  Ciphers aes128-cbc\n',
  conf: 'ssl_protocols TLSv1 TLSv1.1;\nssl_ciphers RC4-SHA:DES-CBC3-SHA;\nssl_prefer_server_ciphers on;\n',
};

function corpus(only) {
  const dir = path.join(ROOT, 'tests', 'fixtures');
  const out = [];
  const want = only ? [only] : Object.keys(SYNTHETIC);
  for (const k of want) if (SYNTHETIC[k]) out.push({ name: 'synthetic-' + k, text: SYNTHETIC[k] });
  if (!only || only === 'fixtures') {
    for (const f of fs.readdirSync(dir)) {
      const p = path.join(dir, f);
      if (!fs.statSync(p).isFile() || /\.md$/.test(f)) continue;
      if (only === 'fixtures' || !only) out.push({ name: f, text: fs.readFileSync(p, 'utf8') });
    }
  }
  return out;
}

const NOISE = ['\u0000', '\u001b[31m', '\ufffd', '\ud800', '"', '\\', '{', '}', '[', ']', '<', '>', '&', ':', ',', ' ', '\n', '\t', '%s', '${x}', 'null', 'undefined', 'NaN', '-1', '1e999'];

function mutate(text, rand, seedText) {
  const kind = Math.floor(rand() * 9);
  const i = Math.floor(rand() * Math.max(1, text.length));
  const j = Math.min(text.length, i + 1 + Math.floor(rand() * 200));
  switch (kind) {
    case 0: // flip one character
      return text.slice(0, i) + String.fromCharCode(Math.floor(rand() * 0x2ffff)) + text.slice(i + 1);
    case 1: // truncate, including to nothing
      return text.slice(0, i);
    case 2: // duplicate a range, which grows nesting and repetition
      return text.slice(0, j) + text.slice(i, j) + text.slice(j);
    case 3: // splice another input in
      return text.slice(0, i) + seedText.slice(0, 1 + Math.floor(rand() * 400)) + text.slice(i);
    case 4: // insert noise
      return text.slice(0, i) + NOISE[Math.floor(rand() * NOISE.length)] + text.slice(i);
    case 5: // deep nesting
      return text.slice(0, i) + '['.repeat(1 + Math.floor(rand() * 3000)) + text.slice(i);
    case 6: // one long token (20 KB, enough to trip a line-oriented parse without turning the run into a stress test)
      return text.slice(0, i) + 'A'.repeat(1 + Math.floor(rand() * 20000)) + text.slice(i);
    case 7: { // a prototype-pollution component
      const comp = JSON.stringify({ components: [{ name: '__proto__', type: 'cryptographic-asset', cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'hash' } } }, { name: 'constructor', type: 'cryptographic-asset', cryptoProperties: { assetType: 'algorithm' } }] });
      return text.slice(0, i) + comp + text.slice(i);
    }
    default: // a private key header, which must be refused
      return text.slice(0, i) + '-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAK\n-----END RSA PRIVATE KEY-----\n' + text.slice(i);
  }
}

function shape(r) {
  return r && typeof r.mode === 'string' && Array.isArray(r.items) && Array.isArray(r.warnings) && Array.isArray(r.errors);
}

function run(opts) {
  opts = opts || {};
  const iterations = opts.iterations == null ? 2000 : opts.iterations;
  const seed = opts.seed == null ? 1 : opts.seed;
  const keep = opts.keep || '/tmp';
  const rand = rng(seed);
  const inputs = corpus(opts.only);
  const failures = [];
  const stats = { iterations: 0, parses: 0, items: 0, slowest: { ms: 0, input: '', kind: '' } };
  if (!inputs.length) throw new Error('no corpus for --only ' + opts.only);

  const protoKeys = () => Object.getOwnPropertyNames(Object.prototype).sort().join(',');
  const protoBefore = protoKeys();

  for (let n = 0; n < iterations; n++) {
    const src = inputs[Math.floor(rand() * inputs.length)];
    const other = inputs[Math.floor(rand() * inputs.length)];
    const text = mutate(src.text, rand, other.text);
    const where = { iteration: n, seed, input: src.name, bytes: text.length };
    const fail = (why, extra) => {
      const rec = Object.assign({}, where, { why }, extra || {});
      const file = path.join(keep, 'fuzz-failure-' + seed + '-' + n + '.txt');
      try { fs.writeFileSync(file, text); rec.saved = file; } catch (e) { /* keep going: the record still names it */ }
      failures.push(rec);
      return rec;
    };

    let r1, r2;
    const t0 = Date.now();
    try { r1 = M.parsers.parseSource(text); } catch (e) { fail('parseSource threw: ' + (e && e.message), { stack: e && e.stack && String(e.stack).split('\n').slice(0, 4).join(' | ') }); continue; }
    const ms = Date.now() - t0;
    stats.parses++;
    if (ms > stats.slowest.ms) stats.slowest = { ms, input: src.name, kind: 'parseSource', bytes: text.length };
    if (ms > BUDGET_MS) fail('parseSource took ' + ms + 'ms on ' + text.length + ' bytes');
    if (!shape(r1)) { fail('parseSource returned the wrong shape: ' + JSON.stringify(Object.keys(r1 || {}))); continue; }
    stats.items += r1.items.length;

    try { r2 = M.parsers.parseSource(text); } catch (e) { fail('parseSource threw on the second call: ' + (e && e.message)); continue; }
    if (r2.items.length !== r1.items.length || String(r2.errors) !== String(r1.errors)) fail('parseSource is not deterministic: ' + r1.items.length + ' then ' + r2.items.length + ' items');

    if (SECRET.test(text) && !r1.errors.includes('secret')) fail('a private key header reached the parser: errors were ' + JSON.stringify(r1.errors));

    try {
      const a = M.analyze.analyze({ sources: [{ label: src.name, text }] });
      if (!Array.isArray(a.list) || !a.counts || typeof a.counts.total !== 'number') fail('analyze returned the wrong shape');
      else {
        const bad = a.list.find(g => typeof g.text !== 'string' || typeof g.count !== 'number');
        if (bad) fail('analyze returned a finding without a name or a count');
        if (!(a.days >= 0) || !(a.months >= 0)) fail('analyze returned a negative estimate: ' + a.days + ' days, ' + a.months + ' months');
      }
    } catch (e) { fail('analyze threw: ' + (e && e.message), { stack: e && e.stack && String(e.stack).split('\n').slice(0, 4).join(' | ') }); }

    const protoNow = protoKeys();
    if (protoNow !== protoBefore) fail('Object.prototype changed: ' + protoNow);

    stats.iterations++;
    if (failures.length >= 5) break; // five distinct shapes of breakage is enough for one run
  }
  return { failures, stats };
}

module.exports = { run, mutate, corpus, rng, SYNTHETIC, BUDGET_MS };

if (require.main === module) {
  const arg = k => { const i = process.argv.indexOf('--' + k); return i > -1 ? process.argv[i + 1] : null; };
  const opts = {
    iterations: arg('iterations') ? Number(arg('iterations')) : 2000,
    seed: arg('seed') ? Number(arg('seed')) : 1,
    only: arg('only'),
    keep: arg('keep') || '/tmp',
  };
  const started = Date.now();
  const { failures, stats } = run(opts);
  console.log('fuzz: ' + stats.iterations + ' mutations, ' + stats.parses + ' parses, ' + stats.items + ' assets read, ' +
    (Date.now() - started) + 'ms total; slowest ' + stats.slowest.ms + 'ms on ' + stats.slowest.input + ' (' + stats.slowest.bytes + ' bytes)');
  if (!failures.length) { console.log('fuzz: no invariant broken (seed ' + opts.seed + ')'); process.exit(0); }
  for (const f of failures) console.log('FAIL ' + JSON.stringify(f));
  console.log('fuzz: ' + failures.length + ' failure(s); the inputs are written under ' + opts.keep);
  process.exit(1);
}
