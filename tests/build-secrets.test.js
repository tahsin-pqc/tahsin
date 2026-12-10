// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Nothing in this tree, and nothing a build writes, may carry a private key, a token or a credential.
// Two scans, one detector: scripts/scan-secrets.js reads the tree, and the same function reads the
// single-file CLI built in a temporary copy of it. Every rule is first proved to fire on a real sample of
// the form it claims to catch, so a rule that looks for nothing cannot pass by finding nothing.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const { spawnSync } = require('child_process');
const { RULES, ALLOW, scanBuffer, scanTree, looksPrivate } = require('../scripts/scan-secrets');
const root = path.join(__dirname, '..');
const sha = b => crypto.createHash('sha256').update(b).digest('hex');
const rulesOf = buf => scanBuffer(Buffer.from(buf), 'sample.txt').map(h => h.rule);

// Copy the tree the build reads, so the build never writes into the checkout.
function tree() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-build-'));
  for (const d of ['src', 'cli', 'vendor/noble']) fs.cpSync(path.join(root, d), path.join(dir, d), { recursive: true });
  for (const f of ['pqsign.js', 'package.json']) fs.copyFileSync(path.join(root, f), path.join(dir, f));
  return dir;
}
function build(dir) {
  const r = spawnSync(process.execPath, [path.join(dir, 'cli', 'build.js')], { cwd: dir, encoding: 'utf8', timeout: 120000 });
  assert.equal(r.status, 0, 'the CLI build failed: ' + r.stdout + r.stderr);
  return fs.readFileSync(path.join(dir, 'dist', 'pqcheck.js'));
}

// ---- the detector must catch every form it claims to catch ----
test('every rule fires on a real sample of the form it names', () => {
  const { privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const pem = privateKey.export({ type: 'pkcs8', format: 'pem' });
  const der = privateKey.export({ type: 'pkcs8', format: 'der' });
  // Each sample is assembled from parts, so this file does not itself contain the shapes it tests for.
  // A scan that flags its own test file is a scan that would flag the next honest file too.
  const samples = {
    'private-key-pem': pem,
    'private-key-der': 'const k = "' + der.toString('base64') + '";\n',
    'private-key-truncated': '-----BEGIN PRIVATE KEY-----\n' + crypto.randomBytes(90).toString('base64') + '\n',
    'aws-access-key-id': 'key = ' + 'AKIA' + 'IOSFODNN7EXAMPLE' + '\n',
    'github-token': 'token: ' + 'gh' + 'p_' + 'a1B2c3D4'.repeat(5) + '\n',
    'slack-token': 'hook https://hooks.slack.com/services/' + 'xo' + 'xb-' + '1234567890-abcdefghij' + '\n',
    'google-api-key': 'k = ' + 'AI' + 'za' + 'SyA1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q' + '\n',
    'stripe-key': 'k = ' + 'sk' + '_live_' + 'a1B2c3D4e5F6g7H8i9J0k1L2' + '\n',
    'npm-token': 'np' + 'm_' + 'a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8' + '\n',
    jwt: 't = ' + 'ey' + 'JhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLXNpZ25hdHVyZQ' + '\n',
    'bearer-header': 'Author' + 'ization: Bearer a1b2c3d4e5f6g7h8i9j0\n',
    'url-basic-auth': 'db = postgres' + '://scanner:S3cretPassw0rd@db.internal:5432/app\n',
    'encoded-pem': 'b64 = "' + Buffer.from(pem).toString('base64') + '"\n',
    'secret-assignment': 'client_secret = "' + 'Abc123Xyz789QwEr' + '"\n',
  };
  for (const rule of RULES) {
    if (rule.kind === 'path') continue;
    assert.ok(samples[rule.id], 'no sample was written for rule ' + rule.id);
    assert.ok(rulesOf(samples[rule.id]).includes(rule.id), 'rule ' + rule.id + ' did not fire on its own sample');
  }
  // Path rules read the name, so they are driven by the name alone.
  for (const [rel, rule] of [['deploy/id_rsa', 'private-key-file'], ['app/.env', 'dotenv-file'], ['.netrc', 'credential-file']]) {
    assert.ok(scanBuffer(Buffer.from(''), rel).some(h => h.rule === rule), rule + ' did not fire on ' + rel);
  }
  // ...and the placeholder that is allowed through must not fire.
  assert.ok(!scanBuffer(Buffer.from('.env.example'), '.env.example').length, '.env.example was treated as a dotenv file');
});

test('code that builds a PEM block is not reported as a key', () => {
  // The shapes that made the first version of this scan noisy: a template that wraps a key at run time,
  // a regex that names the header, and a placeholder body. None of them is key material.
  const code = [
    "const wrap = b => '-----BEGIN PRIVATE KEY-----\\n' + b + '\\n-----END PRIVATE KEY-----';",
    "const re = /-----BEGIN ([A-Z0-9 ]+)-----([\\s\\S]+?)-----END \\1-----/;",
    "const header = '-----BEGIN PRIVATE KEY-----';",
    "const body = '-----BEGIN PRIVATE KEY-----\\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\\n-----END PRIVATE KEY-----';",
  ];
  for (const line of code) assert.deepEqual(rulesOf(line), [], 'reported as a key: ' + line);
});

// ---- the tree ----
test('no private key, token or credential is in this tree, in any form', () => {
  const result = scanTree(root);
  assert.deepEqual(result.open, [], 'unallowlisted secret material: ' + JSON.stringify(result.open, null, 2));
  assert.ok(result.scanned > 600, 'the scan read ' + result.scanned + ' files: that is not this tree');
});

test('every allowlisted hit still exists, so the list cannot hide a new file', () => {
  const result = scanTree(root);
  const seen = new Set(result.allowed.map(h => h.path + ' ' + h.rule));
  for (const entry of ALLOW) {
    assert.ok(entry.reason && entry.reason.length > 40, 'allowlist entry for ' + entry.path + ' carries no reason');
    for (const rule of entry.rules) {
      assert.ok(seen.has(entry.path + ' ' + rule),
        'allowlist says ' + entry.path + ' is a known ' + rule + ', but the scan no longer finds one: remove the entry');
    }
  }
  // No private key at all, allowed or not. The tree carried one fixture key until v1.29.48; every test
  // that needs a TLS identity now makes one in its own process (cli/lib/loopcert.js), so the only key in
  // the tree would be a new one somebody committed, and there is none.
  const pemKeys = result.allowed.filter(h => h.rule === 'private-key-pem').map(h => h.path);
  assert.deepEqual([...new Set(pemKeys)], [], 'a private key is back in the tree: ' + JSON.stringify(pemKeys));
});

// ---- what a build writes ----
test('the built single file carries no private key, in any form', () => {
  const dir = tree();
  const dist = build(dir);
  assert.ok(dist.length > 500000, 'the build looks too small to be the whole tool: ' + dist.length);
  assert.deepEqual(scanBuffer(dist, 'dist/pqcheck.js'), []);
  assert.ok(!/LOOP_KEY|LOOP_CERT/.test(dist.toString('latin1')), 'the build still names the removed key constants');
});

test('no private key reaches the build, and the build does not change between runs', () => {
  // The key used here is made in this process, so this cannot pass by the key having been deleted from
  // the tree: it asks whether the build can carry key material at all.
  const pair = require('../cli/lib/loopcert').newPair();
  const body = String(pair.key).split('\n').filter(l => l && !l.startsWith('-----')).join('');
  const dir = tree();
  const first = build(dir), second = build(dir);
  assert.equal(sha(first), sha(second), 'two builds of the same tree differ: something at build time is random or keyed');
  assert.ok(!first.toString('latin1').includes(body.slice(0, 64)), 'key material generated for a test reached the build');
  assert.ok(!/-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/.test(first.toString('latin1')),
    'the build carries a PEM private key');
  assert.ok(!first.toString('latin1').includes('test-key.pem'));
  assert.ok(!first.toString('latin1').includes('test-cert.pem'));
});

test('the test key that shipped until v1.29.48 is gone, and nothing still reads it', () => {
  const fixtures = path.join(root, 'cli', 'test', 'fixtures');
  for (const f of ['test-key.pem', 'test-cert.pem']) {
    assert.ok(!fs.existsSync(path.join(fixtures, f)),
      f + ' is back in the tree: a private key committed to the source ships in every archive and every ' +
      'scanner flags it. Tests that need a TLS identity call cli/lib/loopcert.js newPair() instead.');
  }
  const readers = [];
  for (const f of fs.readdirSync(path.join(root, 'tests'))) {
    const p = path.join(root, 'tests', f);
    if (!f.endsWith('.js') || f === 'build-secrets.test.js' || !fs.statSync(p).isFile()) continue; // this file names them on purpose
    const text = fs.readFileSync(p, 'utf8');
    if (text.includes('test-key.pem') || text.includes('test-cert.pem')) readers.push(f);
  }
  assert.deepEqual(readers, [], 'these tests still name the removed fixture files: ' + JSON.stringify(readers));
});

test('the build scripts do not read a private key into anything they write', () => {
  const scripts = ['build.js', 'build-esm.js', 'gen-pages.js', 'attestation-build.js', 'hash-assets.js', 'check-repro.js',
    'cli/build.js', 'scripts/make-bundle.mjs', 'scripts/bundle-verify.mjs', 'scripts/build-wasm.mjs',
    'scripts/publish-proof-files.mjs', 'scripts/make-examples.mjs', 'scripts/proof.mjs'];
  for (const f of scripts) {
    const text = fs.readFileSync(path.join(root, f), 'utf8');
    if (f !== 'scripts/proof.mjs') {
      assert.ok(!/PROOF_KEY|keys\/|proof-key/.test(text), f + ' reads signing key material');
    }
  }
  const signer = fs.readFileSync(path.join(root, 'scripts/proof.mjs'), 'utf8');
  assert.ok(/PROOF_KEY/.test(signer), 'the signer no longer reads its key: check this test before trusting it');
  // The signer writes the public key and the signature, never the seed.
  assert.ok(!/writeFileSync\([^\n]*\bseed\b/.test(signer), 'the signer writes the seed to a file');
  for (const f of fs.readdirSync(path.join(root, 'proof'))) {
    const p = path.join(root, 'proof', f);
    if (!fs.statSync(p).isFile()) continue;
    const text = fs.readFileSync(p, 'latin1');
    assert.ok(!/"seed"\s*:/.test(text), 'proof/' + f + ' carries a seed field');
  }
});

test('the key detector itself: DER bodies are recognised, random bytes are not', () => {
  const { privateKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' });
  assert.ok(looksPrivate(privateKey.export({ type: 'sec1', format: 'der' })), 'SEC1 was not recognised');
  assert.ok(looksPrivate(privateKey.export({ type: 'pkcs8', format: 'der' })), 'PKCS#8 was not recognised');
  assert.ok(!looksPrivate(crypto.randomBytes(256)), 'random bytes were called a key');
});
