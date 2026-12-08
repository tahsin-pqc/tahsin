// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The offline verifier has to give one verdict per state, and never a stack trace. These tests build a
// real signed release tree, break one thing at a time, and check the exit code and the FAIL line.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const { spawnSync } = require('child_process');
const root = path.join(__dirname, '..');
const verifier = path.join(root, 'verify-offline', 'tahsin-verify.mjs');
const sha = b => crypto.createHash('sha256').update(b).digest('hex');

// The release in proof/ belongs to v1.29.32 and this tree is 1.29.33, unsigned: a test that needs the
// signature is BLOCKED on that signing action, not skipped by choice, and it says so in the report.
const _man = JSON.parse(fs.readFileSync(path.join(root, 'proof', 'manifest.json'), 'utf8'));
const _pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
const _sig = JSON.parse(require('node:fs').readFileSync(require('node:path').join(__dirname, '..', 'proof', 'signature.json'), 'utf8'));
const UNSIGNED = (_sig.release === _man.release && _sig.root === _man.root && (() => {
  // A tree that changed after it was signed is not a signed release: it is a tree waiting for the next
  // signature. The manifest still describes the previous bytes, so the checks that need a signed
  // release are BLOCKED on that signing, and they say so instead of failing as if the tree were wrong.
  try {
    const sums = fs.readFileSync(path.join(root, 'SHA256SUMS.txt'), 'utf8').split('\n').filter(l => l.trim() && !l.startsWith('#'));
    if (sums.length !== _man.files.length - 1) return false;
    for (const line of sums) {
      const [h, f] = line.trim().split(/\s+/);
      const abs = path.join(root, f);
      if (!fs.existsSync(abs) || sha(fs.readFileSync(abs)) !== h) return false;
    }
    const sumsHash = sha(fs.readFileSync(path.join(root, 'SHA256SUMS.txt')));
    return _man.files.some(x => x.path === 'SHA256SUMS.txt' && x.sha256 === sumsHash);
  } catch (e) { return false; }
})()) ? false : 'BLOCKED on a signing action, not skipped by choice: this tree is not the signed release (manifest ' + _man.release + ', signature ' + _sig.release + ', and the files on disk are not the ones that were signed)';

const VENDOR = [
  'vendor/noble/curves/abstract/fft.js', 'vendor/noble/curves/abstract/modular.js', 'vendor/noble/curves/utils.js',
  'vendor/noble/hashes/_md.js', 'vendor/noble/hashes/_u64.js', 'vendor/noble/hashes/hmac.js',
  'vendor/noble/hashes/legacy.js', 'vendor/noble/hashes/sha2.js', 'vendor/noble/hashes/sha3.js',
  'vendor/noble/hashes/utils.js', 'vendor/noble/post-quantum/_crystals.js',
  'vendor/noble/post-quantum/ml-dsa.js', 'vendor/noble/post-quantum/utils.js',
];

// A release tree: the published files, the pinned dependencies, and a SHA256SUMS.txt that lists them.
function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-verify-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', version: '9.9.9' }));
  for (const [f, body] of [['index.html', '<html>home</html>'], ['docs.html', '<html>docs</html>'], ['tahsin.mjs', 'export const v = 1;']]) {
    fs.writeFileSync(path.join(dir, f), body);
  }
  for (const p of VENDOR) {
    fs.mkdirSync(path.dirname(path.join(dir, p)), { recursive: true });
    fs.copyFileSync(path.join(root, p), path.join(dir, p));
  }
  const listed = ['index.html', 'docs.html', 'tahsin.mjs', ...VENDOR];
  // The release manifest is generated before signing and is listed in the sums, so the signature covers
  // the file that declares the set. A tree without one is refused, so every fixture carries one, built
  // from the files it describes.
  const rows = listed.map(f => ({ path: f, sha256: sha(fs.readFileSync(path.join(dir, f))), bytes: fs.statSync(path.join(dir, f)).size }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  fs.writeFileSync(path.join(dir, 'RELEASE-MANIFEST.json'), JSON.stringify({
    schema: 'tahsin-release-manifest-1',
    release: 'v9.9.9',
    algorithm: 'SHA-256',
    count: rows.length,
    root: sha(JSON.stringify(rows)),
    files: rows,
    not_listed_here: [
      { path: 'RELEASE-MANIFEST.json', reason: 'this file: no file can carry its own hash' },
      { path: 'SHA256SUMS.txt', reason: 'it lists this file, so a hash of it written here would change it again' },
    ],
    not_signed: [],
  }, null, 2) + '\n');
  const sumsList = [...listed, 'RELEASE-MANIFEST.json'];
  fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'),
    sumsList.map(f => sha(fs.readFileSync(path.join(dir, f))) + '  ' + f).join('\n') + '\n');
  // The verification set: the two implementations and the README, with the table that pins them.
  // A tree without it is refused now, so every fixture carries one, built from the files themselves.
  fs.mkdirSync(path.join(dir, 'verify-offline'), { recursive: true });
  for (const f of ['tahsin-verify.mjs', 'tahsin-verify.py', 'README.md']) {
    fs.copyFileSync(path.join(root, 'verify-offline', f), path.join(dir, 'verify-offline', f));
  }
  writeDeps(dir);
  return dir;
}
// The table a fixture carries: the same shape as the published one, computed from the fixture.
function writeDeps(dir, rows) {
  const paths = rows || ['tahsin-verify.mjs', 'tahsin-verify.py', 'README.md', ...VENDOR.map(p => 'tree/' + p)];
  const body = paths.map(p => {
    const abs = p.startsWith('tree/') ? path.join(dir, p.slice('tree/'.length)) : path.join(dir, 'verify-offline', p);
    const buf = fs.readFileSync(abs);
    return p + '\t' + buf.length + '\t' + sha(buf);
  });
  fs.writeFileSync(path.join(dir, 'verify-offline', 'DEPS.tsv'), 'path\tbytes\tsha256\n' + body.join('\n') + '\n');
}
// A signed release tree plus an anchor that lives outside it, the way a reader keeps one.
async function signed(mutate) {
  const { signTree } = await import('../scripts/proof.mjs');
  const dir = fixture();
  if (mutate) mutate(dir);
  signTree(dir, { release: 'v9.9.9', seed: new Uint8Array(32).fill(7), at: '2026-01-01T00:00:00.000Z' });
  // package.json is a build input, not a published file: a real release tree does not carry it.
  fs.unlinkSync(path.join(dir, 'package.json'));
  const anchor = dir + '-anchor.txt';
  const made = run(['--tree', dir, '--make-anchor', anchor, '--from-repo', 'tahsin-pqc/tahsin', '--from-site', 'https://example.invalid/tree/']);
  assert.equal(made.code, 0, made.out);
  return { dir, anchor };
}
function run(args) {
  const r = spawnSync(process.execPath, [verifier, ...args], { cwd: root, encoding: 'utf8', timeout: 120000 });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}
// Every refusal is one line and a verdict. A stack frame would name the reader's own paths.
function clean(out) {
  assert.ok(!/^\s+at\s/m.test(out), 'a stack frame was printed:\n' + out);
  assert.ok(!/node:internal/.test(out), 'an internal frame was printed:\n' + out);
}
function verdict(out) { const m = out.match(/VERDICT (GREEN|UNTRUSTED|REFUSED)/); return m ? m[1] : null; }
// Rewrite an anchor's fields, then its payload line, so it stays a well-formed anchor.
function rewriteAnchor(file, mutate) {
  const lines = fs.readFileSync(file, 'utf8').split('\n').filter(l => l.trim());
  const body = mutate(lines.slice(0, -1));
  const payload = body.join('\n') + '\n';
  fs.writeFileSync(file, payload + 'payload: ' + sha(payload) + '\n');
}

test('a valid release tree is GREEN, exit 0', async () => {
  const { dir, anchor } = await signed();
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 0, r.out);
  assert.equal(verdict(r.out), 'GREEN');
  clean(r.out);
});

test('a manifest whose files are not a list is refused, exit 3, with no TypeError', async () => {
  const { dir, anchor } = await signed();
  const p = path.join(dir, 'proof', 'manifest.json');
  const m = JSON.parse(fs.readFileSync(p, 'utf8'));
  m.files = { 'index.html': 'x' };
  fs.writeFileSync(p, JSON.stringify(m));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.equal(verdict(r.out), 'REFUSED');
  assert.match(r.out, /FAIL \[REFUSED\] manifest — files is not a list/);
  clean(r.out);
});

test('a manifest entry with no SHA-256 is refused, exit 3', async () => {
  const { dir, anchor } = await signed();
  const p = path.join(dir, 'proof', 'manifest.json');
  const m = JSON.parse(fs.readFileSync(p, 'utf8'));
  delete m.files[0].sha256;
  fs.writeFileSync(p, JSON.stringify(m));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] manifest — entry .* has no SHA-256/);
  clean(r.out);
});

test('a missing manifest is refused, exit 3', async () => {
  const { dir, anchor } = await signed();
  fs.unlinkSync(path.join(dir, 'proof', 'manifest.json'));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] manifest — proof\/manifest\.json is missing/);
  clean(r.out);
});

test('a manifest that is not JSON is refused, exit 3', async () => {
  const { dir, anchor } = await signed();
  fs.writeFileSync(path.join(dir, 'proof', 'manifest.json'), '{"schema": "tahsin-proof-1", ');
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] manifest — proof\/manifest\.json cannot be read as JSON/);
  clean(r.out);
});

test('a signed file that is missing is refused, exit 3', async () => {
  const { dir, anchor } = await signed();
  fs.unlinkSync(path.join(dir, 'docs.html'));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] manifest files — .*1 missing/);
  clean(r.out);
});

test('a file the manifest does not list is refused, exit 3', async () => {
  const { dir, anchor } = await signed();
  fs.writeFileSync(path.join(dir, 'extra.html'), '<html>not in the manifest</html>');
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] unrecorded files — 1 file\(s\) the manifest does not list: extra\.html/);
  clean(r.out);
});

test('a file the manifest does not list is allowed only with --allow-extra, and then says so', async () => {
  const { dir, anchor } = await signed();
  fs.writeFileSync(path.join(dir, 'extra.html'), 'x');
  const r = run(['--tree', dir, '--anchor', anchor, '--allow-extra']);
  assert.equal(r.code, 0, r.out);
  assert.match(r.out, /N\/A {2}\[NOT-TESTED\] unrecorded files — not checked: --allow-extra/);
  clean(r.out);
});

test('one changed byte is refused, exit 3', async () => {
  const { dir, anchor } = await signed();
  fs.writeFileSync(path.join(dir, 'docs.html'), '<html>docz</html>');
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] file docs\.html — bytes do not match the manifest/);
  clean(r.out);
});

test('an anchor that is not there is UNTRUSTED, exit 2', async () => {
  const { dir } = await signed();
  const r = run(['--tree', dir, '--anchor', path.join(os.tmpdir(), 'no-such-anchor-' + Date.now() + '.txt')]);
  assert.equal(r.code, 2, r.out);
  assert.equal(verdict(r.out), 'UNTRUSTED');
  assert.match(r.out, /FAIL \[UNTRUSTED\] anchor — the anchor file does not exist/);
  clean(r.out);
});

test('an anchor with a field this format does not have is UNTRUSTED, exit 2', async () => {
  const { dir, anchor } = await signed();
  rewriteAnchor(anchor, lines => lines.map(l => l.startsWith('from-repo:') ? l.replace('from-repo:', 'fro-repo:') : l));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /FAIL \[UNTRUSTED\] anchor — the anchor names a field this format does not have: "fro-repo"/);
  clean(r.out);
});

test('an anchor whose payload line does not match its bytes is UNTRUSTED, exit 2', async () => {
  const { dir, anchor } = await signed();
  fs.writeFileSync(anchor, fs.readFileSync(anchor, 'utf8').replace(/^payload: [0-9a-f]{64}/m, 'payload: ' + '0'.repeat(64)));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /FAIL \[UNTRUSTED\] anchor — the anchor payload hashes to/);
  clean(r.out);
});

test('an anchor with no payload line at all is UNTRUSTED, exit 2', async () => {
  const { dir, anchor } = await signed();
  fs.writeFileSync(anchor, fs.readFileSync(anchor, 'utf8').split('\n').filter(l => !l.startsWith('payload:')).join('\n'));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /FAIL \[UNTRUSTED\] anchor — the last line of the anchor must be its payload: line/);
  clean(r.out);
});

test('an anchor that names another key is UNTRUSTED, exit 2', async () => {
  const { dir, anchor } = await signed();
  rewriteAnchor(anchor, lines => lines.map(l => l.startsWith('key:') ? 'key: ' + '0'.repeat(64) : l));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /FAIL \[UNTRUSTED\] anchor — the anchor names key 0{64}, the release is signed by [0-9a-f]{64}/);
  clean(r.out);
});

test('an anchor that pins another verifier set is UNTRUSTED, exit 2', async () => {
  const { dir, anchor } = await signed();
  rewriteAnchor(anchor, lines => lines.map(l => l.startsWith('core:') ? 'core: ' + '1'.repeat(64) : l));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 2, r.out);
  assert.match(r.out, /FAIL \[UNTRUSTED\] anchor — the anchor pins verifier set 1{64}/);
  clean(r.out);
});

test('an anchor for another repository is refused against these bytes, exit 3', async () => {
  const { dir, anchor } = await signed();
  rewriteAnchor(anchor, lines => lines.map(l => l.startsWith('from-repo:') ? 'from-repo: someone/else' : l));
  const r = run(['--tree', dir, '--anchor', anchor, '--from-repo', 'tahsin-pqc/tahsin']);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] rule 1 repo — anchor says someone\/else/);
  clean(r.out);
});

test('a broken signature file is refused, exit 3', async () => {
  const { dir, anchor } = await signed();
  fs.writeFileSync(path.join(dir, 'proof', 'signature.json'), 'not json');
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] signature file/);
  clean(r.out);
});

test('a signature that is not a signature is refused, exit 3', async () => {
  const { dir, anchor } = await signed();
  const p = path.join(dir, 'proof', 'signature.json');
  const s = JSON.parse(fs.readFileSync(p, 'utf8'));
  s.signature = Buffer.from('not a signature at all').toString('base64');
  fs.writeFileSync(p, JSON.stringify(s));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] ML-DSA-65 signature/);
  clean(r.out);
});

test('a missing public key is refused, exit 3', async () => {
  const { dir, anchor } = await signed();
  fs.unlinkSync(path.join(dir, 'proof', 'public-key.json'));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] public key file/);
  clean(r.out);
});

test('a usage error is exit 1 and prints the usage line only', async () => {
  for (const args of [['--tree', '.'], ['--tree', '.', '--anchor', 'x', '--nope'], ['--tree']]) {
    const r = run(args);
    assert.equal(r.code, 1, args.join(' ') + ' -> ' + r.out);
    assert.match(r.out, /usage: tahsin-verify\.mjs/);
    clean(r.out);
  }
});

test('--make-anchor on a tree with no proof is refused, exit 3, not a crash', async () => {
  const { dir } = await signed();
  fs.unlinkSync(path.join(dir, 'proof', 'manifest.json'));
  const r = run(['--tree', dir, '--make-anchor', dir + '-anchor.txt']);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] make-anchor/);
  clean(r.out);
});

test('the DEPS.tsv shipped with the verifier matches the verifier and every pinned file', () => {
  const rows = fs.readFileSync(path.join(root, 'verify-offline', 'DEPS.tsv'), 'utf8').split('\n').filter(l => l.trim());
  assert.equal(rows[0], 'path\tbytes\tsha256');
  const self = rows[1].split('\t');
  assert.equal(self[0], 'tahsin-verify.mjs');
  const v = fs.readFileSync(verifier);
  assert.equal(Number(self[1]), v.length);
  assert.equal(self[2], sha(v));
  // The set is the two implementations, this README and the 13 pinned files: 16 rows, no more and no
  // fewer. The anchor example is not in it, because it carries the core and cannot pin itself.
  assert.equal(rows.length, 17);
  assert.deepEqual(rows.slice(1, 4).map(r => r.split('\t')[0]),
    ['tahsin-verify.mjs', 'tahsin-verify.py', 'README.md']);
  for (const f of ['tahsin-verify.py', 'README.md']) {
    const row = rows.find(r => r.startsWith(f + '\t')).split('\t');
    const buf = fs.readFileSync(path.join(root, 'verify-offline', f));
    assert.equal(Number(row[1]), buf.length, f);
    assert.equal(row[2], sha(buf), f);
  }
  for (const row of rows.slice(4)) {
    const [p, bytes, hash] = row.split('\t');
    assert.match(p, /^tree\/vendor\/noble\//);
    const buf = fs.readFileSync(path.join(root, p.slice('tree/'.length)));
    assert.equal(Number(bytes), buf.length, p);
    assert.equal(hash, sha(buf), p);
  }
});

test('the published release in this repository verifies against its own anchor', { skip: UNSIGNED }, () => {
  // The proof committed here belongs to release v1.29.31. If it is missing, say so rather than pass.
  assert.ok(fs.existsSync(path.join(root, 'proof', 'manifest.json')), 'proof/manifest.json is missing: the release is unsigned');
  const r = run(['--tree', '.', '--anchor', path.join('verify-offline', 'anchor-example.txt'),
    '--allow-extra', '--from-repo', 'tahsin-pqc/tahsin', '--from-site', 'https://tahsin-pqc.github.io/tahsin/']);
  assert.equal(r.code, 0, r.out);
  assert.equal(verdict(r.out), 'GREEN');
});

test('no text of the verifier calls a SHA-256 hash a signature', () => {
  const files = ['verify-offline/tahsin-verify.mjs', 'verify-offline/tahsin-verify.py', 'verify-offline/README.md', 'verify-offline/DEPS.tsv'];
  const bad = [
    /sha-?256[^\n]{0,60}\bsignature\b/i,
    /\bsignature\b[^\n]{0,60}sha-?256/i,
    /\bhash(es)?\b[^\n]{0,40}\bsigned\b/i,
    /بصمة[^\n]{0,40}موقّع/,
  ];
  // A field named signature_sha256 is the SHA-256 of the signature bytes, which is not the same
  // claim as calling a hash a signature; drop those identifiers before matching.
  const strip = t => t.replace(/signature_sha256|signature\.sha256|signature-sha256/g, 'SIG_HASH');
  for (const f of files) {
    const text = strip(fs.readFileSync(path.join(root, f), 'utf8'));
    for (const re of bad) assert.ok(!re.test(text), f + ' describes a hash as a signature: ' + re);
  }
  // The same rule for what the tool prints: the only signature it names is the ML-DSA-65 one.
  const printed = strip(run(['--tree', '.', '--anchor', path.join('verify-offline', 'anchor-example.txt'), '--allow-extra']).out);
  for (const re of bad) assert.ok(!re.test(printed), 'the verifier printed a hash as a signature: ' + re);
  assert.match(printed, /ML-DSA-65 signature/);
});

test('the documented --make-anchor command runs as written on a release tree', async () => {
  // The page printed a command that exits 1 ("unexpected argument") because --make-anchor was given no
  // file and --tree was read as its value. The line is generated from verify-offline.js, so the check is
  // that the page still carries this exact line and that the line works.
  const page = fs.readFileSync(path.join(root, 'verify.html'), 'utf8');
  const line = 'node tahsin-verify.mjs --tree &lt;unpacked release&gt; --make-anchor my-anchor.txt';
  assert.ok(page.includes(line), 'verify.html no longer documents the command this test runs');
  const { dir } = await signed();
  const out = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-anchor-')) + '/my-anchor.txt';
  const r = run(['--tree', dir, '--make-anchor', out]);
  assert.equal(r.code, 0, r.out);
  const text = fs.readFileSync(out, 'utf8');
  assert.match(text, /^format: tahsin-anchor-1$/m);
  assert.match(text, /^root: [0-9a-f]{64}$/m);
  assert.match(text, /^payload: [0-9a-f]{64}$/m);
});

test('a new file under proof/examples is refused, not waved through', async () => {
  // The allow-list used to hold the prefix 'proof/examples/', so any file dropped in that directory was
  // treated as an expected part of the release and the verdict stayed GREEN. Every example is named now.
  const { dir, anchor } = await signed();
  fs.mkdirSync(path.join(dir, 'proof', 'examples'), { recursive: true });
  fs.writeFileSync(path.join(dir, 'proof', 'examples', 'evil.js'), '// not signed\n');
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.equal(verdict(r.out), 'REFUSED');
  assert.match(r.out, /unrecorded files/);
  assert.match(r.out, /proof\/examples\/evil\.js/);
  const src = fs.readFileSync(verifier, 'utf8');
  assert.ok(!/ALLOWED_DIRS/.test(src), 'the verifier went back to allowing a whole directory');
  for (const f of fs.readdirSync(path.join(root, 'proof', 'examples'))) {
    assert.ok(src.includes("'proof/examples/" + f + "'"), 'proof/examples/' + f + ' is not named in the verifier allow-list');
  }
});

// README and the verifier's own usage document the form with --from-repo and --from-site, and rule 1
// compares those two values with the anchor's fields. An anchor that carries no from-repo/from-site
// lines therefore refuses a healthy release with "rule 1 repo — anchor says undefined", which reads
// as a defect in the release. The shipped example anchor has to carry the two fields, and a reader who
// passes the flags has to get GREEN.
test('the documented --from-repo/--from-site form verifies a healthy release tree', async () => {
  const { dir } = await signed();
  const repo = 'tahsin-pqc/tahsin', site = 'https://tahsin-pqc.github.io/tahsin/';
  const anchor = dir + '-origin.txt';
  const made = run(['--tree', dir, '--make-anchor', anchor, '--from-repo', repo, '--from-site', site]);
  assert.equal(made.code, 0, made.out);
  const ok = run(['--tree', dir, '--anchor', anchor, '--from-repo', repo, '--from-site', site]);
  assert.equal(ok.code, 0, ok.out);
  assert.equal(verdict(ok.out), 'GREEN');
  assert.match(ok.out, /PASS \[OK\] rule 1 repo\/site/, 'the run did not evaluate the origin rule');
  clean(ok.out);
  // An anchor without the two fields cannot answer rule 1. It must say which field is missing and
  // exit 3, not crash and not stay green.
  const bare = dir + '-bare.txt';
  fs.copyFileSync(anchor, bare);
  rewriteAnchor(bare, lines => lines.filter(l => !/^from-(repo|site):/.test(l)));
  const refused = run(['--tree', dir, '--anchor', bare, '--from-repo', repo, '--from-site', site]);
  assert.equal(refused.code, 3, refused.out);
  assert.match(refused.out, /rule 1 repo — anchor says undefined/, 'the refusal does not name the missing field');
  clean(refused.out);
});

test('the shipped anchor example carries the origin fields the documented command passes', () => {
  const t = fs.readFileSync(path.join(root, 'verify-offline', 'anchor-example.txt'), 'utf8');
  const lines = t.split('\n').filter(l => l.trim());
  assert.match(t, /^from-repo: tahsin-pqc\/tahsin$/m, 'anchor-example.txt lost its from-repo line');
  assert.match(t, /^from-site: https:\/\/tahsin-pqc\.github\.io\/tahsin\/$/m, 'anchor-example.txt lost its from-site line');
  assert.match(lines[lines.length - 1], /^payload: [0-9a-f]{64}$/, 'the anchor does not end with its payload line');
  assert.ok(t.includes('format: tahsin-anchor-1') && /^key: [0-9a-f]{64}$/m.test(t) && /^core: [0-9a-f]{64}$/m.test(t), 'the anchor is missing a field the format defines');
  // The README must document the same two values the file carries, or the reader passes something else.
  const readme = fs.readFileSync(path.join(root, 'verify-offline', 'README.md'), 'utf8');
  assert.ok(readme.includes('from-repo: tahsin-pqc/tahsin') && readme.includes('from-site: https://tahsin-pqc.github.io/tahsin/'), 'the README no longer shows the origin values the example carries');
});

// ---- the release manifest: the file that says what the release contains ----------------------
// It is generated before signing and is inside the signed set, so a signature can cover a manifest
// whose contents are wrong. These three tests are the rule that makes that impossible to ship: the
// manifest is checked against the same tree the signature covers, not merely against its own bytes.
const tamperReleaseManifest = fn => dir => {
  const p = path.join(dir, 'RELEASE-MANIFEST.json');
  const rm = JSON.parse(fs.readFileSync(p, 'utf8'));
  fn(rm);
  fs.writeFileSync(p, JSON.stringify(rm, null, 2) + '\n');
  // Keep the sums describing the file, so the signature covers the tampered bytes and the only
  // disagreement left is the one under test. Signing refuses a stale sums list, which is why a real
  // tree cannot reach this state by accident.
  const sumsPath = path.join(dir, 'SHA256SUMS.txt');
  const lines = fs.readFileSync(sumsPath, 'utf8').split('\n').filter(l => l.trim()).map(l => {
    const f = l.trim().split(/\s+/)[1];
    return f === 'RELEASE-MANIFEST.json' ? sha(fs.readFileSync(p)) + '  ' + f : l.trim();
  });
  fs.writeFileSync(sumsPath, lines.join('\n') + '\n');
};
const reseal = rm => {
  const rows = rm.files.map(f => ({ path: f.path, sha256: f.sha256, bytes: f.bytes }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  rm.root = sha(JSON.stringify(rows));
};

const stripReleaseManifest = d => {
  fs.unlinkSync(path.join(d, 'RELEASE-MANIFEST.json'));
  const sumsPath = path.join(d, 'SHA256SUMS.txt');
  const kept = fs.readFileSync(sumsPath, 'utf8').split('\n').filter(l => l.trim() && !l.trim().endsWith('RELEASE-MANIFEST.json'));
  fs.writeFileSync(sumsPath, kept.join('\n') + '\n');
};

test('a release that predates the release manifest is GREEN and says what it did not check', async () => {
  // v1.29.32 and everything before it shipped without this file, and their signatures are still good.
  // A verifier that refused them would invalidate every earlier release the day it shipped, so the
  // honest answer is GREEN plus a NOT-TESTED line naming what was not checked.
  const { dir, anchor } = await signed(stripReleaseManifest);
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(verdict(r.out), 'GREEN', r.out);
  assert.match(r.out, /NOT-TESTED\] release manifest/, 'the run does not say the release manifest was not checked');
  clean(r.out);
});

test('a release manifest the signature does not cover is REFUSED', async () => {
  // The same tree, with the file put back after signing: a manifest the signature does not cover is
  // an unrecorded file, and a reader cannot tell a declared release from a patched one.
  const { dir, anchor } = await signed(stripReleaseManifest);
  fs.copyFileSync(path.join(root, 'RELEASE-MANIFEST.json'), path.join(dir, 'RELEASE-MANIFEST.json'));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(verdict(r.out), 'REFUSED', r.out);
  assert.match(r.out, /unrecorded files/, 'no FAIL line names the unrecorded file');
  assert.match(r.out, /RELEASE-MANIFEST\.json/, 'the refusal does not name the file');
  clean(r.out);
});

test('a release manifest whose root does not match its own list is REFUSED', async () => {
  const { dir, anchor } = await signed(tamperReleaseManifest(rm => { rm.root = '0'.repeat(64); }));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(verdict(r.out), 'REFUSED', r.out);
  assert.match(r.out, /release manifest root/, 'the refusal does not name the root');
  clean(r.out);
});

test('a release manifest that lists a hash the tree does not have is REFUSED', async () => {
  // The root is recomputed, so the only disagreement left is a file hash — which is exactly the state
  // that shipped at v1.29.32 for verify.html, signed and unnoticed.
  const { dir, anchor } = await signed(tamperReleaseManifest(rm => {
    rm.files.find(f => f.path === 'index.html').sha256 = '0'.repeat(64);
    reseal(rm);
  }));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(verdict(r.out), 'REFUSED', r.out);
  assert.match(r.out, /release manifest index\.html/, 'the refusal does not name the file that disagrees');
  clean(r.out);
});

test('a release manifest that declares a signed file unsigned is REFUSED', async () => {
  const { dir, anchor } = await signed(tamperReleaseManifest(rm => {
    rm.not_signed = [{ path: 'docs.html', reason: 'a scope entry that contradicts the signed set' }];
  }));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(verdict(r.out), 'REFUSED', r.out);
  assert.match(r.out, /release manifest scope/, 'the refusal does not name the scope contradiction');
  clean(r.out);
});
