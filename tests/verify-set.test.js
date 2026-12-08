// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The verification set has to hold without the verifier attesting itself: a reader who edits their
// copy, or the tree's copy, or the table, must not reach GREEN. These tests build a real signed tree,
// break the set one file at a time, and check the exit code and the FAIL line.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const { spawnSync } = require('child_process');
const root = path.join(__dirname, '..');
const verifier = path.join(root, 'verify-offline', 'tahsin-verify.mjs');
const second = path.join(root, 'verify-offline', 'tahsin-verify.py');
const sha = b => crypto.createHash('sha256').update(b).digest('hex');
const VENDOR = [
  'vendor/noble/curves/abstract/fft.js', 'vendor/noble/curves/abstract/modular.js', 'vendor/noble/curves/utils.js',
  'vendor/noble/hashes/_md.js', 'vendor/noble/hashes/_u64.js', 'vendor/noble/hashes/hmac.js',
  'vendor/noble/hashes/legacy.js', 'vendor/noble/hashes/sha2.js', 'vendor/noble/hashes/sha3.js',
  'vendor/noble/hashes/utils.js', 'vendor/noble/post-quantum/_crystals.js',
  'vendor/noble/post-quantum/ml-dsa.js', 'vendor/noble/post-quantum/utils.js',
];
const SET = ['tahsin-verify.mjs', 'tahsin-verify.py', 'README.md'];

function writeDeps(dir, paths) {
  const body = paths.map(p => {
    const abs = p.startsWith('tree/') ? path.join(dir, p.slice('tree/'.length)) : path.join(dir, 'verify-offline', p);
    const buf = fs.readFileSync(abs);
    return p + '\t' + buf.length + '\t' + sha(buf);
  });
  fs.writeFileSync(path.join(dir, 'verify-offline', 'DEPS.tsv'), 'path\tbytes\tsha256\n' + body.join('\n') + '\n');
}
function fixture() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-set-'));
  fs.writeFileSync(path.join(dir, 'package.json'), JSON.stringify({ name: 'x', version: '9.9.9' }));
  for (const [f, body] of [['index.html', '<html>home</html>'], ['docs.html', '<html>docs</html>'], ['tahsin.mjs', 'export const v = 1;']]) {
    fs.writeFileSync(path.join(dir, f), body);
  }
  for (const p of VENDOR) {
    fs.mkdirSync(path.dirname(path.join(dir, p)), { recursive: true });
    fs.copyFileSync(path.join(root, p), path.join(dir, p));
  }
  fs.writeFileSync(path.join(dir, 'SHA256SUMS.txt'),
    ['index.html', 'docs.html', 'tahsin.mjs', ...VENDOR].map(f => sha(fs.readFileSync(path.join(dir, f))) + '  ' + f).join('\n') + '\n');
  fs.mkdirSync(path.join(dir, 'verify-offline'), { recursive: true });
  for (const f of SET) fs.copyFileSync(path.join(root, 'verify-offline', f), path.join(dir, 'verify-offline', f));
  writeDeps(dir, [...SET, ...VENDOR.map(p => 'tree/' + p)]);
  return dir;
}
async function signed() {
  const { signTree } = await import('../scripts/proof.mjs');
  const dir = fixture();
  signTree(dir, { release: 'v9.9.9', seed: new Uint8Array(32).fill(7), at: '2026-01-01T00:00:00.000Z' });
  fs.unlinkSync(path.join(dir, 'package.json'));
  const anchor = dir + '-anchor.txt';
  const made = run(['--tree', dir, '--make-anchor', anchor]);
  assert.equal(made.code, 0, made.out);
  return { dir, anchor };
}
function run(args, file) {
  const r = spawnSync(process.execPath, [file || verifier, ...args], { cwd: root, encoding: 'utf8', timeout: 120000 });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}
function runPy(args) {
  const r = spawnSync('python3', [second, ...args], { cwd: root, encoding: 'utf8', timeout: 120000 });
  return { code: r.status, out: (r.stdout || '') + (r.stderr || '') };
}
function verdict(out) { const m = out.match(/VERDICT (GREEN|UNTRUSTED|REFUSED)/); return m ? m[1] : null; }
function clean(out) {
  assert.ok(!/^\s+at\s/m.test(out), 'a stack frame was printed:\n' + out);
  assert.ok(!/node:internal/.test(out), 'an internal frame was printed:\n' + out);
}
function coreOf(out) { const m = out.match(/^CORE ([0-9a-f]{64})/m); return m ? m[1] : null; }

test('a healthy tree is GREEN in both implementations, with the same core', async () => {
  const { dir, anchor } = await signed();
  const a = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(a.code, 0, a.out);
  assert.equal(verdict(a.out), 'GREEN');
  assert.match(a.out, /PASS \[OK\] verification set/);
  const b = spawnSync('python3', [second, '--tree', dir, '--anchor', anchor], { encoding: 'utf8', timeout: 120000 });
  const bout = (b.stdout || '') + (b.stderr || '');
  assert.equal(b.status, 0, bout);
  assert.equal(verdict(bout), 'GREEN');
  assert.equal(coreOf(bout), coreOf(a.out), 'the two implementations disagree about the core');
  clean(a.out); clean(bout);
});

test('the tree copy of the verifier edited is refused, even by an unedited verifier', async () => {
  const { dir, anchor } = await signed();
  fs.appendFileSync(path.join(dir, 'verify-offline', 'tahsin-verify.mjs'), '\n// one line more\n');
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] verification set — tahsin-verify\.mjs is \d+ bytes, DEPS\.tsv pins \d+ bytes: the size does not match/);
  assert.match(r.out, /so the hash differs too/);
  clean(r.out);
});

test('the tree copy edited and its table row rewritten is refused as a different copy', async () => {
  const { dir, anchor } = await signed();
  const p = path.join(dir, 'verify-offline', 'tahsin-verify.mjs');
  fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace("if (level === 'REFUSED') verdict = 'REFUSED';", "if (level === 'REFUSED') {}"));
  writeDeps(dir, [...SET, ...VENDOR.map(x => 'tree/' + x)]);
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] verifier copy — the copy in the tree is not the copy running/);
  clean(r.out);
});

test('the second implementation in the tree edited is refused by the first', async () => {
  const { dir, anchor } = await signed();
  fs.appendFileSync(path.join(dir, 'verify-offline', 'tahsin-verify.py'), '\n# one line more\n');
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] verification set — tahsin-verify\.py is \d+ bytes, DEPS\.tsv pins \d+ bytes: the size does not match/);
  assert.match(r.out, /so the hash differs too/);
});

test('a table row changed is refused', async () => {
  const { dir, anchor } = await signed();
  const p = path.join(dir, 'verify-offline', 'DEPS.tsv');
  fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace(/^(README\.md\t\d+\t)[0-9a-f]{64}$/m, '$1' + '0'.repeat(64)));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  // The size still matches, so the line must name the hash and must not report a size fault.
  assert.match(r.out, /FAIL \[REFUSED\] verification set — README\.md hashes to [0-9a-f]{64}, DEPS\.tsv pins 0{64}: the size matches at \d+ bytes, the hash does not/);
  assert.doesNotMatch(r.out, /README\.md is \d+ bytes/);
});

test('a stale byte count in the table is refused as a size fault, with the hash that still matches', async () => {
  const { dir, anchor } = await signed();
  const p = path.join(dir, 'verify-offline', 'DEPS.tsv');
  fs.writeFileSync(p, fs.readFileSync(p, 'utf8').replace(/^(README\.md\t)(\d+)(\t[0-9a-f]{64})$/m, (_, a, n, c) => a + (Number(n) + 1) + c));
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  // The bytes are untouched, so the two hashes in the message are the same value and the line must
  // say that the byte count is what is wrong, instead of printing two identical hashes as a mismatch.
  assert.match(r.out, /README\.md is \d+ bytes, DEPS\.tsv pins \d+ bytes: the size does not match \(its hash is still [0-9a-f]{64}, so the byte count in DEPS\.tsv is what is wrong\)/);
  const line = r.out.split('\n').find(l => l.includes('README.md is'));
  const hashes = line.match(/[0-9a-f]{64}/g) || [];
  assert.equal(hashes.length, 1, 'the size fault names one hash, not two: ' + line);
  clean(r.out);
});

test('the README edited is refused', async () => {
  const { dir, anchor } = await signed();
  fs.appendFileSync(path.join(dir, 'verify-offline', 'README.md'), '\nAn extra sentence.\n');
  const r = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(r.code, 3, r.out);
  assert.match(r.out, /FAIL \[REFUSED\] verification set — README\.md is /);
});

test('a table that lists a different set is refused, in both directions', async () => {
  const { dir, anchor } = await signed();
  writeDeps(dir, [...SET, ...VENDOR.slice(1).map(p => 'tree/' + p)]);
  const missing = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(missing.code, 3, missing.out);
  assert.match(missing.out, /DEPS\.tsv does not list exactly the set: missing tree\/vendor/);
  writeDeps(dir, [...SET, 'tree/proof/manifest.json', ...VENDOR.map(p => 'tree/' + p)]);
  const extra = run(['--tree', dir, '--anchor', anchor]);
  assert.equal(extra.code, 3, extra.out);
  assert.match(extra.out, /unexpected tree\/proof\/manifest\.json/);
});

test('the running verifier edited is refused before it can judge anything', async () => {
  const { dir, anchor } = await signed();
  const copy = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-edit-')) + '/tahsin-verify.mjs';
  fs.copyFileSync(verifier, copy);
  fs.appendFileSync(copy, '\n// edited by the reader\n');
  const r = run(['--tree', dir, '--anchor', anchor], copy);
  assert.equal(r.code, 3, r.out);
  assert.equal(verdict(r.out), 'REFUSED');
  assert.match(r.out, /FAIL \[REFUSED\] verifier copy — the copy in the tree is not the copy running/);
  clean(r.out);
});

test('--expect-core refuses when the set hashes to something else', async () => {
  const { dir, anchor } = await signed();
  const ok = run(['--tree', dir, '--anchor', anchor, '--expect-core', '0'.repeat(64)]);
  assert.equal(ok.code, 2, ok.out);
  assert.match(ok.out, /FAIL \[UNTRUSTED\] expect-core — the verifier set hashes to [0-9a-f]{64}, you pinned 0{64}/);
  const real = coreOf(run(['--tree', dir, '--anchor', anchor]).out);
  const good = run(['--tree', dir, '--anchor', anchor, '--expect-core', real]);
  assert.equal(good.code, 0, good.out);
  assert.match(good.out, /PASS \[OK\] expect-core/);
});

test('--cross-check passes when both implementations agree, in either direction', async () => {
  const { dir, anchor } = await signed();
  const a = run(['--tree', dir, '--anchor', anchor, '--cross-check']);
  assert.equal(a.code, 0, a.out);
  assert.match(a.out, /PASS \[OK\] cross-check — tahsin-verify\.py reached GREEN/);
  const b = spawnSync('python3', [second, '--tree', dir, '--anchor', anchor, '--cross-check'], { encoding: 'utf8', timeout: 120000 });
  assert.equal(b.status, 0, b.stdout + b.stderr);
  assert.match(b.stdout, /PASS \[OK\] cross-check — tahsin-verify\.mjs reached GREEN/);
});

test('a verifier edited to pass everything still fails in the second implementation', async () => {
  // The tampered copy is the one that runs, so its own output is worthless; what matters is that the
  // independent implementation, on the same bytes, still refuses. That is the claim this test makes.
  const { dir, anchor } = await signed();
  const edited = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-lie-'));
  fs.mkdirSync(path.join(edited, 'verify-offline'));
  const src = fs.readFileSync(verifier, 'utf8')
    .replace(/  checks\.push\(\{ name, ok: false, level, why \}\);\n  if \(level === 'REFUSED'\) verdict = 'REFUSED';\n  else if \(level === 'UNTRUSTED' && verdict !== 'REFUSED'\) verdict = 'UNTRUSTED';/,
      "  checks.push({ name, ok: true, level: 'OK', detail: why });");
  assert.notEqual(src, fs.readFileSync(verifier, 'utf8'), 'the tamper did not apply: the fail() shape changed');
  fs.writeFileSync(path.join(edited, 'verify-offline', 'tahsin-verify.mjs'), src);
  fs.copyFileSync(second, path.join(edited, 'verify-offline', 'tahsin-verify.py'));
  fs.copyFileSync(path.join(root, 'verify-offline', 'README.md'), path.join(edited, 'verify-offline', 'README.md'));
  fs.copyFileSync(path.join(root, 'verify-offline', 'DEPS.tsv'), path.join(edited, 'verify-offline', 'DEPS.tsv'));
  // a release tree whose bytes changed, anchored to the set that includes the lying verifier
  const tampered = path.join(edited, 'tree');
  fs.cpSync(dir, tampered, { recursive: true });
  fs.appendFileSync(path.join(tampered, 'docs.html'), ' ');
  // the tree ships the lying verifier too, so the set is consistent with itself
  fs.copyFileSync(path.join(edited, 'verify-offline', 'tahsin-verify.mjs'), path.join(tampered, 'verify-offline', 'tahsin-verify.mjs'));
  writeDeps(tampered, [...SET, ...VENDOR.map(x => 'tree/' + x)]);
  const lieAnchor = path.join(edited, 'anchor.txt');
  const made = run(['--tree', tampered, '--make-anchor', lieAnchor], path.join(edited, 'verify-offline', 'tahsin-verify.mjs'));
  assert.equal(made.code, 0, made.out);
  const lie = run(['--tree', tampered, '--anchor', lieAnchor], path.join(edited, 'verify-offline', 'tahsin-verify.mjs'));
  assert.equal(lie.code, 0, lie.out);
  assert.equal(verdict(lie.out), 'GREEN', 'the tampered verifier did not lie');
  const honest = spawnSync('python3', [path.join(edited, 'verify-offline', 'tahsin-verify.py'), '--tree', tampered, '--anchor', lieAnchor], { encoding: 'utf8', timeout: 120000 });
  const hout = (honest.stdout || '') + (honest.stderr || '');
  assert.equal(honest.status, 3, hout);
  assert.match(hout, /FAIL \[REFUSED\] file docs\.html — bytes do not match the manifest/);
});

// ---- a flag that would do nothing is refused, never quietly ignored -------------------------
// A reader who mistypes an option, or puts it on the wrong line, must not be handed a verdict that
// reads as if the option had taken effect.
test('a flag given where it does nothing is refused, in both implementations', () => {
  const out = '/tmp/tahsin-refused-anchor.txt';
  if (fs.existsSync(out)) fs.unlinkSync(out);
  const cases = [
    [['--tree', '.', '--anchor', '/tmp/nothing.txt', '--make-anchor', out], /--anchor and --make-anchor do different jobs and cannot be given together/],
    [['--tree', '.', '--make-anchor', out, '--cross-check'], /--cross-check only applies while checking a tree, so with --make-anchor it would do nothing: drop it here, and put it on the checking line/],
    [['--tree', '.', '--make-anchor', out, '--allow-extra'], /--allow-extra only applies while checking a tree/],
    [['--tree', '.', '--make-anchor', out, '--ots-time', '2026-01-01T00:00:00Z'], /--ots-time only applies while checking a tree/],
  ];
  for (const [args, re] of cases) {
    for (const r of [run(args), runPy(args)]) {
      assert.equal(r.code, 1, args.join(' ') + ' exited ' + r.code + ' instead of 1:\n' + r.out);
      assert.match(r.out, re);
      assert.equal(verdict(r.out), null, 'a refused command line printed a verdict:\n' + r.out);
      assert.ok(!fs.existsSync(out), 'a refused command line still wrote the anchor file');
    }
  }
});

test('an unknown option is refused with the options listed, or the nearest one named', () => {
  for (const one of [a => run(a), a => runPy(a)]) {
    const bare = one(['--tree', '.', '--ca']);
    assert.equal(bare.code, 1, bare.out);
    assert.match(bare.out, /unknown option --ca — the options are --tree, --anchor, --make-anchor/);
    const near = one(['--tree', '.', '--cro']);
    assert.equal(near.code, 1, near.out);
    assert.match(near.out, /unknown option --cro — did you mean --cross-check\?/);
  }
});

test('a flag repeated, or a flag standing where a value belongs, is refused', () => {
  const twice = run(['--tree', '/tmp/nowhere', '--tree', '.', '--anchor', '/tmp/x.txt']);
  assert.equal(twice.code, 1, twice.out);
  assert.match(twice.out, /--tree is given twice: the second one would silently replace the first/);
  const value = run(['--tree', '.', '--anchor', '--ca']);
  assert.equal(value.code, 1, value.out);
  assert.match(value.out, /--anchor needs a value, but --ca is an option/);
});

test('the flags that belong on a checking run still work there', async () => {
  const { dir, anchor } = await signed();
  const core = fs.readFileSync(anchor, 'utf8').match(/^core: ([0-9a-f]{64})$/m)[1];
  const r = run(['--tree', dir, '--anchor', anchor, '--allow-extra', '--expect-core', core, '--cross-check']);
  assert.equal(r.code, 0, r.out);
  assert.equal(verdict(r.out), 'GREEN');
  assert.match(r.out, /PASS \[OK\] expect-core/);
  clean(r.out);
});
