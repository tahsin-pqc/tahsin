// An upgrade is the documented remedy for the loopback private key (GHSA-5qfq-96qp-h265), so the installer has to
// be the thing that removes it. Before this file, upgrading from a release older than the record file moved the old
// build aside as pqcheck.js.bak-<timestamp> and kept it: the affected artifact survived the fix, and --uninstall
// neither removed nor named it. These tests run the real script in a throwaway prefix.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const cp = require('node:child_process');

const SCRIPT = path.join(__dirname, '..', 'packaging', 'install.sh');
// A slice of the loopback key body, the same one the published advisory gives.
const SLICE = 'BKUwggShAgEAAoIBAQCUX1CQe7AbdGRB';
const STUB = '#!/usr/bin/env node\nif (process.argv[2] === "version") { console.log("1.29.34"); process.exit(0); }\n';

function prefix() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqcheck-install-'));
  fs.mkdirSync(path.join(dir, 'lib', 'pqcheck'), { recursive: true });
  fs.mkdirSync(path.join(dir, 'bin'), { recursive: true });
  const stub = path.join(dir, 'stub.js');
  fs.writeFileSync(stub, STUB);
  return { dir, stub };
}
const run = (args, env) => cp.spawnSync('sh', [SCRIPT, ...args], { encoding: 'utf8', env: { ...process.env, ...env } });
const lib = dir => path.join(dir, 'lib', 'pqcheck');

test('install.sh deletes an affected previous build instead of keeping it as a backup', () => {
  const { dir, stub } = prefix();
  const js = path.join(lib(dir), 'pqcheck.js');
  fs.writeFileSync(js, '#!/usr/bin/env node\n// ' + SLICE + '\n');
  const r = run([], { PREFIX: dir, PQCHECK_FILE: stub });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.match(r.stdout, /removed the previous build at .*pqcheck\.js/);
  assert.match(r.stdout, /GHSA-5qfq-96qp-h265/);
  assert.equal(fs.readFileSync(js, 'utf8'), STUB, 'the installed file is not the one this run installed');
  assert.deepEqual(fs.readdirSync(lib(dir)).filter(n => n.includes('.bak-')), [], 'a backup was kept');
});

test('install.sh deletes a key-bearing backup that an earlier upgrade left behind', () => {
  const { dir, stub } = prefix();
  const bak = path.join(lib(dir), 'pqcheck.js.bak-20260101000000');
  fs.writeFileSync(bak, '// ' + SLICE + '\n');
  const r = run([], { PREFIX: dir, PQCHECK_FILE: stub });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(r.stdout.includes(bak), 'the deleted backup is not named in the output');
  assert.ok(!fs.existsSync(bak), 'the key-bearing backup is still on disk');
});

test('install.sh still keeps a foreign file, and --uninstall names it while removing key material', () => {
  const { dir, stub } = prefix();
  run([], { PREFIX: dir, PQCHECK_FILE: stub });
  const foreign = path.join(lib(dir), 'somebody-elses.js');
  fs.writeFileSync(foreign, 'not ours\n');
  const risky = path.join(lib(dir), 'pqcheck.js.bak-20260101000001');
  fs.writeFileSync(risky, '// ' + SLICE + '\n');
  const r = run(['--uninstall'], { PREFIX: dir });
  assert.equal(r.status, 0, r.stdout + r.stderr);
  assert.ok(r.stdout.includes(foreign), 'uninstall did not name the file it left behind');
  assert.ok(fs.existsSync(foreign), 'uninstall removed a file it did not write');
  assert.ok(r.stdout.includes(risky), 'uninstall did not name the key-bearing file it removed');
  assert.ok(!fs.existsSync(risky), 'uninstall left the key-bearing file on disk');
  assert.match(r.stdout, /carry the loopback private key named in GHSA-5qfq-96qp-h265/);
});
