// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// A reader who applies the patch and rebuilds has to get the same bytes this tree ships. That is the
// only reason the published hashes mean anything on a machine other than the one that cut the release.
// These tests measure it instead of asserting it: two isolated copies of the tree are built with the
// documented generator chain, and the result of each must equal the other and equal this tree.
// They need no network, no signature and no commit: they compare builds against each other and against
// the files on disk, which is exactly what a reader can do.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync, spawnSync } from 'node:child_process';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');

// Build products and VCS metadata are not source: a build starts without them and creates them.
const SKIP = new Set(['.git', 'node_modules', 'dist', 'classify.wasm', 'verify-bundle.json', '.zig-cache', '__pycache__']);
const skipped = rel => rel.split(path.sep).some(part => SKIP.has(part));

function copyTree(dst) {
  fs.cpSync(root, dst, {
    recursive: true,
    dereference: true,
    filter: src => {
      const rel = path.relative(root, src);
      return rel === '' || !skipped(rel);
    },
  });
}

// The chain the documentation names, in the order it names it. check-i18n and the proof check are
// deliberately absent: they are separate properties, tested elsewhere, and both depend on state this
// test must not need (a translation pass, a signature).
const CHAIN = ['build-esm.js', 'build.js', 'gen-pages.js', 'attestation-build.js', 'hash-assets.js', path.join('scripts', 'make-bundle.mjs')];

function build(dir) {
  for (const f of CHAIN) execFileSync(process.execPath, [path.join(dir, f)], { cwd: dir, stdio: 'pipe' });
}

function digest(dir) {
  const lines = [];
  const walk = d => {
    for (const e of fs.readdirSync(d, { withFileTypes: true }).sort((x, y) => (x.name < y.name ? -1 : 1))) {
      const p = path.join(d, e.name);
      const rel = path.relative(dir, p);
      if (skipped(rel)) continue;
      if (e.isDirectory()) walk(p);
      else lines.push(rel + '  ' + crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex'));
    }
  };
  walk(dir);
  return lines.sort().join('\n');
}

test('two isolated builds are byte-identical and reproduce this tree', t => {
  const a = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-clean-a-'));
  const b = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-clean-b-'));
  try {
    copyTree(a);
    copyTree(b);
    build(a);
    build(b);
    const da = digest(a);
    const db = digest(b);
    const dr = digest(root);
    // Printed, not only asserted: the tree digest is the identity this test stands behind, and a
    // reader who runs this file sees the same number we quote in the release notes.
    t.diagnostic('tree digest ' + crypto.createHash('sha256').update(dr).digest('hex'));
    assert.equal(da, db, 'two builds from the same source produced different bytes');
    assert.equal(da, dr, 'a clean build does not reproduce the tree it was built from');
  } finally {
    fs.rmSync(a, { recursive: true, force: true });
    fs.rmSync(b, { recursive: true, force: true });
  }
});

test('the documented install scripts are valid POSIX sh', () => {
  for (const f of ['packaging/install.sh', 'packaging/verify-install.sh', 'packaging/build-deb.sh']) {
    execFileSync('sh', ['-n', path.join(root, f)], { stdio: 'pipe' });
  }
});

test('verify-install.sh runs the import check from the repository, not only from the .deb layout', () => {
  // It used to cd into its scratch directory before resolving its example capture, so the documented
  // "sh packaging/verify-install.sh" printed SKIP import and still exited 0: a check that did not run
  // reported as a pass. A stub on PATH keeps this to the one line being tested.
  const stub = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-stub-'));
  try {
    const exe = path.join(stub, 'pqcheck');
    fs.writeFileSync(exe, '#!/bin/sh\nexit 0\n', { mode: 0o755 });
    // Invoked the way its own header documents it: a relative path from the repository root. With an
    // absolute path the old bug is invisible, because $(dirname $0) still resolves after the cd.
    const run = spawnSync('sh', [path.join('packaging', 'verify-install.sh')], {
      cwd: root,
      env: { PATH: stub + ':/usr/local/bin:/usr/bin:/bin', HOME: stub, PQCHECK_EXAMPLE: path.join(root, 'cli', 'test', 'fixtures', 'tls12-server.pcap') },
      encoding: 'utf8',
    });
    const out = run.stdout || '';
    // The stub answers 0 to everything, so the checks that must be refused are reported as FAIL and the
    // script exits non-zero. That is expected here; the line under test is whether import ran at all.
    assert.match(out, /^ok\s+import\b/m, 'the import check was not run:\n' + out);
    assert.doesNotMatch(out, /^SKIP\s+import\b/m);
  } finally {
    fs.rmSync(stub, { recursive: true, force: true });
  }
});

test('the CLI build reports the byte size it actually wrote', () => {
  // Built in a scratch copy so the test leaves no dist/ behind in the tree it is checking.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-cli-'));
  try {
    for (const p of ['src', 'vendor', path.join('cli'), 'pqsign.js', 'package.json']) {
      fs.cpSync(path.join(root, p), path.join(dir, p), { recursive: true });
    }
    const out = execFileSync(process.execPath, [path.join(dir, 'cli', 'build.js')], { cwd: dir, encoding: 'utf8' });
    const m = out.match(/built (\S+) (\d+) bytes/);
    assert.ok(m, 'cli/build.js did not print a size: ' + out);
    assert.equal(Number(m[2]), fs.statSync(m[1]).size, 'the printed size is not the file size in bytes');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
