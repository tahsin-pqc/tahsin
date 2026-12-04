// Audit finding: `npm test` on a clean checkout ran the wasm parity tests without classify.wasm,
// so four tests failed on a missing file and the documented command's result depended on an
// artifact nobody was told to build. These tests hold the fix in place: the test command builds
// the wasm itself, and when it cannot, it says which install line is missing instead of leaving
// the failure to four downstream assertions.
import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));

test('npm test builds classify.wasm first, through a script that exists', () => {
  assert.ok(pkg.scripts.pretest, 'package.json has no pretest hook, so npm test runs without building the wasm');
  assert.match(pkg.scripts.pretest, /scripts\/build-wasm\.mjs/);
  assert.ok(fs.existsSync(path.join(root, 'scripts/build-wasm.mjs')), 'scripts/build-wasm.mjs is missing');
  // One definition of the build flags: the named build:wasm command goes through the same script.
  assert.match(pkg.scripts['build:wasm'], /scripts\/build-wasm\.mjs/);
  assert.match(pkg.scripts.verify, /scripts\/build-wasm\.mjs/, 'npm run verify runs the tests too, so it must build the wasm too');
});

test('without a Zig toolchain the build stops with the install line, not a stack trace', () => {
  // A throwaway layout: the script resolves the repo root from its own path, so a copy under
  // tmp/scripts builds from tmp/cpp/ and never touches this checkout's classify.wasm.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'wasm-build-'));
  fs.mkdirSync(path.join(tmp, 'scripts'));
  fs.mkdirSync(path.join(tmp, 'cpp'));
  fs.copyFileSync(path.join(root, 'scripts/build-wasm.mjs'), path.join(tmp, 'scripts/build-wasm.mjs'));
  fs.writeFileSync(path.join(tmp, 'cpp/classify.cpp'), 'int classify(){return 0;}\n');
  const r = spawnSync(process.execPath, [path.join(tmp, 'scripts/build-wasm.mjs')], {
    cwd: tmp, encoding: 'utf8', env: { PATH: path.join(tmp, 'no-such-bin') },
  });
  assert.equal(r.status, 1, 'a missing toolchain must fail the build step, not pass silently');
  assert.match(r.stderr, /pip install ziglang==0\.17\.1/, 'the failure must name the pinned install line');
  assert.ok(!fs.existsSync(path.join(tmp, 'classify.wasm')), 'nothing should be written when the toolchain is missing');
  fs.rmSync(tmp, { recursive: true, force: true });
});
