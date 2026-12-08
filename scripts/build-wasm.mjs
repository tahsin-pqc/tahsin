#!/usr/bin/env node
// Build classify.wasm, the compiled copy of cpp/classify.cpp that the wasm parity tests load.
//
// `npm test` runs this through the pretest hook, so the documented test command builds the
// artifact it tests. Before this existed, a clean checkout ran `npm test` and four parity tests
// failed on a missing classify.wasm while a machine that happened to have a stale build passed:
// the command's result depended on a file nobody was told to build.
//
// The build is skipped when classify.wasm is newer than every file under cpp/, so repeated runs
// cost nothing. Pass --force to rebuild regardless.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const out = path.join(root, 'classify.wasm');
const srcDir = path.join(root, 'cpp');
const source = path.join(srcDir, 'classify.cpp');
const force = process.argv.includes('--force');

// One definition of the build flags: package.json and CI both reach the compiler through here.
const FLAGS = [
  'c++', '-target', 'wasm32-freestanding', '-O2', '-nostdlib', '-fno-exceptions', '-fno-rtti',
  '-Wl,--no-entry', '-Wl,--export=classify', '-Wl,--export=input', '-Wl,-z,stack-size=262144',
];
const PIN = '0.17.1';

function newestSource(dir) {
  let newest = 0;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    const t = e.isDirectory() ? newestSource(p) : fs.statSync(p).mtimeMs;
    if (t > newest) newest = t;
  }
  return newest;
}

function mtime(p) { try { return fs.statSync(p).mtimeMs; } catch { return 0; } }

if (!force && mtime(out) && mtime(out) >= newestSource(srcDir)) {
  console.log('classify.wasm is up to date with cpp/');
  process.exit(0);
}

// python3 -m ziglang is what CI uses (pip install ziglang==0.17.1); a plain zig on PATH works too.
const toolchains = [
  { name: 'python3 -m ziglang', cmd: 'python3', prefix: ['-m', 'ziglang'] },
  { name: 'zig', cmd: 'zig', prefix: [] },
];
const toolchain = toolchains.find(t => spawnSync(t.cmd, [...t.prefix, 'version'], { encoding: 'utf8' }).status === 0);

if (!toolchain) {
  // classify.wasm is committed, so a checkout without a Zig toolchain can still run the parity tests.
  // CI installs the pinned toolchain and rebuilds with --force, so the source is still what CI tests.
  if (fs.existsSync(out)) {
    console.log(
      'no Zig toolchain here, so classify.wasm is used as committed; CI rebuilds it from cpp/classify.cpp ' +
      `with the pinned toolchain (pip install ziglang==${PIN}) on every push`);
    process.exit(0);
  }
  console.error(
    'classify.wasm is missing and no Zig toolchain was found.\n' +
    `Install the pinned one: pip install ziglang==${PIN}\n` +
    'Then run npm test again. CI installs that version before running the same build.');
  process.exit(1);
}

console.log(`building classify.wasm with ${toolchain.name}`);
const r = spawnSync(toolchain.cmd, [...toolchain.prefix, ...FLAGS, '-o', out, path.relative(root, source)], {
  cwd: root, stdio: 'inherit',
});
if (r.status !== 0) {
  console.error(`classify.wasm build failed (${toolchain.name} exited ${r.status ?? r.signal})`);
  process.exit(1);
}
console.log(`classify.wasm built: ${fs.statSync(out).size} bytes`);
