#!/usr/bin/env node
// Build rust/core.wasm, the Rust reader that rust/parity.cjs and tests/lab/rust-core-parity.test.js
// compare against src/parsers.js and src/core.js.
//
// The build is skipped when rust/core.wasm is newer than every file under rust/core-wasm/src, so
// repeated runs cost nothing. Pass --force to rebuild regardless.
//
// `npm run test:wasm:rust` runs this first and then the parity test, the same way `npm run test:wasm`
// builds classify.wasm before the C++ parity tests. Both live outside `npm test`, which has to pass on
// a checkout with nothing but Node.
import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const crate = path.join(root, 'rust', 'core-wasm');
const out = path.join(root, 'rust', 'core.wasm');
const force = process.argv.includes('--force');
const target = 'wasm32-unknown-unknown';

function newestSource(dir) {
  let newest = 0;
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    if (e.name === 'target') continue;
    const p = path.join(dir, e.name);
    const t = e.isDirectory() ? newestSource(p) : fs.statSync(p).mtimeMs;
    if (t > newest) newest = t;
  }
  return newest;
}
function mtime(p) { try { return fs.statSync(p).mtimeMs; } catch { return 0; } }

if (!force && mtime(out) && mtime(out) >= newestSource(path.join(crate, 'src')) && mtime(out) >= mtime(path.join(crate, 'Cargo.toml'))) {
  console.log('rust/core.wasm is up to date with rust/core-wasm/src');
  process.exit(0);
}

// cargo on PATH, or the toolchain this repository's own notes install. Nothing is downloaded here.
const env = { ...process.env };
if (!env.CARGO_HOME && fs.existsSync('/tmp/cargo/bin/cargo')) {
  env.CARGO_HOME = '/tmp/cargo';
  env.RUSTUP_HOME = env.RUSTUP_HOME || '/tmp/rustup';
  env.PATH = '/tmp/cargo/bin:' + env.PATH;
}
const probe = spawnSync('cargo', ['--version'], { encoding: 'utf8', env });
if (probe.status !== 0) {
  if (fs.existsSync(out)) {
    console.log('no cargo here, so rust/core.wasm is used as committed; `npm run test:wasm:rust` rebuilds it ' +
      'from rust/core-wasm (rustup target add wasm32-unknown-unknown)');
    process.exit(0);
  }
  console.error('rust/core.wasm is missing and cargo was not found.\n' +
    'Install a Rust toolchain and the target, then run npm run test:wasm:rust again:\n' +
    '  rustup target add ' + target);
  process.exit(1);
}

console.log('building rust/core.wasm with ' + probe.stdout.trim());
const r = spawnSync('cargo', ['build', '--release', '--target', target, '--manifest-path', path.join(crate, 'Cargo.toml')], {
  cwd: root, stdio: 'inherit', env,
});
if (r.status !== 0) {
  console.error('rust/core.wasm build failed (cargo exited ' + (r.status ?? r.signal) + ')');
  process.exit(1);
}
const built = path.join(crate, 'target', target, 'release', 'tahsin_core_wasm.wasm');
fs.copyFileSync(built, out);
console.log('rust/core.wasm built: ' + fs.statSync(out).size + ' bytes');
