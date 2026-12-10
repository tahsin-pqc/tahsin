#!/usr/bin/env node
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Rewrites the two package names the install documents carry, from the release being signed and the
// version this tree builds.
//
// docs/INSTALL.md, cli/INSTALL.md and cli/README.md name a .deb twice: the one the published release
// carries, which a reader downloads, and the one `sh packaging/build-deb.sh` writes from this tree,
// which has no release page yet. Both went stale at publish time for three releases running (v1.29.39,
// v1.29.40 and the one before), each time found by a test run after the fact and fixed by hand. The
// documents are not in the signed set, so the fix belongs in the flow that signs: this script runs in
// proof.yml before the sign step, and tests/docs-claims.test.js and tests/version.test.js are the
// specification it has to satisfy.
//
// The rule is the sentence, not the file: a name under dist/ is the package this tree builds, and every
// other name is the package the release being signed carries. `pqcheck version` reports the tree's,
// because the build it describes is the one from this tree.
//
// Run: node scripts/sync-install-docs.mjs                     rewrite for the signed release and this tree
//      node scripts/sync-install-docs.mjs --release 1.29.41   rewrite for a release the manifest does not name yet
//      node scripts/sync-install-docs.mjs --check             exit 1 if any document is not what the rule says
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export const DOCS = ['docs/INSTALL.md', 'cli/INSTALL.md', 'cli/README.md'];

const SEMVER = String.raw`\d+\.\d+\.\d+`;

export function rewrite(text, { release, tree }) {
  if (!new RegExp('^' + SEMVER + '$').test(release)) throw new Error('release must be x.y.z, got ' + release);
  if (!new RegExp('^' + SEMVER + '$').test(tree)) throw new Error('tree must be x.y.z, got ' + tree);
  return text
    // The package this tree builds, which the local build line names under dist/.
    .replace(new RegExp('dist/pqcheck_' + SEMVER + '_all\\.deb', 'g'), () => 'dist/pqcheck_' + tree + '_all.deb')
    // Every other .deb name is the package the release being signed carries.
    .replace(new RegExp('(?<!dist/)pqcheck_' + SEMVER + '_all\\.deb', 'g'), () => 'pqcheck_' + release + '_all.deb')
    // The installed CLI reports the tree's version, and that sentence follows the tree.
    .replace(new RegExp('(`pqcheck version` reports )' + SEMVER, 'g'), (m, lead) => lead + tree)
    // Every release-asset URL in these documents names the release a reader can download. The installers
    // are the first command a reader runs, and for three releases these URLs stayed at v1.29.33 and
    // v1.29.37 while the .deb lines above were rewritten: the documented command installed 1.29.32, eleven
    // releases old, and its checksum passed, because a stale installer is honest about being stale. A URL
    // that deliberately names an older release's asset must therefore not be written with this path.
    .replace(new RegExp('releases/download/v' + SEMVER + '/', 'g'), () => 'releases/download/v' + release + '/')
    // The sentence that says which release carries no macOS build describes the release being published.
    // A release that ships a macOS file must drop the sentence and this rule together.
    .replace(new RegExp('(No macOS file in v)' + SEMVER, 'g'), (m, lead) => lead + release)
    .replace(new RegExp('(v)' + SEMVER + '( carries no macOS file)', 'g'), (m, a, b) => 'v' + release + b);
}

export function inputs({ release } = {}) {
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8'));
  const manifest = JSON.parse(fs.readFileSync(path.join(ROOT, 'proof', 'manifest.json'), 'utf8'));
  const signed = String(manifest.release || '').replace(/^v/, '');
  return { release: String(release || signed), tree: String(pkg.version) };
}

function main() {
  const args = process.argv.slice(2);
  const check = args.includes('--check');
  const at = args.indexOf('--release');
  const release = at >= 0 ? args[at + 1] : undefined;
  const v = inputs({ release });
  let changed = 0;
  let stale = 0;
  for (const f of DOCS) {
    const p = path.join(ROOT, f);
    const before = fs.readFileSync(p, 'utf8');
    const after = rewrite(before, v);
    if (after === before) { console.log(f + ': already names pqcheck_' + v.release + '_all.deb and pqcheck_' + v.tree + '_all.deb'); continue; }
    if (check) {
      stale++;
      console.error(f + ': does not name the package the rule says it should');
      for (const [i, line] of after.split('\n').entries()) {
        if (line !== before.split('\n')[i]) {
          console.error('  - ' + (before.split('\n')[i] || ''));
          console.error('  + ' + line);
        }
      }
      continue;
    }
    fs.writeFileSync(p, after);
    changed++;
    console.log(f + ': rewritten for release ' + v.release + ' and tree ' + v.tree);
  }
  if (check) {
    if (stale) { console.error(stale + ' document(s) name a .deb the rule does not allow'); process.exit(1); }
    console.log('every install document names the release being published and the tree that builds');
    return;
  }
  console.log(changed ? changed + ' document(s) rewritten' : 'nothing to rewrite');
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
