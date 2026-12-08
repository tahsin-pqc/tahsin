// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Writes RELEASE-MANIFEST.json: the release's own declaration of what it is made of.
//
// Why it exists: the signed manifest in proof/ is written by the signing job, which runs after the tree
// is final, so it cannot be listed in SHA256SUMS.txt or describe itself. This file is generated before
// signing, is listed in SHA256SUMS.txt, and is therefore inside the signed set: it says which files a
// release contains, with their SHA-256 and size, and which published files are outside the signed set
// and why. A reader can check it against the tree without trusting any of our code, and the verifier
// refuses a tree where it disagrees.
//
// What it cannot list: itself (no file contains its own hash) and SHA256SUMS.txt (which lists this
// file, so a hash of it written here would change it again). Both are named in not_listed_here with
// that reason, and both are covered by the signature that covers the manifest.
//
// Deterministic for a given tree: no clock, no git history, no environment. Two copies of this tree
// write the same bytes, with or without .git.
//
//   node scripts/make-release-manifest.mjs           write RELEASE-MANIFEST.json
//   node scripts/make-release-manifest.mjs --check   exit 1 if the committed file is stale
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const require = createRequire(import.meta.url);
// The published set has one definition, the collector in hash-assets.js. A second list here would be a
// second answer to "what does this release ship", and the two would drift.
const { publishedFiles } = require(path.join(ROOT, 'hash-assets.js'));

export const SCHEMA = 'tahsin-release-manifest-1';
const SELF = 'RELEASE-MANIFEST.json';
const SUMS = 'SHA256SUMS.txt';
const sha256 = b => crypto.createHash('sha256').update(b).digest('hex');

// Published and outside the signed set, each with the reason it is outside. This list is the release's
// own statement of scope, so a reader can see that verify.html is not signed because it prints the
// root it would have to be covered by, and that the verifiers are pinned by the anchor instead.
const NOT_SIGNED = [
  ['verify.html', 'it prints the manifest root and the signature, so its bytes cannot be inside the root it prints; a test holds it to its generator, to the tree, and to the anchor example beside it'],
  ['verify-offline/tahsin-verify.mjs', 'the verification set is what checks a release; it is pinned by verify-offline/DEPS.tsv and by the core line of the anchor a reader holds, so it is outside the set it checks'],
  ['verify-offline/tahsin-verify.py', 'the second implementation of the same rules, pinned the same way'],
  ['verify-offline/DEPS.tsv', 'pins the verification set and is pinned in turn by the core line of the anchor'],
  ['verify-offline/README.md', 'documents the verifier and is pinned in DEPS.tsv'],
  ['verify-offline/anchor-example.txt', 'an anchor for this release: it pins this page and the signed root, so nothing it pins can pin it'],
  ['proof/manifest.json', 'written by the signing job after this file, and the signature is over it'],
  ['proof/signature.json', 'the signature itself'],
  ['proof/signature.b64', 'the signature in the bytes a standard tool reads'],
  ['proof/message.txt', 'the exact bytes that were signed'],
  ['proof/public-key.json', 'the public key, so the signature can be checked'],
  ['proof/public-key.pem', 'the same key as a PEM SubjectPublicKeyInfo'],
  ['proof/log.jsonl', 'the append-only log the signature chain extends'],
];

export function buildReleaseManifest(root = ROOT) {
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  const paths = publishedFiles()
    .filter(p => p !== SELF && p !== SUMS)
    .sort();
  const files = paths.map(p => {
    const buf = fs.readFileSync(path.join(root, p));
    return { path: p, sha256: sha256(buf), bytes: buf.length };
  });
  const rows = files.map(f => ({ path: f.path, sha256: f.sha256, bytes: f.bytes }));
  return {
    schema: SCHEMA,
    release: 'v' + pkg.version,
    algorithm: 'SHA-256',
    count: files.length,
    root: sha256(JSON.stringify(rows)),
    files,
    not_listed_here: [
      { path: SELF, reason: 'this file: no file can carry its own hash' },
      { path: SUMS, reason: 'it lists this file, so a hash of it written here would change it again; the signature covers both' },
    ],
    not_signed: NOT_SIGNED.map(([p, reason]) => ({ path: p, reason })),
  };
}

export function render(manifest) {
  return JSON.stringify(manifest, null, 2) + '\n';
}

const OUT = process.env.RELEASE_MANIFEST_OUT || path.join(ROOT, SELF);
const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const next = render(buildReleaseManifest());
  if (process.argv.includes('--check')) {
    const have = fs.existsSync(OUT) ? fs.readFileSync(OUT, 'utf8') : '';
    if (have !== next) {
      console.error(SELF + ' is stale: run node scripts/make-release-manifest.mjs');
      process.exit(1);
    }
    console.log(SELF + ' matches the tree (' + JSON.parse(next).count + ' files)');
  } else {
    fs.writeFileSync(OUT, next);
    console.log(SELF + ': ' + JSON.parse(next).count + ' files, ' + fs.statSync(OUT).size + ' bytes');
  }
}
