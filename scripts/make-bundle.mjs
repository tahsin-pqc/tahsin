// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// One container holding every published file's bytes, so a reader on a phone can hand the page one
// file instead of seventeen. It is not listed in SHA256SUMS.txt, because it carries that file: a file
// that contains the sums cannot also be listed in them. Its integrity does not depend on being listed:
// the page checks every entry against the signed manifest, so a changed byte anywhere cracks the seal.
// The bundle is rebuilt by the signing run, after the signature, and is checked entry by entry on the
// verify page.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';

const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const sumLines = fs.readFileSync(path.join(root, 'SHA256SUMS.txt'), 'utf8')
  .split('\n').filter(l => l.trim() && !l.startsWith('#')).map(l => l.trim().split(/\s+/));
// The bundle embeds SHA256SUMS.txt as it stands, so a stale sums file is baked into it and the
// bundle then disagrees with the files on disk. That shipped once (v1.24.41): make-bundle ran
// before hash-assets, the sums still described the previous release, and the tag's own tests
// caught it. Refusing here turns a release-time surprise into a local stop with the fix in it.
const stale = sumLines.filter(([h, f]) => {
  try { return crypto.createHash('sha256').update(fs.readFileSync(path.join(root, f))).digest('hex') !== h; }
  catch { return true; }
});
if (stale.length) {
  console.error('SHA256SUMS.txt does not describe the files on disk (' + stale.length + ' stale entries: ' +
    stale.slice(0, 5).map(([, f]) => f).join(', ') + '). Run node hash-assets.js first: a bundle built now ' +
    'would carry the old sums and disagree with the files it ships.');
  process.exit(1);
}
const sums = sumLines.map(([, f]) => f);
const paths = [...new Set([...sums, 'SHA256SUMS.txt'])].sort();
const files = paths.map(p => {
  const buf = fs.readFileSync(path.join(root, p));
  return { path: p, bytes: buf.length, sha256: crypto.createHash('sha256').update(buf).digest('hex'), b64: buf.toString('base64') };
});
const out = { schema: 'tahsin-bundle-1', note: 'Every published file. Each entry is checked against the signed manifest, not trusted from this file.', files };
const bundleText = JSON.stringify(out) + '\n';
// The bundle is written outside the published tree. It is 70 MB on one line, it is not signed (it
// carries the sums, so it cannot carry its own hash in them), and nothing loads it at runtime: the
// verify page only tells a reader it exists. In the tree it was 70 of the 144 MB a clone paid for and
// it turned every patch that touched the published set into a 140 MB patch. It ships as a release
// asset instead, attached by the signing run, which is the same bytes a reader downloads and checks
// against the signed manifest.
const outDir = (() => { const i = process.argv.indexOf('--out'); return i > -1 ? path.resolve(process.argv[i + 1]) : path.join(root, 'dist'); })();
const target = path.join(outDir, 'verify-bundle.json');
// --check answers one question without writing: is the bundle in the tree the bundle these files
// produce? The bundle embeds a copy of every published file, so the copy of RELEASE-MANIFEST.json and
// of the proof it carries is only correct when it is built after the last writer of those files. A tag
// whose bundle was built before the signature ships the previous manifest, and the tag's own tests then
// go red on a tree nobody can fix without a new release. v1.29.34 shipped that way.
if (process.argv.includes('--check')) {
  const onDisk = fs.existsSync(target) ? fs.readFileSync(target, 'utf8') : null;
  if (onDisk === bundleText) {
    console.log('verify-bundle.json matches the published files (' + files.length + ' files)');
    process.exit(0);
  }
  const moved = [];
  let old = null;
  try { old = JSON.parse(onDisk === null ? 'null' : onDisk); } catch { /* named below */ }
  if (!old || !Array.isArray(old.files)) {
    moved.push('the file on disk is not a bundle this script wrote');
  } else {
    const before = new Map(old.files.map(f => [f.path, f]));
    for (const f of files) {
      const b = before.get(f.path);
      if (!b) moved.push(f.path + ' is missing from the bundle');
      else if (b.sha256 !== f.sha256) moved.push(f.path + ' is ' + f.sha256.slice(0, 12) + ' on disk, the bundle carries ' + b.sha256.slice(0, 12));
      before.delete(f.path);
    }
    for (const p of before.keys()) moved.push(p + ' is in the bundle but is not a published file');
  }
  console.error('verify-bundle.json is not the bundle these files produce: ' + moved.slice(0, 8).join('; ') +
    '. Run node scripts/make-bundle.mjs after the last writer of the published files.');
  process.exit(1);
}
fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(target, bundleText);
// Its own hash is not published anywhere: a file that contains SHA256SUMS.txt cannot be covered by a
// hash that is itself in that list. A reviewer checks a served file against the manifest entry for
// that file, which the signature does cover, instead of trusting the bundle's own identity.
console.log('bundle:', files.length, 'files,', (fs.statSync(target).size / 1024 / 1024).toFixed(2), 'MB', 'at', target);
