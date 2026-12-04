// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// One container holding every published file's bytes, so a reader on a phone can hand the page one
// file instead of seventeen. It is not listed in SHA256SUMS.txt, because it carries that file: a file
// that contains the sums cannot also be listed in them. Its integrity does not depend on being listed:
// the page checks every entry against the signed manifest, so a changed byte anywhere cracks the seal.
// The bundle is rebuilt by the one-shot regen run and is checked entry by entry on the verify page.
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
fs.writeFileSync(path.join(root, 'verify-bundle.json'), bundleText);
// Its own hash is not published anywhere: a file that contains SHA256SUMS.txt cannot be covered by a
// hash that is itself in that list. A reviewer checks a served file against the manifest entry for
// that file, which the signature does cover, instead of trusting the bundle's own identity.
console.log('bundle:', files.length, 'files,', (fs.statSync(path.join(root, 'verify-bundle.json')).size / 1024 / 1024).toFixed(2), 'MB');
