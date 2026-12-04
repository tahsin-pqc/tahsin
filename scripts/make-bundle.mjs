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
const sums = fs.readFileSync(path.join(root, 'SHA256SUMS.txt'), 'utf8')
  .split('\n').filter(l => l.trim() && !l.startsWith('#'))
  .map(l => l.trim().split(/\s+/)[1]);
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
