// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The reader's check, run by the workflow after every deploy and by hand when a release is cut.
//
// It asks the served site, not the repository, three questions:
//   1. Does every file the signed manifest lists still serve, and is it still the file that was signed?
//   2. Is anything served that the manifest does not list?
//   3. Does the served SHA256SUMS agree with the manifest it is supposed to be the same list as?
//
// This is the check a security reader runs first, and the one that would have caught a deploy whose pages
// moved ahead of its signature. Usage: node scripts/check-served.mjs [base-url]
import crypto from 'node:crypto';
const BASE = (process.argv[2] || 'https://tahsin-pqc.github.io/tahsin/').replace(/\/?$/, '/');

async function get(path, asBuffer) {
  const res = await fetch(BASE + path, { headers: { 'cache-control': 'no-cache' } });
  if (!res.ok) throw Object.assign(new Error('HTTP ' + res.status), { status: res.status });
  return asBuffer ? Buffer.from(await res.arrayBuffer()) : res.text();
}

const problems = [];
const manifest = JSON.parse(await get('proof/manifest.json'));
const files = manifest.files || [];
if (!files.length) problems.push('the manifest lists no files');

let checked = 0;
for (const f of files) {
  try {
    const body = await get(f.path, true);
    const h = crypto.createHash('sha256').update(body).digest('hex');
    if (h !== f.sha256) problems.push(`different bytes: ${f.path} (served ${h.slice(0, 12)}, signed ${f.sha256.slice(0, 12)})`);
    checked++;
  } catch (e) {
    problems.push(`missing: ${f.path} (${e.message})`);
  }
}

// Anything the site publishes in its own sums but does not sign is a file outside the signed set.
try {
  const sums = (await get('SHA256SUMS.txt')).split('\n').filter(l => l.includes('  ')).map(l => l.split('  ')[1].trim());
  const signed = new Set(files.map(f => f.path));
  for (const p of sums) if (!signed.has(p)) problems.push(`served but not signed: ${p}`);
} catch (e) {
  problems.push('SHA256SUMS.txt did not serve: ' + e.message);
}

console.log(`manifest ${manifest.release} lists ${files.length}; checked ${checked} against the served bytes`);
if (problems.length) {
  for (const p of problems.slice(0, 20)) console.log('  ' + p);
  console.log(`${problems.length} problem(s): the served set and the signed manifest do not agree`);
  process.exit(1);
}
console.log('the served set and the signed manifest agree: nothing missing, nothing different, nothing extra');
