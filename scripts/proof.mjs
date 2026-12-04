// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tahsin Proof: signs every published page with ML-DSA-65 and chains the manifest into an
// append-only log.
//
// The site is static and free, so there is no server to ask "is this page the one you published?".
// Instead each release publishes a manifest of the SHA-256 of every file it ships, a signature over
// that manifest, and a log whose every entry contains the hash of the entry before it. Anyone can
// re-hash the files they downloaded, check them against the manifest, check the manifest against the
// signature, and check the log for a gap or a rewrite.
//
//   node scripts/proof.mjs keygen [--out keys/proof-key.json]
//   node scripts/proof.mjs sign   [--version vX.Y.Z] [--at ISO8601]
//   node scripts/proof.mjs verify [--json]
//
// The signing key never enters this repository. It lives in the GitHub Actions secret PROOF_KEY (a
// 32-byte seed, hex or base64) and, for local runs, in keys/proof-key.json, which .gitignore
// excludes. The signature therefore proves "published by this repository's automation", not "signed
// by a named person". trust.html states that plainly.
import fs from 'node:fs';
import { writeProofFiles } from './publish-proof-files.mjs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { ml_dsa65 } from '../vendor/noble/post-quantum/ml-dsa.js';

export const SCHEMA = 'tahsin-proof-1';
// The signature schema is versioned separately from the manifest format: a v2 signature signs the
// log head along with the release and the manifest root, so the log entry it extends cannot be
// rewritten without breaking the signature. The manifest format itself did not change.
export const SCHEMA2 = 'tahsin-proof-2';
export const ALGORITHM = 'ML-DSA-65';
const DOMAIN = 'tahsin-proof-1';
const DOMAIN2 = 'tahsin-proof-2';
const ZERO = '0'.repeat(64);
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');

export const sha256hex = buf => crypto.createHash('sha256').update(buf).digest('hex');
const canonical = obj => JSON.stringify(obj);

// The published set is the one the release already declares in SHA256SUMS.txt. Signing a second,
// separately maintained list would let the two drift apart, so the manifest is built from it and
// SHA256SUMS.txt is signed along with the files it lists.
export function readPublished(root) {
  const sumsPath = path.join(root, 'SHA256SUMS.txt');
  if (!fs.existsSync(sumsPath)) throw new Error('SHA256SUMS.txt is missing: run node hash-assets.js first');
  const sums = fs.readFileSync(sumsPath, 'utf8').split('\n').filter(l => l.trim() && !l.startsWith('#'));
  if (!sums.length) throw new Error('SHA256SUMS.txt lists no files');
  const files = sums.map(line => {
    const parts = line.trim().split(/\s+/);
    if (parts.length !== 2 || !/^[0-9a-f]{64}$/.test(parts[0])) throw new Error('bad line in SHA256SUMS.txt: ' + line);
    const p = parts[1];
    const abs = path.join(root, p);
    if (!fs.existsSync(abs)) throw new Error('listed in SHA256SUMS.txt but not on disk: ' + p);
    const buf = fs.readFileSync(abs);
    const actual = sha256hex(buf);
    if (actual !== parts[0]) throw new Error(`SHA256SUMS.txt is stale for ${p}: lists ${parts[0]}, file is ${actual}`);
    return { path: p, sha256: actual, bytes: buf.length };
  });
  const sumsBuf = fs.readFileSync(sumsPath);
  files.push({ path: 'SHA256SUMS.txt', sha256: sha256hex(sumsBuf), bytes: sumsBuf.length });
  files.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return files;
}

// Canonical: the same set of files hashes the same way however it is ordered, so a manifest can be
// rebuilt from a downloaded directory and compared byte for byte.
export function rootOf(files) {
  const rows = files.map(f => ({ path: f.path, sha256: f.sha256, bytes: f.bytes }))
    .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  return sha256hex(canonical(rows));
}

// One release name. The workflow takes the version as an input, and a hand-typed input is how the
// recorded release and the tag name drift apart (v1.24.35 was signed as "1.24.35" while its tag said
// v1.24.35). So: accept either spelling, insist it is the version in package.json, and always record the
// v-prefixed form that every earlier release used.
export function releaseName(input, pkgVersion) {
  const wanted = String(pkgVersion || '').trim();
  if (!wanted) throw new Error('package.json has no version');
  const given = String(input || '').trim().replace(/^v/i, '');
  if (!given) return 'v' + wanted;
  if (given !== wanted) {
    throw new Error(`the proof run asked for release ${JSON.stringify(String(input).trim())} but package.json says ${wanted}; `
      + 'bump the version first, or run the proof for the version that is actually in the tree');
  }
  return 'v' + wanted;
}

export function buildManifest(root, { release, commit = '', at = new Date().toISOString() } = {}) {
  const files = readPublished(root);
  const pkg = JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8'));
  return {
    schema: SCHEMA,
    release: release || 'v' + pkg.version,
    commit,
    built_at: at,
    algorithm: ALGORITHM,
    count: files.length,
    files,
    root: rootOf(files),
  };
}

export function messageFor(manifest, head) {
  const base = `${manifest.release}|${manifest.root}`;
  return Buffer.from(head ? `${DOMAIN2}|${base}|${head}` : `${DOMAIN}|${base}`, 'utf8');
}

export function publicKeyOf(seed) {
  return ml_dsa65.keygen(seed).publicKey;
}

export function keyId(publicKey) {
  return sha256hex(Buffer.from(publicKey));
}

// A 32-byte seed is the only accepted key material: from a seed the public key can be recomputed,
// which is what lets a signer prove it holds the same key the site publishes. A bare secret key
// cannot be checked that way, so it is refused rather than trusted.
export function seedFrom(value) {
  const v = String(value || '').trim();
  if (!v) throw new Error('no key: set PROOF_KEY or create keys/proof-key.json with node scripts/proof.mjs keygen');
  let buf;
  if (/^[0-9a-fA-F]{64}$/.test(v)) buf = Buffer.from(v, 'hex');
  else buf = Buffer.from(v, 'base64');
  if (buf.length !== 32) throw new Error(`the signing seed must be 32 bytes, got ${buf.length}`);
  return new Uint8Array(buf);
}

export function loadKey(root = ROOT) {
  if (process.env.PROOF_KEY) return { seed: seedFrom(process.env.PROOF_KEY), source: 'PROOF_KEY' };
  const file = path.join(root, 'keys', 'proof-key.json');
  if (fs.existsSync(file)) {
    const j = JSON.parse(fs.readFileSync(file, 'utf8'));
    return { seed: seedFrom(j.seed), source: 'keys/proof-key.json' };
  }
  return { seed: seedFrom(''), source: null };
}

export function signManifest(seed, manifest, at = new Date().toISOString(), head = null) {
  const keys = ml_dsa65.keygen(seed);
  const sig = ml_dsa65.sign(messageFor(manifest, head), keys.secretKey);
  const out = {
    schema: head ? SCHEMA2 : SCHEMA,
    algorithm: ALGORITHM,
    key_id: keyId(keys.publicKey),
    release: manifest.release,
    root: manifest.root,
    signed_at: at,
    signature: Buffer.from(sig).toString('base64'),
  };
  // The head is written into the file so a verifier never has to guess which message was signed.
  if (head) out.head = head;
  return out;
}

export function verifySignature(publicKey, signatureJson, manifest) {
  try {
    if (signatureJson.root !== manifest.root) return { ok: false, why: 'the signature is over a different manifest root' };
    if (signatureJson.release !== manifest.release) return { ok: false, why: 'the signature is over a different release' };
    const v2 = signatureJson.schema === SCHEMA2;
    const head = v2 ? String(signatureJson.head || '') : null;
    if (v2 && !/^[0-9a-f]{64}$/.test(head)) return { ok: false, why: 'a tahsin-proof-2 signature must name the log head it was signed with' };
    const sig = new Uint8Array(Buffer.from(signatureJson.signature, 'base64'));
    const ok = ml_dsa65.verify(sig, messageFor(manifest, head), publicKey);
    return ok ? { ok: true } : { ok: false, why: 'the signature does not verify against the published key' };
  } catch (e) {
    return { ok: false, why: 'the signature could not be read: ' + e.message };
  }
}

export function entryHash(entry) {
  return sha256hex(canonical({
    seq: entry.seq, at: entry.at, release: entry.release, root: entry.root,
    manifest_sha256: entry.manifest_sha256, signature_sha256: entry.signature_sha256, prev: entry.prev,
  }));
}

export function readLog(root = ROOT) {
  const p = path.join(root, 'proof', 'log.jsonl');
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, 'utf8').split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
}

export function checkLog(entries) {
  const problems = [];
  let prev = ZERO;
  entries.forEach((e, i) => {
    if (e.seq !== i + 1) problems.push(`entry ${i + 1} has seq ${e.seq}`);
    if (e.prev !== prev) problems.push(`entry ${i + 1} does not point at the entry before it`);
    const h = entryHash(e);
    if (h !== e.entry) problems.push(`entry ${i + 1} has been altered: its hash does not match its contents`);
    prev = e.entry;
  });
  return problems;
}

// The whole check, in one place, so the CLI, the tests and the /verify page all mean the same thing.
export function verifyTree(root = ROOT) {
  const out = { ok: false, checks: [], files: [] };
  const add = (name, ok, detail = '') => out.checks.push({ name, ok, detail });
  const read = f => JSON.parse(fs.readFileSync(path.join(root, 'proof', f), 'utf8'));

  let manifest, signature, pub;
  try { manifest = read('manifest.json'); } catch (e) { add('manifest', false, 'proof/manifest.json is missing or unreadable'); return out; }
  try { signature = read('signature.json'); } catch (e) { add('signature', false, 'proof/signature.json is missing or unreadable'); return out; }
  try { pub = read('public-key.json'); } catch (e) { add('public key', false, 'proof/public-key.json is missing or unreadable'); return out; }

  const recomputed = rootOf(manifest.files);
  add('manifest root', recomputed === manifest.root, recomputed === manifest.root ? '' : `the file list hashes to ${recomputed}, the manifest claims ${manifest.root}`);
  add('file count', manifest.count === manifest.files.length, `${manifest.files.length} files listed`);

  const publicKey = new Uint8Array(Buffer.from(pub.public_key, 'base64'));
  add('key id', keyId(publicKey) === signature.key_id, keyId(publicKey) === signature.key_id ? '' : 'the signature was made by a different key than the one published');
  const sv = verifySignature(publicKey, signature, manifest);
  add('signature', sv.ok, sv.why || '');

  for (const f of manifest.files) {
    const abs = path.join(root, f.path);
    if (!fs.existsSync(abs)) { out.files.push({ path: f.path, status: 'missing' }); continue; }
    const buf = fs.readFileSync(abs);
    const actual = sha256hex(buf);
    out.files.push({ path: f.path, status: actual === f.sha256 ? 'ok' : 'mismatch', sha256: actual });
  }
  const bad = out.files.filter(f => f.status !== 'ok');
  add('published files', bad.length === 0, bad.length ? bad.map(f => `${f.path}: ${f.status}`).join('; ') : `${out.files.length} files match the manifest`);

  const log = readLog(root);
  const logProblems = checkLog(log);
  add('log chain', log.length > 0 && logProblems.length === 0, logProblems.join('; ') || (log.length ? `${log.length} entries link back to the first` : 'proof/log.jsonl is missing or empty'));
  const last = log[log.length - 1];
  if (last) {
    const manifestText = fs.readFileSync(path.join(root, 'proof', 'manifest.json'));
    const matches = last.root === manifest.root && last.release === manifest.release
      && last.manifest_sha256 === sha256hex(manifestText)
      && last.signature_sha256 === sha256hex(Buffer.from(signature.signature, 'base64'));
    add('log names this release', matches, matches ? '' : 'the last log entry does not describe the manifest and signature published here');
    if (signature.schema === SCHEMA2) {
      const headOk = last.prev === signature.head;
      add('log head is signed', headOk, headOk ? 'the signature covers the log entry it extends'
        : `the signature names head ${signature.head}, but the last entry extends ${last.prev}`);
    }
  }

  out.manifest = { release: manifest.release, root: manifest.root, built_at: manifest.built_at, count: manifest.count };
  out.key = { key_id: pub.key_id, holder: pub.holder || '' };
  out.ok = out.checks.every(c => c.ok) && bad.length === 0;
  return out;
}

export function signTree(root = ROOT, { release, commit = '', at = new Date().toISOString(), seed, rotate = false } = {}) {
  const manifest = buildManifest(root, { release, commit, at });
  const proofDir = path.join(root, 'proof');
  fs.mkdirSync(proofDir, { recursive: true });
  const logPath = path.join(proofDir, 'log.jsonl');
  const log = readLog(root);
  const last = log[log.length - 1];
  if (last && last.root === manifest.root) {
    return { skipped: true, reason: 'this exact set of files is already signed as entry ' + last.seq, manifest };
  }
  const keys = ml_dsa65.keygen(seed);
  // The entry this signature extends: the head of the log as it stands. It goes into the signed
  // message, so a later rewrite of any entry below it no longer matches this signature.
  const head = last ? last.entry : ZERO;
  const signature = signManifest(seed, manifest, at, head);

  const pubPath = path.join(proofDir, 'public-key.json');
  const existing = fs.existsSync(pubPath) ? JSON.parse(fs.readFileSync(pubPath, 'utf8')) : null;
  const id = keyId(keys.publicKey);
  if (existing && existing.key_id !== id && !rotate) {
    throw new Error('this key differs from the one published in proof/public-key.json; a rotation must be deliberate: re-run sign with --rotate, which records the old key id in the new public key file');
  }
  const publicKey = {
    schema: SCHEMA,
    algorithm: ALGORITHM,
    key_id: id,
    public_key: Buffer.from(keys.publicKey).toString('base64'),
    created_at: existing ? existing.created_at : at,
    holder: 'the repository\'s automation (GitHub Actions secret PROOF_KEY)',
    note: 'This key signs the published page manifest. It is held by the repository\'s automation, not by a named person.',
  };
  if (existing && existing.key_id !== id) publicKey.rotated_from = existing.key_id;
  const manifestText = JSON.stringify(manifest, null, 2) + '\n';
  const signatureText = JSON.stringify(signature, null, 2) + '\n';
  const entry = {
    seq: log.length + 1,
    at,
    release: manifest.release,
    root: manifest.root,
    manifest_sha256: sha256hex(Buffer.from(manifestText)),
    signature_sha256: sha256hex(Buffer.from(signature.signature, 'base64')),
    prev: last ? last.entry : ZERO,
  };
  entry.entry = entryHash(entry);

  fs.writeFileSync(path.join(proofDir, 'manifest.json'), manifestText);
  fs.writeFileSync(pubPath, JSON.stringify(publicKey, null, 2) + '\n');
  fs.writeFileSync(path.join(proofDir, 'signature.json'), signatureText);
  // The same signature in the three forms a reviewer with openssl needs, written here so they can
  // never drift from signature.json: the exact bytes, the raw signature, the key as PEM.
  writeProofFiles(root);
  fs.writeFileSync(logPath, log.map(e => JSON.stringify(e)).join('\n') + (log.length ? '\n' : '') + JSON.stringify(entry) + '\n');
  return { skipped: false, manifest, signature, entry, keyId: id };
}

function main(argv) {
  const cmd = argv[2];
  const flag = (name, dflt = '') => {
    const i = argv.indexOf('--' + name);
    return i > -1 && argv[i + 1] ? argv[i + 1] : dflt;
  };
  if (cmd === 'keygen') {
    const out = flag('out', path.join(ROOT, 'keys', 'proof-key.json'));
    if (fs.existsSync(out)) { console.error(`${out} already exists; move it aside first (a new seed means a new key and a rotation)`); process.exit(1); }
    const seed = crypto.randomBytes(32);
    const keys = ml_dsa65.keygen(new Uint8Array(seed));
    fs.mkdirSync(path.dirname(out), { recursive: true });
    fs.writeFileSync(out, JSON.stringify({
      schema: SCHEMA, algorithm: ALGORITHM, created_at: new Date().toISOString(),
      seed: seed.toString('base64'), public_key: Buffer.from(keys.publicKey).toString('base64'), key_id: keyId(keys.publicKey),
    }, null, 2) + '\n', { mode: 0o600 });
    console.log(`wrote ${out} (mode 600, gitignored)`);
    console.log(`public key id ${keyId(keys.publicKey)}`);
    console.log('to sign in CI, add the 32-byte seed as the repository secret PROOF_KEY, in base64 or hex; it is in that file and nowhere else');
    return;
  }
  if (cmd === 'sign') {
    const { seed, source } = loadKey(ROOT);
    const commit = (() => { try { return execFileSync('git', ['rev-parse', 'HEAD'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim(); } catch { return ''; } })();
    const pkgVersion = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
    const r = signTree(ROOT, { release: releaseName(flag('version', ''), pkgVersion), commit, at: flag('at', new Date().toISOString()), seed, rotate: argv.includes('--rotate') });
    if (r.skipped) { console.log('nothing to sign: ' + r.reason); return; }
    console.log(`signed ${r.manifest.count} files as ${r.manifest.release}, root ${r.manifest.root.slice(0, 16)}…, log entry ${r.entry.seq}, key ${r.keyId.slice(0, 16)}… (key from ${source})`);
    return;
  }
  if (cmd === 'verify') {
    const r = verifyTree(ROOT);
    if (argv.includes('--json')) { console.log(JSON.stringify(r, null, 2)); process.exit(r.ok ? 0 : 1); }
    for (const c of r.checks) console.log(`${c.ok ? 'ok  ' : 'FAIL'} ${c.name}${c.detail ? ' — ' + c.detail : ''}`);
    const bad = r.files.filter(f => f.status !== 'ok');
    for (const f of bad) console.log(`FAIL ${f.path} — ${f.status}`);
    console.log(r.ok ? `verified: ${r.files.length} files, release ${r.manifest.release}, key ${r.key.key_id.slice(0, 16)}…` : 'verification failed');
    process.exit(r.ok ? 0 : 1);
  }
  console.log(fs.readFileSync(fileURLToPath(import.meta.url), 'utf8').split('\n').slice(2, 16).join('\n'));
  process.exit(cmd ? 1 : 0);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main(process.argv);
