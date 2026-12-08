#!/usr/bin/env node
// tahsin-verify.mjs — independent offline verifier for a Tahsin release.
//
// Runs with node's built-in modules only. Reads nothing from the network, loads nothing from the
// Tahsin site, and imports exactly one third-party module: the ML-DSA implementation whose 13 files
// are pinned by SHA-256 below and hashed before they are imported.
//
//   node tahsin-verify.mjs --tree <dir> --anchor <file> [--ots-time ISO] [--from-repo R] [--from-site S] [--allow-extra] [--expect-core HEX] [--cross-check]
//   node tahsin-verify.mjs --tree <dir> --make-anchor <file> [--from-repo R] [--from-site S]
//
// This is one of two implementations of the same rules. tahsin-verify.py (Python 3, standard library
// only) checks the same tree with its own code, its own copy of the pinned hashes and its own
// ML-DSA-65 verification; --cross-check runs it and refuses if the two disagree. Neither one attests
// itself: the hash of this file is pinned by verify-offline/DEPS.tsv and by the anchor's core: line,
// which the reader holds outside the release.
//
// Exit: 0 GREEN, 2 UNTRUSTED (the anchor itself), 3 REFUSED (the release), 1 usage error.
// Nothing here prints a stack trace: every failure is one FAIL line naming the reason.
import { createHash } from 'node:crypto';
import { readFileSync, existsSync, realpathSync, readdirSync, writeFileSync, lstatSync } from 'node:fs';
import { join, resolve, sep, relative, dirname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

// ---- pinned dependency set: hashed before import, never trusted from disk -------------------
const DEPS = {
  'vendor/noble/curves/abstract/fft.js': 'e5eb3e7f49c984dff4ef82a5461be9cf07b04d213650c73bd2535f3a61770444',
  'vendor/noble/curves/abstract/modular.js': '5b98e000675c0bc2912d55b89f64a6445b7f30b0dadfe88e3aad41449d45ae32',
  'vendor/noble/curves/utils.js': '8693d78c178b5c43abe2b5889a7710f920697089c0556f4b5035e5c250229828',
  'vendor/noble/hashes/_md.js': 'e92aede666d959f207b12411d1751a93998f644317e56ddb13989980add14464',
  'vendor/noble/hashes/_u64.js': 'b09da8c07fe8187c07649494cdb7cd0bcf13df90b506a9473d19e4d5f8c2e102',
  'vendor/noble/hashes/hmac.js': '08970688331d05fba0a3c288fe70d14da7cca6b3f7b351376fac859891ff2677',
  'vendor/noble/hashes/legacy.js': '303799294506ec6f53cd919026e5fa13f446901dd8eeba59b4d509dca8819ab8',
  'vendor/noble/hashes/sha2.js': 'a0df19d70adb6890d684cba6d7f64bca932502301b52fdc531b87d0aae0bef6e',
  'vendor/noble/hashes/sha3.js': 'ec35892cbe36e7647db35bd046565058255d8f762d21cc6be3a6b79ef47c3bed',
  'vendor/noble/hashes/utils.js': '1ba3b1fe434318418c256236798e5afff5b4cc41773d3e3d320e4e7484beb6cb',
  'vendor/noble/post-quantum/_crystals.js': 'fd883f4527e2aee98912b880dfae5d38df67e40383b733dfe46b0988c7ed29f4',
  'vendor/noble/post-quantum/ml-dsa.js': '7c8d7268b9fa4cdce27631080e73bd7872a8aecc74f28c0c7ae5ffcebb19f584',
  'vendor/noble/post-quantum/utils.js': '6c0b7e41ec22c8ab56c41d0e7656244d1bb78f846e6144009a3aded61ec04de0',
};
const DEP_SET = 'ee73dbf0cab09e92e1e4fa071dbc2632245b03052fccd8c00b7bfce8aaefc217';

// The verification set: every file whose bytes decide what "GREEN" means here. DEPS.tsv pins all of
// them except itself, and the core: line of the anchor pins DEPS.tsv, so no file in the set can be
// changed without either the table or the anchor saying so. Paths are the ones DEPS.tsv uses:
// relative to verify-offline/, with the tree's own copy of a pinned dependency under tree/.
const SET_PATHS = [
  'tahsin-verify.mjs', 'tahsin-verify.py', 'README.md',
  ...Object.keys(DEPS).map(p => 'tree/' + p),
];
const SELF_PATHS = ['tahsin-verify.mjs', 'tahsin-verify.py'];

// Files a release carries that are not in the signed set and are expected to be there: the proof
// files themselves and the verifier. Anything else the tree holds must be listed in the manifest.
const ALLOWED = new Set([
  'proof/manifest.json', 'proof/signature.json', 'proof/public-key.json', 'proof/log.jsonl',
  'proof/message.txt', 'proof/signature.b64', 'proof/public-key.pem',
  'verify-offline/tahsin-verify.mjs', 'verify-offline/tahsin-verify.py', 'verify-offline/DEPS.tsv',
  'verify-offline/README.md', 'verify-offline/anchor-example.txt',
  // The worked examples, named one by one. A directory prefix here let any new file under
  // proof/examples/ pass as expected, which is a hole a release must not have: a file that is not in
  // the manifest is a file nobody signed.
  'proof/examples/commitment-pub.pem', 'proof/examples/commitment-statement.json',
  'proof/examples/commitment.json', 'proof/examples/commitment.sig.der',
  'proof/examples/disclosure.json',
]);
const ANCHOR_FIELDS = ['format', 'version', 'release', 'root', 'commit', 'seq', 'entry', 'key', 'min',
  'core', 'page', 'from-repo', 'from-site', 'revoked', 'epoch', 'accepted'];

const sha256 = b => createHash('sha256').update(b).digest('hex');
const canonical = o => JSON.stringify(o);
const ZERO = '0'.repeat(64);
const HEX64 = /^[0-9a-f]{64}$/;

// ---- report -------------------------------------------------------------------------------
const checks = [];
let id = null;   // declared before any print(): a refusal before the fingerprint exists must still print
let verdict = 'GREEN';
const fail = (level, name, why) => {
  checks.push({ name, ok: false, level, why });
  if (level === 'REFUSED') verdict = 'REFUSED';
  else if (level === 'UNTRUSTED' && verdict !== 'REFUSED') verdict = 'UNTRUSTED';
};
const pass = (name, detail = '') => checks.push({ name, ok: true, level: 'OK', detail });
const note = (name, detail) => checks.push({ name, ok: null, level: 'NOT-TESTED', detail });
const exitCode = () => verdict === 'GREEN' ? 0 : verdict === 'UNTRUSTED' ? 2 : 3;

// A failure raised instead of returned, for the paths that must stop the run (an anchor that cannot
// be read is not a verdict about the release, so it exits 2 without pretending to check anything).
class AnchorError extends Error {}
class UsageError extends Error {}

// ---- 0. the verifier's own dependencies ---------------------------------------------------
function checkDeps(tree) {
  const rows = Object.keys(DEPS).sort().map(p => {
    const abs = join(tree, p);
    if (!existsSync(abs)) return fail('REFUSED', 'dependency ' + p, 'missing from the tree'), null;
    let h;
    try { h = sha256(readFileSync(abs)); }
    catch (e) { return fail('REFUSED', 'dependency ' + p, 'cannot be read: ' + e.message), null; }
    if (h !== DEPS[p]) return fail('REFUSED', 'dependency ' + p, `is ${h}, pinned ${DEPS[p]}`), null;
    return p + ' ' + h;
  }).filter(Boolean);
  const set = sha256(Buffer.from(rows.join('\n'), 'utf8'));
  if (rows.length !== Object.keys(DEPS).length) return { set, rows };
  if (set !== DEP_SET) fail('REFUSED', 'dependency set', `aggregate is ${set}, pinned ${DEP_SET}`);
  else pass('dependency set', rows.length + ' files, aggregate ' + set);
  return { set, rows };
}

// ---- 0b. the verification set: the files that decide what GREEN means ---------------------
// DEPS.tsv is the published table of the whole set: this verifier, the second implementation, the
// README, the anchor example, and every pinned dependency. Two things are checked and they are not
// the same thing: that each file in the tree is the file the table names, and that the copy of this
// verifier in the tree is the copy that is running. Without the second check a tree whose shipped
// verifier was edited still verified GREEN, because the only file that could have noticed was the
// edited one. Nothing here reads a hash of this file from the tree as evidence about itself: the
// table is a separate artefact, and the anchor's core: line pins the table.
function rowPath(tree, p) {
  return p.startsWith('tree/') ? join(tree, p.slice('tree/'.length)) : join(tree, 'verify-offline', p);
}
function checkSet(tree) {
  const table = join(tree, 'verify-offline', 'DEPS.tsv');
  if (!existsSync(table)) {
    return fail('REFUSED', 'verification set', 'verify-offline/DEPS.tsv is missing: nothing in this tree pins the files that check it'), null;
  }
  const lines = readFileSync(table, 'utf8').split('\n').filter(l => l.trim() && !l.startsWith('#'));
  if (lines[0] !== 'path\tbytes\tsha256') {
    return fail('REFUSED', 'verification set', 'DEPS.tsv does not start with its path/bytes/sha256 header'), null;
  }
  const rows = new Map();
  for (const line of lines.slice(1)) {
    const parts = line.split('\t');
    if (parts.length !== 3 || !HEX64.test(parts[2]) || !/^\d+$/.test(parts[1])) {
      return fail('REFUSED', 'verification set', 'DEPS.tsv has a row that is not path, bytes, sha256: ' + JSON.stringify(line.slice(0, 60))), null;
    }
    if (rows.has(parts[0])) return fail('REFUSED', 'verification set', 'DEPS.tsv lists ' + parts[0] + ' twice'), null;
    rows.set(parts[0], { bytes: Number(parts[1]), sha256: parts[2] });
  }
  const listed = [...rows.keys()].sort();
  const expected = [...SET_PATHS].sort();
  const missing = expected.filter(p => !rows.has(p));
  const extra = listed.filter(p => !expected.includes(p));
  if (missing.length || extra.length) {
    return fail('REFUSED', 'verification set', 'DEPS.tsv does not list exactly the set: '
      + (missing.length ? 'missing ' + missing.slice(0, 3).join(', ') : '')
      + (missing.length && extra.length ? '; ' : '')
      + (extra.length ? 'unexpected ' + extra.slice(0, 3).join(', ') : '')), null;
  }
  let bad = 0;
  for (const p of expected) {
    const abs = rowPath(tree, p);
    if (!existsSync(abs)) { fail('REFUSED', 'verification set', p + ' is missing from the tree'); bad++; continue; }
    let buf;
    try { buf = readFileSync(abs); } catch (e) { fail('REFUSED', 'verification set', p + ' cannot be read: ' + e.message); bad++; continue; }
    const h = sha256(buf);
    const pin = rows.get(p);
    // Size and hash are compared separately and named separately: a row whose byte count is stale
    // is a different fault from a file whose bytes changed, and one message for both sends a reader
    // to look for a changed file that is not there.
    if (buf.length !== pin.bytes) {
      fail('REFUSED', 'verification set', p + ' is ' + buf.length + ' bytes, DEPS.tsv pins ' + pin.bytes + ' bytes: the size does not match'
        + (h === pin.sha256
          ? ' (its hash is still ' + h + ', so the byte count in DEPS.tsv is what is wrong)'
          : '; its hash is ' + h + ' and DEPS.tsv pins ' + pin.sha256 + ', so the hash differs too'));
      bad++;
    } else if (h !== pin.sha256) {
      fail('REFUSED', 'verification set', p + ' hashes to ' + h + ', DEPS.tsv pins ' + pin.sha256 + ': the size matches at ' + pin.bytes + ' bytes, the hash does not');
      bad++;
    }
  }
  if (bad) return null;
  // The running verifier and the tree's copy have to be the same bytes. This is the check that a
  // reader who edits their own copy cannot satisfy by editing the table with it: the table can be
  // rewritten, but the rewritten verifier is not the one running.
  const self = sha256(readFileSync(fileURLToPath(import.meta.url)));
  if (self !== rows.get('tahsin-verify.mjs').sha256) {
    return fail('REFUSED', 'verifier copy', 'the copy in the tree is not the copy running: tree ' + rows.get('tahsin-verify.mjs').sha256 + ', running ' + self), null;
  }
  pass('verification set', expected.length + ' files match DEPS.tsv, and the copy in the tree is this verifier');
  const coreRows = ['DEPS.tsv ' + sha256(readFileSync(table))];
  for (const p of expected) coreRows.push(p + ' ' + rows.get(p).sha256);
  return { core: sha256(Buffer.from(coreRows.sort().join('\n'), 'utf8')), self, rows };
}

// ---- 1. manifest: shape, root, file bytes, and nothing else in the tree -------------------
// Every field the rest of the run depends on is checked before it is used, so a malformed manifest
// produces one FAIL line instead of a TypeError.
function manifestShapeProblem(m) {
  if (!m || typeof m !== 'object' || Array.isArray(m)) return 'the manifest is not a JSON object';
  if (!['tahsin-proof-1', 'tahsin-proof-2', 'tahsin-proof-3'].includes(m.schema)) return 'unknown schema ' + JSON.stringify(m.schema);
  if (m.algorithm !== 'ML-DSA-65') return 'algorithm is ' + JSON.stringify(m.algorithm);
  if (!Array.isArray(m.files)) return 'files is not a list';
  if (m.count !== m.files.length) return `count says ${m.count}, the list holds ${m.files.length}`;
  for (let i = 0; i < m.files.length; i++) {
    const f = m.files[i];
    if (!f || typeof f !== 'object' || Array.isArray(f)) return `entry ${i} is not an object`;
    if (typeof f.path !== 'string' || !f.path) return `entry ${i} has no path`;
    if (typeof f.sha256 !== 'string' || !HEX64.test(f.sha256)) return `entry ${f.path} has no SHA-256`;
    if (!Number.isInteger(f.bytes) || f.bytes < 0) return `entry ${f.path} has no byte count`;
  }
  return null;
}
function checkManifest(tree) {
  const p = join(tree, 'proof', 'manifest.json');
  if (!existsSync(p)) return fail('REFUSED', 'manifest', 'proof/manifest.json is missing'), null;
  let m;
  try { m = JSON.parse(readFileSync(p, 'utf8')); }
  catch (e) { return fail('REFUSED', 'manifest', 'proof/manifest.json cannot be read as JSON: ' + e.message), null; }
  const problem = manifestShapeProblem(m);
  if (problem) return fail('REFUSED', 'manifest', problem), null;
  const recomputed = sha256(Buffer.from(canonical(
    m.files.map(f => ({ path: f.path, sha256: f.sha256, bytes: f.bytes }))
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))), 'utf8'));
  if (recomputed !== m.root) fail('REFUSED', 'manifest root', `the list hashes to ${recomputed}, the manifest claims ${m.root}`);
  else pass('manifest root', recomputed);
  // A manifest entry must stay inside the release root. Anything that resolves outside it is refused
  // before a byte of it is hashed: a signed list is not permission to read the rest of the disk.
  const rootReal = realpathSync(tree);
  const inside = abs => { const r = realpathSync(abs); return r === rootReal || r.startsWith(rootReal + sep); };
  let escaped = null;
  for (const f of m.files) {
    const r = resolve(tree, String(f.path));
    if (r !== rootReal && !r.startsWith(rootReal + sep)) { escaped = String(f.path); break; }
    if (existsSync(r)) { try { if (!inside(r)) { escaped = String(f.path); break; } } catch (e) { /* a broken link is reported as a missing file below */ } }
  }
  if (escaped !== null) fail('REFUSED', 'manifest path escape', `an entry resolves outside the release root: ${escaped}`);
  let bad = 0, missing = 0;
  for (const f of m.files) {
    const abs = join(tree, f.path);
    if (!existsSync(abs)) { missing++; continue; }
    let buf;
    try { buf = readFileSync(abs); } catch (e) { missing++; continue; }
    if (sha256(buf) !== f.sha256 || buf.length !== f.bytes) { bad++; if (bad <= 3) fail('REFUSED', 'file ' + f.path, 'bytes do not match the manifest'); }
  }
  if (!missing && !bad) pass('manifest files', m.count + ' files re-hashed');
  else fail('REFUSED', 'manifest files', `${bad} mismatched, ${missing} missing of ${m.count}`);
  return m;
}

// ---- 1b. the release manifest: the tree's own declaration of what a release contains ---------
// RELEASE-MANIFEST.json is generated before signing and is inside the signed set, so the signature
// covers its bytes. That is not enough on its own: a manifest can be signed while listing hashes that
// no longer describe the tree, and then the signature would vouch for a contradiction. This checks the
// contents against the same tree the signature covers, and refuses a manifest whose scope disagrees
// with the signed list — a file cannot be declared outside the signed set and be inside it.
function checkReleaseManifest(tree, m) {
  const p = join(tree, 'RELEASE-MANIFEST.json');
  if (!new Set(m.files.map(f => f.path)).has('RELEASE-MANIFEST.json')) {
    // Releases before v1.29.33 did not carry one, and their signature still covers every file they
    // published. Refusing here would make a shipped verifier retroactively invalidate every earlier
    // release, so a signed set without it is a note about what was not checked. A manifest that sits
    // in the tree unsigned is refused by the unrecorded-files check below, which names the file.
    return note('release manifest', 'not carried by this release: the signed manifest lists no RELEASE-MANIFEST.json, so it predates that file'), null;
  }
  if (!existsSync(p)) {
    return fail('REFUSED', 'release manifest', 'RELEASE-MANIFEST.json is missing: the release does not declare what it contains'), null;
  }
  let rm;
  try { rm = JSON.parse(readFileSync(p, 'utf8')); }
  catch (e) { return fail('REFUSED', 'release manifest', 'RELEASE-MANIFEST.json cannot be read as JSON: ' + e.message), null; }
  if (!rm || typeof rm !== 'object' || Array.isArray(rm)) return fail('REFUSED', 'release manifest', 'it is not a JSON object'), null;
  if (rm.schema !== 'tahsin-release-manifest-1') return fail('REFUSED', 'release manifest', 'unknown schema ' + JSON.stringify(rm.schema)), null;
  if (rm.release !== m.release) fail('REFUSED', 'release manifest', `it names ${rm.release}, the signed manifest names ${m.release}`);
  if (!Array.isArray(rm.files)) return fail('REFUSED', 'release manifest', 'files is not a list'), null;
  const listed = new Map();
  for (const f of rm.files) {
    if (!f || typeof f !== 'object' || typeof f.path !== 'string' || !f.path || !HEX64.test(String(f.sha256)) || !Number.isInteger(f.bytes)) {
      return fail('REFUSED', 'release manifest', 'an entry is not path, sha256, bytes: ' + JSON.stringify(f).slice(0, 80)), null;
    }
    listed.set(f.path, f);
  }
  if (listed.size !== rm.files.length) fail('REFUSED', 'release manifest', 'it lists the same path twice');
  if (rm.count !== rm.files.length) fail('REFUSED', 'release manifest', `count says ${rm.count}, the list holds ${rm.files.length}`);
  const recomputed = sha256(Buffer.from(canonical(
    [...listed.values()].map(f => ({ path: f.path, sha256: f.sha256, bytes: f.bytes }))
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))), 'utf8'));
  if (recomputed !== rm.root) fail('REFUSED', 'release manifest root', `the list hashes to ${recomputed}, the file claims ${rm.root}`);
  else pass('release manifest root', recomputed);
  // The set it declares is the signed set minus the two files that cannot list themselves.
  const self = new Set(['RELEASE-MANIFEST.json', 'SHA256SUMS.txt']);
  const signed = new Set(m.files.map(f => f.path));
  const expect = [...signed].filter(x => !self.has(x)).sort();
  const missing = expect.filter(x => !listed.has(x));
  const extra = [...listed.keys()].filter(x => !signed.has(x));
  if (missing.length || extra.length) {
    fail('REFUSED', 'release manifest set',
      `it does not list exactly the signed set: ${missing.length} missing (${missing.slice(0, 3).join(', ') || 'none'}), ${extra.length} not in the signed set (${extra.slice(0, 3).join(', ') || 'none'})`);
  } else pass('release manifest set', listed.size + ' files, the signed set less itself and SHA256SUMS.txt');
  let bad = 0;
  for (const [rel, f] of listed) {
    const abs = join(tree, rel);
    if (!existsSync(abs)) { bad++; if (bad <= 3) fail('REFUSED', 'release manifest ' + rel, 'listed here and missing from the tree'); continue; }
    let buf;
    try { buf = readFileSync(abs); } catch (e) { bad++; if (bad <= 3) fail('REFUSED', 'release manifest ' + rel, 'cannot be read: ' + e.message); continue; }
    if (sha256(buf) !== f.sha256 || buf.length !== f.bytes) { bad++; if (bad <= 3) fail('REFUSED', 'release manifest ' + rel, 'does not match the bytes in the tree'); }
  }
  if (!bad) pass('release manifest files', listed.size + ' files agree with the tree');
  else fail('REFUSED', 'release manifest files', `${bad} of ${listed.size} disagree with the tree`);
  for (const e of (Array.isArray(rm.not_signed) ? rm.not_signed : [])) {
    if (e && typeof e.path === 'string' && signed.has(e.path)) {
      fail('REFUSED', 'release manifest scope', `${e.path} is declared not signed and is inside the signed set`);
    }
  }
  return rm;
}

// A file the release carries but the manifest does not list is a refusal: a signed list that leaves
// files out says nothing about them, so a reader cannot tell an added page from a published one.
function checkExtra(tree, m, opt) {
  if (opt.allowExtra) return note('unrecorded files', 'not checked: --allow-extra (a source checkout, not a release)');
  const listed = new Set(m.files.map(f => f.path));
  const extra = [];
  const walk = dir => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const abs = join(dir, e.name), rel = relative(tree, abs).split(sep).join('/');
      if (rel === '.git' || rel.startsWith('.git/')) continue;
      if (e.isDirectory()) { walk(abs); continue; }
      if (ALLOWED.has(rel)) continue;
      if (!listed.has(rel)) extra.push(rel);
    }
  };
  try { walk(tree); }
  catch (e) { return fail('REFUSED', 'unrecorded files', 'the tree cannot be listed: ' + e.message); }
  if (!extra.length) pass('unrecorded files', 'none: every file in the tree is in the manifest or is part of the proof');
  else fail('REFUSED', 'unrecorded files', `${extra.length} file(s) the manifest does not list: ${extra.slice(0, 3).join(', ')}${extra.length > 3 ? ', …' : ''}`);
}

// ---- 2. signature over release|root|head with the published key ---------------------------
async function checkSignature(tree, m, ml) {
  let sig, keyJson;
  try { sig = JSON.parse(readFileSync(join(tree, 'proof', 'signature.json'), 'utf8')); }
  catch (e) { return fail('REFUSED', 'signature file', 'proof/signature.json cannot be read as JSON: ' + e.message), null; }
  try { keyJson = JSON.parse(readFileSync(join(tree, 'proof', 'public-key.json'), 'utf8')); }
  catch (e) { return fail('REFUSED', 'public key file', 'proof/public-key.json cannot be read as JSON: ' + e.message), null; }
  if (!sig || typeof sig !== 'object') return fail('REFUSED', 'signature file', 'proof/signature.json is not a JSON object'), null;
  const pub = Buffer.from(keyJson.publicKey ?? keyJson.public_key ?? keyJson.key ?? '', 'base64');
  if (!pub.length) return fail('REFUSED', 'public key', 'no key material in proof/public-key.json'), null;
  const keyId = sha256(pub);
  if (keyId !== sig.key_id) fail('REFUSED', 'key id', `the key hashes to ${keyId}, the signature names ${sig.key_id}`);
  else pass('key id', keyId);
  if (sig.release !== m.release || sig.root !== m.root)
    fail('REFUSED', 'signature target', `signature is over ${sig.release}/${sig.root}, manifest is ${m.release}/${m.root}`);
  const domain = sig.schema === 'tahsin-proof-2' ? 'tahsin-proof-2' : sig.schema === 'tahsin-proof-3' ? 'tahsin-proof-3' : null;
  if (!domain) fail('REFUSED', 'signature schema', 'unknown schema ' + JSON.stringify(sig.schema));
  if (sig.schema === 'tahsin-proof-2' && !HEX64.test(sig.head || ''))
    fail('REFUSED', 'signature head', 'a v2 signature must sign a log head');
  if (!domain || typeof sig.signature !== 'string') return { sig, pub, keyId };
  const msg = Buffer.from(domain === 'tahsin-proof-2'
    ? `${domain}|${sig.release}|${sig.root}|${sig.head}`
    : `${domain}|${sig.release}|${sig.root}`, 'utf8');
  let ok = false;
  try { ok = ml.ml_dsa65.verify(Buffer.from(sig.signature, 'base64'), msg, pub); }
  catch (e) { fail('REFUSED', 'ML-DSA-65 signature', 'could not be checked: ' + e.message); }
  if (ok) pass('ML-DSA-65 signature', 'over ' + msg.toString('utf8').slice(0, 96) + '…');
  else if (!checks.some(c => c.name === 'ML-DSA-65 signature')) fail('REFUSED', 'ML-DSA-65 signature', 'does not verify against the published key');
  return { sig, pub, keyId };
}

// ---- 3. log: chain, entry hashes, and the entry the signature commits to ------------------
function checkLog(tree, m, s) {
  const p = join(tree, 'proof', 'log.jsonl');
  if (!existsSync(p)) return fail('REFUSED', 'log', 'proof/log.jsonl is missing'), [];
  let entries = [];
  const raw = readFileSync(p, 'utf8').split('\n').filter(l => l.trim());
  for (let i = 0; i < raw.length; i++) {
    try { entries.push(JSON.parse(raw[i])); }
    catch (e) { return fail('REFUSED', 'log line ' + (i + 1), 'cannot be read as JSON: ' + e.message), []; }
  }
  if (!entries.length) return fail('REFUSED', 'log', 'is empty'), [];
  let prev = ZERO, bad = 0;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i];
    const h = sha256(Buffer.from(canonical({
      seq: e.seq, at: e.at, release: e.release, root: e.root,
      manifest_sha256: e.manifest_sha256, signature_sha256: e.signature_sha256, prev: e.prev }), 'utf8'));
    if (e.seq !== i + 1 || e.prev !== prev || h !== e.entry) { bad++; if (bad <= 3) fail('REFUSED', 'log entry ' + e.seq, 'does not chain or does not hash to its own entry value'); }
    prev = e.entry;
  }
  if (!bad) pass('log chain', entries.length + ' entries, head ' + prev);
  const last = entries[entries.length - 1];
  let manifestSha, sigSha;
  const sigBytes = Buffer.from(String(s.sig.signature || ''), 'base64');
  try { manifestSha = sha256(readFileSync(join(tree, 'proof', 'manifest.json'))); sigSha = sha256(sigBytes); }
  catch (e) { return fail('REFUSED', 'signed entry', 'the manifest or signature cannot be read: ' + e.message), entries; }
  const tail = last.root === m.root && last.release === m.release && last.manifest_sha256 === manifestSha
    && last.signature_sha256 === sigSha && (s.sig.schema !== 'tahsin-proof-2' || s.sig.head === last.prev);
  // A v2 signature commits to the log head as it stood before this release's entry; the entry itself
  // carries that head in `prev`, so the signature binds the new entry through the chain.
  if (tail) pass('signed entry', `seq ${last.seq} ${last.release} matches manifest and signature, head ${s.sig.head ? s.sig.head.slice(0, 12) + '…' : ''} is its prev`);
  else fail('REFUSED', 'signed entry', 'the last log entry does not describe this manifest and signature');
  return entries;
}

// ---- 4. the anchor, and the nine acceptance rules ----------------------------------------
// The anchor is one `field: value` per line and its own last line is `payload:`, the SHA-256 of the
// bytes above it. Fields may come in any order; a field this format does not define is refused
// rather than ignored, because a typo would otherwise silently drop a rule.
function parseAnchor(file) {
  if (!existsSync(file)) throw new AnchorError('the anchor file does not exist: ' + file);
  let raw;
  try { raw = readFileSync(file, 'utf8'); } catch (e) { throw new AnchorError('the anchor cannot be read: ' + e.message); }
  const lines = raw.split('\n').filter(l => l.trim() !== '');
  if (!lines.length) throw new AnchorError('the anchor is empty');
  const last = lines[lines.length - 1];
  if (!last.startsWith('payload:')) throw new AnchorError('the last line of the anchor must be its payload: line; it is ' + JSON.stringify(last.slice(0, 40)));
  const body = lines.slice(0, -1), fields = {};
  for (const l of body) {
    const i = l.indexOf(':');
    if (i <= 0) throw new AnchorError('the anchor has a line that is not "field: value": ' + JSON.stringify(l.slice(0, 40)));
    const k = l.slice(0, i).trim();
    const name = k === 'repo' ? 'from-repo' : k === 'site' ? 'from-site' : k;
    if (!ANCHOR_FIELDS.includes(name)) throw new AnchorError('the anchor names a field this format does not have: ' + JSON.stringify(k));
    if (Object.prototype.hasOwnProperty.call(fields, name)) throw new AnchorError('the anchor repeats the field ' + name);
    fields[name] = l.slice(i + 1).trim();
  }
  const payload = body.join('\n') + '\n';
  const h = sha256(Buffer.from(payload, 'utf8'));
  const stated = last.slice('payload:'.length).trim();
  if (h !== stated) throw new AnchorError(`the anchor payload hashes to ${h}, the anchor states ${stated || '(nothing)'}`);
  if (fields.format !== 'tahsin-anchor-1') throw new AnchorError('unknown anchor format ' + JSON.stringify(fields.format || ''));
  for (const need of ['core', 'key', 'seq', 'entry', 'min']) {
    if (!fields[need]) throw new AnchorError('the anchor does not pin ' + need);
  }
  if (!/^\d+$/.test(fields.seq)) throw new AnchorError('the anchor seq is not a number: ' + JSON.stringify(fields.seq));
  return { fields, payloadHash: h };
}
function checkAnchor(file, m, s, entries, opt) {
  const a = parseAnchor(file);
  if (a.fields.core !== opt.core) throw new AnchorError(`the anchor pins verifier set ${a.fields.core}, this one is ${opt.core}`);
  pass('anchor core', 'pins this verifier set');
  pass('anchor payload', a.payloadHash);
  // The verify page is outside the manifest by construction. When the anchor pins it, check it here:
  // the release archive has no verify.html, so a tree without the page is a note, not a failure.
  const anchoredPage = join(opt.tree || '', 'verify.html');
  if (a.fields.page) {
    if (existsSync(anchoredPage)) {
      const got = sha256(readFileSync(anchoredPage));
      if (got !== a.fields.page) return fail('REFUSED', 'verify page', `the anchor pins ${a.fields.page}, this tree carries ${got}`);
      pass('verify page', 'the anchor pins these bytes');
    } else note('verify page', 'the tree carries no verify.html: the release archive does not include it, because the page prints the manifest');
  } else note('verify page', 'the anchor does not pin verify.html');
  // The anchor names the key. A signature that verifies under any other key is not this release.
  if (a.fields.key !== s.keyId) throw new AnchorError(`the anchor names key ${a.fields.key}, the release is signed by ${s.keyId}`);
  pass('anchor key', s.keyId);

  if (opt.repo && a.fields['from-repo'] !== opt.repo) return fail('REFUSED', 'rule 1 repo', `anchor says ${a.fields['from-repo']}, the bytes came from ${opt.repo}`);
  if (opt.site && a.fields['from-site'] !== opt.site) return fail('REFUSED', 'rule 1 site', `anchor says ${a.fields['from-site']}, the bytes came from ${opt.site}`);
  if (!opt.repo || !opt.site) note('rule 1 repo/site', 'no --from-repo/--from-site given: the origin of the bytes is not verified');
  else pass('rule 1 repo/site', 'both match the anchor');

  const revoked = (a.fields.revoked || '').split(',').map(x => x.trim()).filter(Boolean);
  const epoch = Date.parse(a.fields.epoch || '');
  const signedAt = Date.parse(s.sig.signed_at || m.built_at);
  if (revoked.includes(s.keyId) && !(Number.isFinite(epoch) && signedAt < epoch))
    return fail('REFUSED', 'rule 2 revocation', 'the signing key is revoked and this release does not predate the epoch');
  pass('rule 2 revocation', revoked.length ? 'key not revoked, or predates epoch' : 'no keys revoked');

  const rank = { 'tahsin-proof-1': 1, 'tahsin-proof-2': 2, 'tahsin-proof-3': 3 };
  if (!(rank[s.sig.schema] >= rank[a.fields.min])) return fail('REFUSED', 'rule 3 schema floor', `release schema ${s.sig.schema} is below min ${a.fields.min}`);
  pass('rule 3 schema floor', `${s.sig.schema} >= ${a.fields.min}`);

  // The anchor carries no `at:` line: the time it pins is the `at` of the entry it names at `seq`.
  const seq = Number(a.fields.seq);
  const anchored = entries[seq - 1];
  const last = entries[entries.length - 1];
  const anchorAt = anchored ? Date.parse(anchored.at) : NaN;
  if (Number.isFinite(anchorAt) && Date.parse(last.at) < anchorAt)
    return fail('REFUSED', 'rule 4 backdating', `the release entry is at ${last.at}, earlier than the anchored entry at ${anchored.at}`);
  pass('rule 4 backdating', `release at ${last.at}, anchored entry at ${anchored ? anchored.at : 'none'}`);

  if (!opt.otsTime) note('rule 5 built_at <= ots_time', 'no --ots-time supplied: no timestamp evidence was evaluated');
  else if (Date.parse(m.built_at) > Date.parse(opt.otsTime))
    return fail('REFUSED', 'rule 5 impossible time', `built_at ${m.built_at} is later than the timestamp ${opt.otsTime}`);
  else pass('rule 5 impossible time', `${m.built_at} <= ${opt.otsTime} (ots_time asserted by the caller, not verified offline)`);

  if (!anchored || anchored.entry !== a.fields.entry)
    return fail('REFUSED', 'rule 6 fork', `the anchor names entry ${a.fields.entry} at seq ${seq}, the log has ${anchored ? anchored.entry : 'nothing there'}`);
  pass('rule 6 fork', `anchored entry found at seq ${seq}`);

  if (last.seq < seq) return fail('REFUSED', 'rule 7 rollback', `the release is at seq ${last.seq}, below the anchor's ${seq}`);
  pass('rule 7 rollback', `seq ${last.seq} >= ${seq}`);

  if (last.seq > seq) {
    const acceptedAt = Date.parse(a.fields.accepted || '');
    const okNewer = Number.isFinite(acceptedAt) && a.fields.release === m.release && a.fields.root === m.root;
    if (!okNewer) return fail('UNTRUSTED', 'rule 8 acceptance', `the release is at seq ${last.seq}, above the anchor's ${seq}, and the anchor does not accept it`);
    pass('rule 8 acceptance', `seq ${last.seq} accepted by the anchor at ${a.fields.accepted}`);
  } else pass('rule 8 acceptance', 'the release is the anchored one');
  note('rule 9 tag signature', 'not evaluated: no offline tag key exists yet, and this verifier does not call gpg');
}

// ---- 5. --make-anchor: write the anchor a reader keeps -------------------------------------
function makeAnchor(tree, opt) {
  const read = (rel) => JSON.parse(readFileSync(join(tree, rel), 'utf8'));
  let m, sig, key, log;
  try {
    m = read('proof/manifest.json'); sig = read('proof/signature.json'); key = read('proof/public-key.json');
    log = readFileSync(join(tree, 'proof', 'log.jsonl'), 'utf8').split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
  } catch (e) { throw new AnchorError('the release cannot be anchored: ' + String(e.message).split('\n')[0]); }
  const last = log[log.length - 1];
  if (!last) throw new AnchorError('the log is empty: there is nothing to anchor');
  const pub = Buffer.from(key.publicKey ?? key.public_key ?? key.key ?? '', 'base64');
  const set = checkSet(tree);
  if (!set) throw new AnchorError('the verifier set in this tree does not match its own DEPS.tsv, so there is no core to anchor');
  const core = set.core;
  const lines = [
    'format: tahsin-anchor-1',
    'version: ' + String(m.release || '').replace(/^v/, ''),
    'release: ' + m.release,
    'root: ' + m.root,
  ];
  if (m.commit) lines.push('commit: ' + m.commit);
  lines.push('seq: ' + last.seq, 'entry: ' + last.entry, 'key: ' + sha256(pub), 'min: ' + (sig.schema || 'tahsin-proof-2'), 'core: ' + core);
  // verify.html prints the manifest, so it cannot be one of the files the manifest lists, and the
  // manifest is what the signature covers. The anchor is the only artefact made after signing that a
  // reader can hold out of band, so the page's bytes are pinned here instead.
  const pagePath = join(opt.tree, 'verify.html');
  if (existsSync(pagePath)) lines.push('page: ' + sha256(readFileSync(pagePath)));
  if (opt.fromRepo) lines.push('from-repo: ' + opt.fromRepo);
  if (opt.fromSite) lines.push('from-site: ' + opt.fromSite);
  const payload = lines.join('\n') + '\n';
  writeFileSync(opt.makeAnchor, payload + 'payload: ' + sha256(Buffer.from(payload, 'utf8')) + '\n');
  console.log('ANCHOR ' + opt.makeAnchor + ' — seq ' + last.seq + ', key ' + sha256(pub).slice(0, 16) + '…, core ' + core.slice(0, 16) + '…');
  console.log('compare its core: and key: lines with the ones you already hold before you trust it');
}

// ---- main ---------------------------------------------------------------------------------
const USAGE = 'usage: tahsin-verify.mjs --tree DIR --anchor FILE [--ots-time ISO] [--from-repo R] [--from-site S] [--allow-extra] [--expect-core HEX] [--cross-check]\n'
  + '       tahsin-verify.mjs --tree DIR --make-anchor FILE [--from-repo R] [--from-site S]';
const VALUE_FLAGS = ['tree', 'anchor', 'make-anchor', 'ots-time', 'from-repo', 'from-site', 'expect-core'];
const BOOL_FLAGS = ['allow-extra', 'cross-check'];
const ALL_FLAGS = [...VALUE_FLAGS, ...BOOL_FLAGS];
const camel = k => k.replace(/-(\w)/g, (_, c) => c.toUpperCase());

// A flag that does nothing is refused rather than ignored: a reader who mistypes or misplaces one
// and still sees a verdict would believe it had taken effect.
function unknownFlag(k) {
  const near = ALL_FLAGS.filter(f => f.startsWith(k) || k.startsWith(f));
  return 'unknown option --' + k
    + (near.length ? ' — did you mean --' + near.join(' or --') + '?' : ' — the options are --' + ALL_FLAGS.join(', --'));
}

// Flags that only have meaning while checking a tree against an anchor. Given with --make-anchor
// they would be silently ignored, so they are named and refused instead.
const CHECK_ONLY = [['otsTime', '--ots-time'], ['allowExtra', '--allow-extra'], ['crossCheck', '--cross-check']];

function parseArgs(argv) {
  const o = {};
  const seen = new Set();
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith('--')) throw new UsageError('unexpected argument ' + JSON.stringify(a) + ': every argument here is an option, so it needs a flag in front of it');
    const k = a.slice(2);
    if (!ALL_FLAGS.includes(k)) throw new UsageError(unknownFlag(k));
    if (seen.has(k)) throw new UsageError('--' + k + ' is given twice: the second one would silently replace the first, so it is refused');
    seen.add(k);
    if (BOOL_FLAGS.includes(k)) { o[camel(k)] = true; continue; }
    if (i + 1 >= argv.length) throw new UsageError('--' + k + ' needs a value and nothing follows it');
    if (argv[i + 1].startsWith('--')) throw new UsageError('--' + k + ' needs a value, but ' + argv[i + 1] + ' is an option: put the value right after --' + k + ', and move ' + argv[i + 1] + ' to where it belongs');
    o[camel(k)] = argv[++i];
  }
  return o;
}

function validateFlags(opt) {
  if (opt.anchor && opt.makeAnchor) {
    throw new UsageError('--anchor and --make-anchor do different jobs and cannot be given together: --anchor checks a tree against an anchor you already hold, --make-anchor writes a new anchor from a tree that has already passed. Give one of them');
  }
  if (opt.makeAnchor) {
    for (const [key, flag] of CHECK_ONLY) {
      if (opt[key]) throw new UsageError(flag + ' only applies while checking a tree, so with --make-anchor it would do nothing: drop it here, and put it on the checking line --tree DIR --anchor FILE ' + flag);
    }
  }
}

function print() {
  if (id) console.log('CORE ' + id.core + '  (compare with the anchor core: line)');
  if (id) console.log('SELF ' + id.self + '  (sha256 of this file)');
  for (const c of checks) console.log(`${c.ok === true ? 'PASS' : c.ok === null ? 'N/A ' : 'FAIL'} [${c.level}] ${c.name}${c.detail ? ' — ' + c.detail : ''}${c.why ? ' — ' + c.why : ''}`);
  console.log('VERDICT ' + verdict);
}

async function main() {
  let opt;
  try { opt = parseArgs(process.argv.slice(2)); validateFlags(opt); }
  catch (e) { if (e instanceof UsageError) { console.error(e.message + '\n' + USAGE); process.exit(1); } throw e; }
  if (!opt.tree) { console.error(USAGE); process.exit(1); }
  if (!existsSync(opt.tree)) { console.error('the tree does not exist: ' + opt.tree); process.exit(1); }
  if (!opt.anchor && !opt.makeAnchor) { console.error(USAGE); process.exit(1); }
  const deps = checkDeps(opt.tree);
  if (verdict === 'REFUSED') { print(); process.exit(exitCode()); }
  const set = checkSet(opt.tree);
  if (set) id = { core: set.core, self: set.self };
  if (verdict === 'REFUSED') { print(); process.exit(exitCode()); }
  // A reader who keeps the expected core somewhere of their own (a CI file, a note from an earlier
  // release, the value printed on /verify) pins it here and any drift in the set becomes UNTRUSTED.
  if (opt.expectCore) {
    if (!HEX64.test(opt.expectCore)) fail('UNTRUSTED', 'expect-core', '--expect-core is not a SHA-256: ' + JSON.stringify(opt.expectCore));
    else if (id.core !== opt.expectCore) fail('UNTRUSTED', 'expect-core', `the verifier set hashes to ${id.core}, you pinned ${opt.expectCore}`);
    else pass('expect-core', id.core);
  }
  if (opt.makeAnchor) {
    try { makeAnchor(opt.tree, opt); }
    catch (e) { if (!(e instanceof AnchorError)) throw e; fail('REFUSED', 'make-anchor', e.message); print(); return exitCode(); }
    return 0;
  }
  const ml = await import(pathToFileURL(join(opt.tree, 'vendor/noble/post-quantum/ml-dsa.js')).href);
  const m = checkManifest(opt.tree);
  if (!m) { print(); return exitCode(); }
  checkReleaseManifest(opt.tree, m);
  checkExtra(opt.tree, m, opt);
  const s = await checkSignature(opt.tree, m, ml);
  if (!s) { print(); return exitCode(); }
  const entries = checkLog(opt.tree, m, s);
  if (entries.length) {
    try { checkAnchor(opt.anchor, m, s, entries, { core: id.core, otsTime: opt.otsTime, repo: opt.fromRepo, site: opt.fromSite, tree: opt.tree }); }
    catch (e) {
      if (!(e instanceof AnchorError)) throw e;
      fail('UNTRUSTED', 'anchor', e.message);
    }
  }
  if (opt.crossCheck) crossCheck(opt);
  print();
  return exitCode();
}

// ---- 6. --cross-check: the same tree through the other implementation ----------------------
// A verifier cannot vouch for itself, and a reader who edits their copy can make it print whatever
// they like. A second implementation written separately (Python 3, its own pinned hashes, its own
// ML-DSA-65 code) reaches its own verdict on the same bytes; if the two verdicts or their failing
// checks differ, this refuses and names both. What it cannot do is catch a reader who takes both
// implementations and the anchor from the same place; the README says so.
function crossCheck(opt) {
  const other = join(dirname(fileURLToPath(import.meta.url)), 'tahsin-verify.py');
  if (!existsSync(other)) {
    return fail('REFUSED', 'cross-check', 'tahsin-verify.py is not next to this verifier, so the second implementation cannot be run');
  }
  const args = [other, '--tree', opt.tree];
  if (opt.anchor) args.push('--anchor', opt.anchor);
  for (const [flag, value] of [['--ots-time', opt.otsTime], ['--from-repo', opt.fromRepo], ['--from-site', opt.fromSite], ['--expect-core', opt.expectCore]]) {
    if (value) args.push(flag, value);
  }
  if (opt.allowExtra) args.push('--allow-extra');
  const r = spawnSync('python3', args, { encoding: 'utf8', timeout: 600000 });
  if (r.error) {
    if (r.error.code === 'ENOENT') return note('cross-check', 'not run: python3 is not on PATH, so the second implementation was not started');
    return fail('REFUSED', 'cross-check', 'the second implementation could not be started: ' + r.error.message);
  }
  const text = (r.stdout || '') + (r.stderr || '');
  const theirVerdict = (text.match(/VERDICT (GREEN|UNTRUSTED|REFUSED)/) || [])[1] || null;
  const theirFails = text.split('\n').filter(l => l.startsWith('FAIL [')).map(l => l.replace(/ — .*$/, '')).sort();
  const myFails = checks.filter(c => c.ok === false).map(c => `FAIL [${c.level}] ${c.name}`).sort();
  if (!theirVerdict) {
    return fail('REFUSED', 'cross-check', 'the second implementation printed no verdict: ' + JSON.stringify((text.split('\n')[0] || '').slice(0, 80)));
  }
  if (theirVerdict !== verdict || theirFails.join('|') !== myFails.join('|')) {
    return fail('REFUSED', 'cross-check', `the two implementations disagree: this one says ${verdict}, tahsin-verify.py says ${theirVerdict}`
      + (theirFails.length ? ' and failed ' + theirFails.slice(0, 3).join(', ') : ''));
  }
  pass('cross-check', 'tahsin-verify.py reached ' + theirVerdict + ' with the same failing checks');
}

process.on('uncaughtException', e => crash(e));
process.on('unhandledRejection', e => crash(e));
function crash(e) {
  // One line and a verdict. A stack frame would name the reader's paths and tell them nothing.
  const why = e && e.message ? String(e.message).split('\n')[0] : String(e);
  console.log('FAIL [REFUSED] unexpected — ' + why);
  console.log('VERDICT REFUSED');
  process.exit(3);
}

main().then(code => process.exit(code)).catch(e => crash(e));
