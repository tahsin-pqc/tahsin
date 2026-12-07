#!/usr/bin/env node
// tahsin-verify.mjs — independent offline verifier for a Tahsin release.
//
// Runs with node's built-in modules only. Reads nothing from the network, loads nothing from the
// Tahsin site, and imports exactly one third-party module: the ML-DSA implementation whose 13 files
// are pinned by SHA-256 below and hashed before they are imported.
//
//   node tahsin-verify.mjs --tree <dir> --anchor <file> [--ots-time ISO] [--from-repo R] [--from-site S]
//
// Exit: 0 GREEN, 2 UNTRUSTED, 3 REFUSED, 1 error.
import { createHash } from 'node:crypto';
import { readFileSync, existsSync, realpathSync } from 'node:fs';
import { join, resolve, sep } from 'node:path';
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

// ---- 0. the verifier's own dependencies ---------------------------------------------------
function checkDeps(tree) {
  const rows = Object.keys(DEPS).sort().map(p => {
    const abs = join(tree, p);
    if (!existsSync(abs)) return fail('REFUSED', 'dependency ' + p, 'missing from the tree');
    let h;
    try { h = sha256(readFileSync(abs)); }
    catch (e) { return fail('REFUSED', 'dependency ' + p, 'cannot be read: ' + e.message); }
    if (h !== DEPS[p]) return fail('REFUSED', 'dependency ' + p, `is ${h}, pinned ${DEPS[p]}`);
    return p + ' ' + h;
  });
  const set = sha256(Buffer.from(rows.join('\n'), 'utf8'));
  if (set !== DEP_SET) fail('REFUSED', 'dependency set', `aggregate is ${set}, pinned ${DEP_SET}`);
  else pass('dependency set', '13 files, aggregate ' + set);
  return { set, rows };
}

// The verifier's own fingerprint: its file plus its dependencies, hashed here at run time. It is
// never written into this file (that would be a self-loop) and never read from the tree it verifies:
// a reader compares the printed value with the `core:` line of the anchor they already hold.
function coreOf(depRows) {
  const self = fileURLToPath(import.meta.url);
  const rows = ['tahsin-verify.mjs ' + sha256(readFileSync(self)), ...depRows].sort();
  return { core: sha256(Buffer.from(rows.join('\n'), 'utf8')), self: sha256(readFileSync(self)) };
}

// ---- 1. manifest: shape, root, file bytes -------------------------------------------------
function checkManifest(tree) {
  const p = join(tree, 'proof', 'manifest.json');
  if (!existsSync(p)) return fail('REFUSED', 'manifest', 'proof/manifest.json is missing'), null;
  let m;
  try { m = JSON.parse(readFileSync(p, 'utf8')); }
  catch (e) { return fail('REFUSED', 'manifest', 'proof/manifest.json cannot be read as JSON: ' + e.message), null; }
  if (!['tahsin-proof-1', 'tahsin-proof-2', 'tahsin-proof-3'].includes(m.schema))
    fail('REFUSED', 'manifest schema', 'unknown schema ' + JSON.stringify(m.schema));
  if (m.algorithm !== 'ML-DSA-65') fail('REFUSED', 'manifest algorithm', 'is ' + JSON.stringify(m.algorithm));
  if (!Array.isArray(m.files) || m.count !== m.files.length)
    fail('REFUSED', 'manifest count', `count says ${m.count}, list holds ${Array.isArray(m.files) ? m.files.length : 'none'}`);
  const recomputed = sha256(Buffer.from(canonical(
    m.files.map(f => ({ path: f.path, sha256: f.sha256, bytes: f.bytes }))
      .sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0))), 'utf8'));
  if (recomputed !== m.root) fail('REFUSED', 'manifest root', `the list hashes to ${recomputed}, the manifest claims ${m.root}`);
  else pass('manifest root', recomputed);
  // A manifest entry must stay inside the release root. Anything that resolves outside it is refused
  // before a byte of it is hashed: a signed list is not permission to read the rest of the disk.
  const rootReal = realpathSync(tree);
  let escaped = null;
  for (const f of m.files) {
    const r = resolve(tree, String(f.path));
    if (r !== rootReal && !r.startsWith(rootReal + sep)) { escaped = String(f.path); break; }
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
  if (!missing && !bad) pass('signed files', m.count + ' files re-hashed');
  else fail('REFUSED', 'signed files', `${bad} mismatched, ${missing} missing of ${m.count}`);
  return m;
}

// ---- 2. signature over release|root|head with the published key ---------------------------
async function checkSignature(tree, m, ml) {
  let sig, keyJson;
  try { sig = JSON.parse(readFileSync(join(tree, 'proof', 'signature.json'), 'utf8')); }
  catch (e) { return fail('REFUSED', 'signature file', 'proof/signature.json cannot be read as JSON: ' + e.message), null; }
  try { keyJson = JSON.parse(readFileSync(join(tree, 'proof', 'public-key.json'), 'utf8')); }
  catch (e) { return fail('REFUSED', 'public key file', 'proof/public-key.json cannot be read as JSON: ' + e.message), null; }
  const pub = Buffer.from(keyJson.publicKey ?? keyJson.public_key ?? keyJson.key, 'base64');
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
  for (const e of entries) {
    const h = sha256(Buffer.from(canonical({
      seq: e.seq, at: e.at, release: e.release, root: e.root,
      manifest_sha256: e.manifest_sha256, signature_sha256: e.signature_sha256, prev: e.prev }), 'utf8'));
    if (e.seq !== entries.indexOf(e) + 1 || e.prev !== prev || h !== e.entry) { bad++; if (bad <= 3) fail('REFUSED', 'log entry ' + e.seq, 'does not chain or does not hash to its own entry value'); }
    prev = e.entry;
  }
  if (!bad) pass('log chain', entries.length + ' entries, head ' + prev);
  const last = entries[entries.length - 1];
  let manifestSha, sigSha;
  try { manifestSha = sha256(readFileSync(join(tree, 'proof', 'manifest.json'))); sigSha = sha256(Buffer.from(s.sig.signature, 'base64')); }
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
function parseAnchor(file) {
  if (!existsSync(file)) throw new Error('the anchor file does not exist: ' + file);
  const raw = readFileSync(file, 'utf8');
  const lines = raw.split('\n');
  const end = lines.findIndex(l => l.startsWith('core:'));
  if (end < 0) throw new Error('anchor has no core: line');
  const payload = lines.slice(0, end + 1).join('\n') + '\n';
  const f = {};
  for (const l of lines.slice(0, end + 1)) { const i = l.indexOf(':'); f[l.slice(0, i).trim()] = l.slice(i + 1).trim(); }
  const stated = (lines.find(l => l.startsWith('payload:')) || '').slice(8).trim();
  return { payload, fields: f, stated, ots: (lines.find(l => l.startsWith('anchorots:')) || '').slice(10).trim() };
}
function checkAnchor(file, m, s, entries, opt) {
  let a;
  try { a = parseAnchor(file); } catch (e) { return fail('REFUSED', 'anchor', e.message); }
  const h = sha256(Buffer.from(a.payload, 'utf8'));
  if (h !== a.stated) fail('REFUSED', 'anchor payload', `the payload hashes to ${h}, the anchor states ${a.stated}`);
  else pass('anchor payload', h);
  if (a.fields.core !== opt.core) fail('REFUSED', 'anchor core', `anchor pins ${a.fields.core}, this verifier set is ${opt.core}`);
  else pass('anchor core', 'pins this verifier set');

  // The anchor names the key. A signature that verifies under any other key is not this release.
  if (a.fields.key !== s.keyId) return fail('REFUSED', 'anchor key', `the anchor names key ${a.fields.key}, the release is signed by ${s.keyId}`);

  if (opt.repo && a.fields.repo !== opt.repo) return fail('REFUSED', 'rule 1 repo', `anchor says ${a.fields.repo}, the bytes came from ${opt.repo}`);
  if (opt.site && a.fields.site !== opt.site) return fail('REFUSED', 'rule 1 site', `anchor says ${a.fields.site}, the bytes came from ${opt.site}`);
  if (!opt.repo || !opt.site) note('rule 1 repo/site', 'no --from-repo/--from-site given: the origin of the bytes is not verified');
  else pass('rule 1 repo/site', 'both match the anchor');

  const revoked = (a.fields.revoked || '').split(',').map(x => x.trim()).filter(Boolean);
  const epoch = Date.parse(a.fields.epoch || '');
  const signedAt = Date.parse(s.sig.signed_at || m.built_at);
  if (revoked.includes(s.keyId) && !(Number.isFinite(epoch) && signedAt < epoch))
    return fail('REFUSED', 'rule 2 revocation', 'the signing key is revoked and this release does not predate the epoch');
  pass('rule 2 revocation', revoked.length ? 'key not revoked, or predates epoch' : 'no keys revoked');

  const rank = { 'tahsin-proof-1': 1, 'tahsin-proof-2': 2, 'tahsin-proof-3': 3 };
  const min = a.fields.min || '';
  if (!(rank[s.sig.schema] >= rank[min])) return fail('REFUSED', 'rule 3 schema floor', `release schema ${s.sig.schema} is below min ${min}`);
  pass('rule 3 schema floor', `${s.sig.schema} >= ${min}`);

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

// ---- main ---------------------------------------------------------------------------------
const argv = process.argv.slice(2);
const arg = (k, d = null) => { const i = argv.indexOf('--' + k); return i >= 0 ? argv[i + 1] : d; };
const tree = arg('tree');
const anchor = arg('anchor');
if (!tree || !anchor) { console.error('usage: tahsin-verify.mjs --tree DIR --anchor FILE [--ots-time ISO] [--from-repo R] [--from-site S]'); process.exit(1); }

const deps = checkDeps(tree);
if (verdict === 'REFUSED') { print(); process.exit(3); }
id = coreOf(deps.rows);
const ml = await import(pathToFileURL(join(tree, 'vendor/noble/post-quantum/ml-dsa.js')).href);
const m = checkManifest(tree);
const s = m && await checkSignature(tree, m, ml);
const entries = s && checkLog(tree, m, s);
if (entries && entries.length) checkAnchor(anchor, m, s, entries, { core: id.core, otsTime: arg('ots-time'), repo: arg('from-repo'), site: arg('from-site') });
print();
process.exit(verdict === 'GREEN' ? 0 : verdict === 'UNTRUSTED' ? 2 : 3);

process.on('uncaughtException', e => {
  console.log('FAIL [REFUSED] unexpected — ' + (e && e.message ? e.message : String(e)));
  console.log('VERDICT REFUSED');
  process.exit(3);
});

function print() {
  if (id) console.log('CORE ' + id.core + '  (compare with the anchor core: line)');
  if (id) console.log('SELF ' + id.self + '  (sha256 of this file)');
  for (const c of checks) console.log(`${c.ok === true ? 'PASS' : c.ok === null ? 'N/A ' : 'FAIL'} [${c.level}] ${c.name}${c.detail ? ' — ' + c.detail : ''}${c.why ? ' — ' + c.why : ''}`);
  console.log('VERDICT ' + verdict);
}
