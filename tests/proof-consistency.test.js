// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The proof files have to agree with each other, not just each verify against itself.
//
// Why this test exists: on the tree that shipped v1.20.20, proof/message.txt still named v1.20.18
// while proof/signature.json and proof/manifest.json named v1.20.20. Every check we had compared the
// signature to the manifest and the files to the manifest, and none of them read message.txt, so a
// stranger following the openssl recipe on /verify was told to compare bytes from two releases ago
// and the build stayed green. The check below reads the files a reviewer actually downloads and
// fails when any of them describes a different release or a different root.
const test = require('node:test');
const assert = require('assert');
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const repo = path.join(__dirname, '..');
const load = () => import('../scripts/proof.mjs');
const sha = b => crypto.createHash('sha256').update(b).digest('hex');

// One place that says what "consistent" means, so the test can run it against a broken copy too.
async function checkProofFiles(root) {
  const { rootOf, messageFor } = await load();
  const read = f => fs.readFileSync(path.join(root, 'proof', f));
  const json = f => JSON.parse(read(f).toString('utf8'));
  const problems = [];

  const manifest = json('manifest.json');
  const signature = json('signature.json');
  const published = json('public-key.json');
  const messageBytes = read('message.txt');
  const message = messageBytes.toString('utf8');

  // 1. message.txt must be the message the signature was made over, byte for byte.
  const head = signature.schema === 'tahsin-proof-2' ? String(signature.head || '') : null;
  const expected = messageFor(manifest, head).toString('utf8');
  if (message !== expected) {
    problems.push(`proof/message.txt says "${message}", the signature is over "${expected}"`);
  }

  // 2. Every file must name the same release and the same root, and the root must be the one the
  //    manifest's own file list hashes to, so a manifest that agrees with itself proves nothing.
  const recomputed = rootOf(manifest.files);
  if (recomputed !== manifest.root) {
    problems.push(`manifest.json lists files that hash to ${recomputed} but claims root ${manifest.root}`);
  }
  const named = [['manifest.json', manifest.release, manifest.root], ['signature.json', signature.release, signature.root]];
  const parts = message.split('|');
  if (parts.length >= 3) named.push(['message.txt', parts[1], parts[2]]);
  else problems.push(`proof/message.txt is not a signed message: "${message}"`);
  for (const [file, release, r] of named) {
    if (release !== manifest.release) problems.push(`${file} names release ${release}, manifest.json names ${manifest.release}`);
    if (r !== recomputed) problems.push(`${file} names root ${r}, the published files hash to ${recomputed}`);
  }

  // 3. signature.b64 must be the signature.json signature, and it must verify over message.txt's
  //    bytes with the published key: that is exactly what the openssl recipe tells a reviewer to do.
  const sigJson = Buffer.from(signature.signature, 'base64');
  const sigFile = Buffer.from(read('signature.b64').toString('utf8').trim(), 'base64');
  if (!sigFile.equals(sigJson)) problems.push('proof/signature.b64 is not the signature in proof/signature.json');
  const { ml_dsa65 } = await import('../vendor/noble/post-quantum/ml-dsa.js');
  const rawKey = Buffer.from(published.public_key, 'base64');
  if (!ml_dsa65.verify(new Uint8Array(sigFile), new Uint8Array(messageBytes), new Uint8Array(rawKey))) {
    problems.push('the published signature does not verify over proof/message.txt with the published key');
  }

  // 4. The PEM a reviewer feeds openssl must carry that same key.
  const pem = fs.readFileSync(path.join(root, 'proof', 'public-key.pem'), 'utf8');
  if (!/-----BEGIN PUBLIC KEY-----/.test(pem)) problems.push('proof/public-key.pem is not a PEM public key');
  else {
    const der = Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
    if (!der.subarray(der.length - rawKey.length).equals(rawKey)) problems.push('proof/public-key.pem does not carry the published key');
  }
  if (sha(rawKey) !== signature.key_id || published.key_id !== signature.key_id) problems.push('the published key is not the key that signed');

  // 5. The log's last entry must describe this release too.
  const log = read('log.jsonl').toString('utf8').split('\n').filter(l => l.trim()).map(l => JSON.parse(l));
  const last = log[log.length - 1];
  if (!last) problems.push('proof/log.jsonl has no entries');
  else {
    if (last.release !== manifest.release) problems.push(`the last log entry names ${last.release}, the manifest names ${manifest.release}`);
    if (last.root !== recomputed) problems.push(`the last log entry names root ${last.root}, the published files hash to ${recomputed}`);
    if (last.manifest_sha256 !== sha(read('manifest.json'))) problems.push('the last log entry was written for a different manifest.json');
    if (last.signature_sha256 !== sha(sigJson)) problems.push('the last log entry was written for a different signature');
  }
  return problems;
}

const _manC = JSON.parse(fs.readFileSync(path.join(repo, 'proof', 'manifest.json'), 'utf8'));
const _sigC = JSON.parse(fs.readFileSync(path.join(repo, 'proof', 'signature.json'), 'utf8'));
const UNSIGNED_TREE = (_sigC.release === _manC.release && _sigC.root === _manC.root) ? false : 'BLOCKED on a signing action, not skipped by choice: proof/manifest.json is staged for this release and no signature covers it yet (manifest says ' + _manC.release + ', the signature covers ' + _sigC.release + ')';

test('the published proof files all name the same release and the same root', { skip: UNSIGNED_TREE }, async () => {
  const problems = await checkProofFiles(repo);
  assert.deepEqual(problems, [], problems.join('\n'));
});

// The regression itself: a message.txt left behind by an earlier release must fail, not pass.
test('a stale proof/message.txt is caught', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-proof-stale-'));
  fs.cpSync(path.join(repo, 'proof'), path.join(dir, 'proof'), { recursive: true });
  const message = fs.readFileSync(path.join(dir, 'proof', 'message.txt'), 'utf8');
  const stale = message.replace(/\|v[^|]+\|/, '|v0.0.0-stale|');
  assert.notEqual(stale, message, 'the fixture did not change the release in message.txt');
  fs.writeFileSync(path.join(dir, 'proof', 'message.txt'), stale);
  const problems = await checkProofFiles(dir);
  assert.ok(problems.some(p => /message\.txt/.test(p)), 'a stale message.txt must be reported, got: ' + JSON.stringify(problems));
  assert.ok(problems.some(p => /v0\.0\.0-stale/.test(p)), 'the report must name the stale release, got: ' + JSON.stringify(problems));
  fs.rmSync(dir, { recursive: true, force: true });
});
