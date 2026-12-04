// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The worked examples /verify points at, kept honest by a program instead of by memory.
//
// proof/examples/ holds one signed commitment, its canonical signed bytes, its signature as DER, its
// public key as PEM, and one selective-disclosure document. A reviewer reproduces each one with
// openssl and sha256sum alone, so every byte here has to keep matching the recipes printed on the
// page. That is what this script checks:
//
//   node scripts/make-examples.mjs            check the published examples (exit 1 on any mismatch)
//   node scripts/make-examples.mjs --write    regenerate them (new ECDSA key and signature)
//
// Regenerating changes published files, so --write refuses to touch an example that is already in
// SHA256SUMS.txt unless --force is given as well. An ECDSA signature is randomised, so a run of
// --write produces different signature bytes than the last one: the check mode, not byte equality,
// is what keeps the examples true.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const C = require('../commit-core.js');
const root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const dir = path.join(root, 'proof', 'examples');
const write = process.argv.includes('--write');
const force = process.argv.includes('--force');
const subtle = crypto.webcrypto.subtle;

const RECORDS = [
  { asset: 'swift-gw-01.bank.internal', alg: 'RSA-2048', role: 'key exchange', priority: 'P1' },
  { asset: 'iso20022-rtgs-edge.bank.internal', alg: 'RSA-2048', role: 'signature', priority: 'P1' },
  { asset: 'core-ledger-ssh-01.bank.internal', alg: 'SSH-RSA', role: 'authentication', priority: 'P2' },
  { asset: 'treasury-portal.bank.internal', alg: 'ECDHE-P256', role: 'key exchange', priority: 'P3' },
];
const SALTS = [
  '000102030405060708090a0b0c0d0e0f', '101112131415161718191a1b1c1d1e1f',
  '202122232425262728292a2b2c2d2e2f', '303132333435363738393a3b3c3d3e3f',
];
const LABEL = 'worked example, four records, key exchange and signature roles';
const CREATED = '2026-12-03';
const INDEX = 1;

const problems = [];
const check = (ok, what) => { if (!ok) problems.push(what); };

function derInt(b) {
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  let x = b.subarray(i);
  if (x[0] & 0x80) x = Buffer.concat([Buffer.from([0]), x]);
  return Buffer.concat([Buffer.from([0x02, x.length]), x]);
}
function derOf(raw) {
  const body = Buffer.concat([derInt(raw.subarray(0, 32)), derInt(raw.subarray(32))]);
  return Buffer.concat([Buffer.from([0x30, body.length]), body]);
}
function pemOf(spki) {
  return '-----BEGIN PUBLIC KEY-----\n' + spki.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '') + '\n-----END PUBLIC KEY-----\n';
}

async function build() {
  const tree = await C.build(RECORDS, SALTS);
  const stmt = C.statement({ root: tree.root, count: tree.count, fields: ['alg', 'role', 'priority'], aggregates: {}, label: LABEL, created: CREATED });
  const key = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const priv = { privateKey: key.privateKey, jwk: await subtle.exportKey('jwk', key.privateKey) };
  const doc = await C.sign(stmt, priv);
  const body = {};
  for (const k of Object.keys(doc)) if (k !== 'signature') body[k] = doc[k];
  const signed = C.canonical(body);
  const raw = Buffer.from(doc.signature.sig, 'base64');
  const spki = Buffer.from(await subtle.exportKey('spki', key.publicKey));

  const items = tree.items.map(it => ({
    record: it.record, salt: it.salt, leaf: C.hex(it.hash),
    preimage: '00' + it.salt + Buffer.from(C.canonical(it.record), 'utf8').toString('hex'),
  }));
  const nodes = [];
  for (let i = 0; i < items.length; i += 2) {
    const pre = '01' + items[i].leaf + items[i + 1].leaf;
    nodes.push({ name: `node(${i},${i + 1})`, preimage_hex: pre, hash: C.hex(await C.nodeHash(Buffer.from(items[i].leaf, 'hex'), Buffer.from(items[i + 1].leaf, 'hex'))) });
  }
  const disclosure = {
    schema: 'tahsin-disclosure-example/1',
    count: tree.count,
    root: tree.root,
    treeRoot: tree.treeRoot,
    leaf_rule: 'SHA256(0x00 || salt[16] || UTF-8(canonical JSON of record))',
    node_rule: 'SHA256(0x01 || left || right)',
    root_rule: 'SHA256(0x02 || count as 8-byte big-endian || tree hash)',
    leaves: items.map((x, k) => ({ index: k, record: x.record, salt_hex: x.salt, preimage_hex: x.preimage, leaf: x.leaf })),
    nodes,
    root_preimage_hex: '02' + Buffer.from([0, 0, 0, 0, 0, 0, 0, tree.count]).toString('hex') + tree.treeRoot,
    proof: { index: INDEX, path: await C.auditPath(tree, INDEX), root: tree.root },
  };
  return { doc, signed, raw, der: derOf(raw), pem: pemOf(spki), disclosure, tree };
}

async function verify() {
  const read = f => fs.readFileSync(path.join(dir, f));
  const doc = JSON.parse(read('commitment.json').toString('utf8'));
  const statementBytes = read('commitment-statement.json');
  const der = read('commitment.sig.der');
  const pem = read('commitment-pub.pem').toString('utf8');
  const disclosure = JSON.parse(read('disclosure.json').toString('utf8'));

  // 1. The signed bytes are exactly the canonical form of the document without its signature.
  const body = {};
  for (const k of Object.keys(doc)) if (k !== 'signature') body[k] = doc[k];
  check(C.canonical(body) === statementBytes.toString('utf8'), 'commitment-statement.json is not the canonical form of commitment.json minus its signature');

  // 2. The document verifies against the key it carries.
  const v = await C.verifySigned(doc);
  check(v.ok, 'commitment.json does not verify: ' + (v.reason || ''));

  // 3. The DER file is the same signature as the base64 r||s in the document.
  const raw = Buffer.from(doc.signature.sig, 'base64');
  check(raw.length === 64, 'the signature in commitment.json is not 64 bytes of r||s');
  check(der.equals(derOf(raw)), 'commitment.sig.der is not the DER encoding of the signature in commitment.json');

  // 4. The PEM is the public key in the document, and it verifies the statement with node's own
  //    ECDSA (the openssl recipe on the page uses the same file).
  const jwk = doc.signature.public_key;
  const fromJwk = crypto.createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y }, format: 'jwk' });
  check(pemOf(Buffer.from(fromJwk.export({ type: 'spki', format: 'der' }))).trim() === pem.trim(), 'commitment-pub.pem is not the key in commitment.json');
  check(crypto.verify('sha256', statementBytes, fromJwk, der), 'openssl/Node cannot verify commitment.sig.der over commitment-statement.json with commitment-pub.pem');

  // 5. The disclosure document's arithmetic still reproduces its own leaves, nodes, tree hash and root.
  const leafOf = async (record, salt) => C.hex(await C.leafHash(record, salt));
  for (const l of disclosure.leaves) {
    check(l.preimage_hex === '00' + l.salt_hex + Buffer.from(C.canonical(l.record), 'utf8').toString('hex'), `leaf ${l.index}: preimage_hex is not 0x00 || salt || canonical record`);
    check(await leafOf(l.record, l.salt_hex) === l.leaf, `leaf ${l.index}: the preimage does not hash to the recorded leaf`);
  }
  for (const n of disclosure.nodes) {
    const kids = n.preimage_hex.slice(2);
    check(n.preimage_hex === '01' + kids, `${n.name}: preimage is not 0x01 || left || right`);
    check(C.hex(await C.nodeHash(Buffer.from(kids.slice(0, 64), 'hex'), Buffer.from(kids.slice(64), 'hex'))) === n.hash, `${n.name}: the preimage does not hash to the recorded node`);
  }
  const treeRoot = C.hex(await C.nodeHash(Buffer.from(disclosure.nodes[0].hash, 'hex'), Buffer.from(disclosure.nodes[1].hash, 'hex')));
  check(treeRoot === disclosure.treeRoot, 'the two nodes do not hash to treeRoot');
  const rootHex = C.hex(await C.sha256(Buffer.from(disclosure.root_preimage_hex, 'hex')));
  check(rootHex === disclosure.root, 'the root preimage does not hash to root');
  check(disclosure.root_preimage_hex === '02' + Buffer.from([0, 0, 0, 0, 0, 0, 0, disclosure.count]).toString('hex') + disclosure.treeRoot, 'root_preimage_hex is not 0x02 || count || treeRoot');
  const p = await C.verifyProof({ format: C.FORMAT.proof, hash: 'SHA-256', leaf: disclosure.leaf_rule, node: disclosure.node_rule, tree: 'RFC 6962 Merkle tree hash over leaves sorted by leaf hash', root: disclosure.proof.root, count: disclosure.count, index: disclosure.proof.index, disclosed: { record: disclosure.leaves[disclosure.proof.index].record, salt: disclosure.leaves[disclosure.proof.index].salt_hex }, path: disclosure.proof.path }, disclosure.root);
  check(p.ok, 'the disclosure proof path does not verify against root: ' + (p.reason || ''));

  // 6. The published commitment and the disclosure document describe the same tree.
  check(doc.root === disclosure.root && doc.count === disclosure.count, 'commitment.json and disclosure.json disagree about the tree');
}

function published() {
  const p = path.join(root, 'SHA256SUMS.txt');
  if (!fs.existsSync(p)) return [];
  return fs.readFileSync(p, 'utf8').split('\n').filter(l => l.includes('proof/examples/')).map(l => l.trim().split(/\s+/)[1]);
}

if (write) {
  const already = published();
  if (already.length && !force) {
    console.error('proof/examples/ is published (listed in SHA256SUMS.txt):\n  ' + already.join('\n  '));
    console.error('Regenerating rewrites published bytes. Run node hash-assets.js afterwards, and pass --force if that is what you mean.');
    process.exit(1);
  }
  const out = await build();
  fs.writeFileSync(path.join(dir, 'commitment.json'), JSON.stringify(out.doc, null, 2) + '\n');
  fs.writeFileSync(path.join(dir, 'commitment-statement.json'), out.signed);
  fs.writeFileSync(path.join(dir, 'commitment.sig.der'), out.der);
  fs.writeFileSync(path.join(dir, 'commitment-pub.pem'), out.pem);
  fs.writeFileSync(path.join(dir, 'disclosure.json'), JSON.stringify(out.disclosure, null, 2) + '\n');
  console.log('wrote proof/examples/: commitment root ' + out.tree.root + ', treeRoot ' + out.tree.treeRoot + ', path ' + (await C.auditPath(out.tree, INDEX)).join(','));
} else {
  await verify();
  if (problems.length) {
    console.error('proof/examples/ does not match the recipes on /verify:');
    for (const p of problems) console.error('  - ' + p);
    process.exit(1);
  }
  console.log('proof/examples/ verifies: statement, ECDSA signature (DER and PEM), leaves, nodes, tree hash, root, disclosure path');
}
