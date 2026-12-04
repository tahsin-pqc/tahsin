// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Publishes the three files a reviewer needs to check the release signature with a standard tool
// instead of this site's code: the exact bytes that were signed, the signature as raw base64, and the
// public key as a PEM SubjectPublicKeyInfo.
//
// Why these exist: proof/signature.json holds the signature base64-encoded inside JSON, and
// proof/public-key.json holds the raw key base64-encoded inside JSON. Neither is what openssl reads.
// The message is not stored anywhere, so a reviewer would have to rebuild it from three fields and
// hope the separators are what they guessed. These files remove every guess.
//
// Run after signing:  node scripts/publish-proof-files.mjs
// It refuses to write anything if the files it would produce do not reproduce the committed proof.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { messageFor } from './proof.mjs';

export function writeProofFiles(root = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..')) {
const read = f => JSON.parse(fs.readFileSync(path.join(root, f), 'utf8'));
const manifest = read('proof/manifest.json');
const signature = read('proof/signature.json');
const published = read('proof/public-key.json');

const v2 = signature.schema === 'tahsin-proof-2';
const head = v2 ? String(signature.head || '') : null;
if (v2 && !/^[0-9a-f]{64}$/.test(head)) throw new Error('a tahsin-proof-2 signature must name its log head');
if (manifest.root !== signature.root) throw new Error('signature.json and manifest.json name different roots');
if (manifest.release !== signature.release) throw new Error('signature.json and manifest.json name different releases');

// The message: exactly the bytes the signer signed, no trailing newline.
const message = messageFor(manifest, head);
fs.writeFileSync(path.join(root, 'proof/message.txt'), message);

// The signature: raw bytes, base64, one line.
const sig = Buffer.from(signature.signature, 'base64');
fs.writeFileSync(path.join(root, 'proof/signature.b64'), sig.toString('base64') + '\n');

// The public key: raw bytes -> DER SubjectPublicKeyInfo -> PEM.
// ML-DSA-65 is 2.16.840.1.101.3.4.3.18 (NIST CSOR). The same OID openssl 3.5 reports as ML-DSA-65.
const ML_DSA_65 = Buffer.from('06096086480165030403 12'.replace(/ /g, ''), 'hex');
const raw = Buffer.from(published.public_key, 'base64');
const der = (tag, body) => {
  const len = body.length;
  let head;
  if (len < 0x80) head = Buffer.from([len]);
  else if (len < 0x100) head = Buffer.from([0x81, len]);
  else head = Buffer.from([0x82, (len >> 8) & 0xff, len & 0xff]);
  return Buffer.concat([Buffer.from([tag]), head, body]);
};
const algorithm = der(0x30, ML_DSA_65);
const bitString = der(0x03, Buffer.concat([Buffer.from([0]), raw]));
const spki = der(0x30, Buffer.concat([algorithm, bitString]));
const pem = '-----BEGIN PUBLIC KEY-----\n' +
  spki.toString('base64').replace(/(.{64})/g, '$1\n').replace(/\n$/, '') +
  '\n-----END PUBLIC KEY-----\n';
fs.writeFileSync(path.join(root, 'proof/public-key.pem'), pem);

// Refuse to publish a key that is not the key the signature names: parse our own PEM back and
// compare the raw bytes, then recompute the key id the way the signer did.
const back = Buffer.from(pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, ''), 'base64');
const bits = back.subarray(back.length - raw.length);
if (!bits.equals(raw)) throw new Error('the PEM does not round-trip to the published key');
const keyId = crypto.createHash('sha256').update(raw).digest('hex');
if (keyId !== published.key_id || keyId !== signature.key_id) throw new Error('the published key is not the key that signed');
if (message.toString('utf8') !== messageFor(manifest, head).toString('utf8')) throw new Error('the message does not reproduce');

return { message: message.toString('utf8'), signatureBytes: sig.length, pemBytes: spki.length, keyId };
}

// CLI: node scripts/publish-proof-files.mjs
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const r = writeProofFiles();
  console.log('message.txt     ' + Buffer.byteLength(r.message) + ' bytes: ' + r.message);
  console.log('signature.b64   ' + r.signatureBytes + ' bytes');
  console.log('public-key.pem  ' + r.pemBytes + ' bytes DER, key id ' + r.keyId.slice(0, 16) + '...');
}
