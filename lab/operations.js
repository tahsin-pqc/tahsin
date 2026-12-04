// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The named operations the Migration Lab runner can measure. Each one is a small, self-contained piece of
// work with a setup step that runs once outside the measurement (key generation, key import, signing a
// fixture) and a run step that is measured. The build the operation depends on is declared here, so a
// result names the bytes it ran against and the verifier can re-hash them later.
//
// This file holds the runner's own operations, not the Lab's compatibility checks: those are registered by
// whoever builds the Lab, in the same shape (see lab/README.md), and need no change to the runner.
const crypto = require('crypto');
const path = require('path');

const ROOT = path.join(__dirname, '..');
const NODE = '@node'; // the interpreter that ran, hashed from process.execPath
const NOBLE_BUNDLE = 'vendor/noble/tahsin-dsa.bundle.js';
const NOBLE_DSA = 'vendor/noble/post-quantum/ml-dsa.js';
// The same 32 bytes every run: a benchmark that changes its input cannot be compared with the next one.
const MESSAGE = Buffer.alloc(32, 0x5a);
const u8 = b => new Uint8Array(b);
const dsa = () => {
  if (!globalThis.TAHSIN_DSA) require(path.join(ROOT, NOBLE_BUNDLE));
  return globalThis.TAHSIN_DSA;
};

const CLASSICAL = { label: 'classical baseline: RSA-2048 (PKCS#1 v1.5) and ECDSA P-256, as deployed today', details: { rsa: 'RSA-2048, PKCS#1 v1.5, SHA-256', ecdsa: 'P-256, SHA-256', key_exchange: 'X25519' } };
const PQC_SIG = { label: 'ML-DSA-65 (FIPS 204), pure JavaScript from the vendored @noble/post-quantum build', details: { algorithm: 'ML-DSA-65', standard: 'FIPS 204', implementation: '@noble/post-quantum 0.7.1', public_key_bytes: 1952, signature_bytes: 3309 } };

const ops = {
  'sha256-32b': {
    kind: 'benchmark',
    description: 'SHA-256 over a fixed 32-byte message, through the OpenSSL that Node links.',
    subject: { algorithm: 'SHA-256', message_bytes: 32, purpose: 'control: a cheap, well-understood operation to read the harness against' },
    build: [NODE],
    config: { source: { label: 'SHA-256, unchanged by the migration', details: { algorithm: 'SHA-256' } }, target: { label: 'SHA-256, unchanged by the migration', details: { algorithm: 'SHA-256' } } },
    not_tested: ['no large inputs: this is a 32-byte message, not a bulk hash', 'no comparison with a hardware-accelerated or native implementation of the same operation'],
    run: () => crypto.createHash('sha256').update(MESSAGE).digest()
  },

  'ml-dsa-65.sign': {
    kind: 'benchmark',
    description: 'ML-DSA-65 signing of a fixed 32-byte message with a key generated once before the measurement.',
    subject: { algorithm: 'ML-DSA-65', standard: 'FIPS 204', message_bytes: 32, signature_bytes: 3309 },
    build: [NOBLE_BUNDLE, NOBLE_DSA],
    config: { source: CLASSICAL, target: PQC_SIG },
    not_tested: ['key generation is outside the measurement: it ran once in setup', 'pure-JavaScript implementation only; a native or hardware ML-DSA build was not measured', 'no certificate chain, no TLS handshake, no encoding of the signature into a protocol'],
    setup: () => { const d = dsa(); return { d, key: d.keygen(u8(Buffer.alloc(32, 7))) }; },
    run: s => s.d.sign(u8(MESSAGE), s.key.secretKey)
  },

  'ml-dsa-65.verify': {
    kind: 'benchmark',
    description: 'ML-DSA-65 verification of a signature made once in setup, against the same 32-byte message.',
    subject: { algorithm: 'ML-DSA-65', standard: 'FIPS 204', message_bytes: 32, signature_bytes: 3309 },
    build: [NOBLE_BUNDLE, NOBLE_DSA],
    config: { source: CLASSICAL, target: PQC_SIG },
    not_tested: ['a verification of an invalid signature was not measured separately', 'pure-JavaScript implementation only; a native or hardware ML-DSA build was not measured'],
    setup: () => { const d = dsa(), key = d.keygen(u8(Buffer.alloc(32, 7))); return { d, key, sig: d.sign(u8(MESSAGE), key.secretKey) }; },
    run: s => s.d.verify(s.sig, u8(MESSAGE), s.key.publicKey)
  },

  'ml-dsa-65.accept-reject': {
    kind: 'compatibility',
    description: 'The same ML-DSA-65 build must accept a valid signature and reject one whose message was altered. Two attempts, one expected accept, one expected reject.',
    subject: { algorithm: 'ML-DSA-65', standard: 'FIPS 204', message_bytes: 32, signature_bytes: 3309 },
    build: [NOBLE_BUNDLE, NOBLE_DSA],
    config: { source: CLASSICAL, target: PQC_SIG },
    defaults: { repeat: 2, warmup: 0 },
    not_tested: ['interoperability with a second implementation was not tested: this is one library against itself', 'no certificate, no protocol, no key storage'],
    setup: () => {
      const d = dsa(), key = d.keygen(u8(Buffer.alloc(32, 7))), sig = d.sign(u8(MESSAGE), key.secretKey);
      const altered = Buffer.from(MESSAGE); altered[0] ^= 0xff;
      return { d, key, sig, altered: u8(altered) };
    },
    run: (s, i) => {
      const good = i % 2 === 0;
      const msg = good ? u8(MESSAGE) : s.altered;
      const accepted = !!s.d.verify(s.sig, msg, s.key.publicKey);
      return {
        expected: good ? 'accept' : 'reject',
        observed: accepted ? 'accept' : 'reject',
        detail: good ? 'unmodified message, signature made in setup' : 'message byte 0 flipped, signature untouched'
      };
    }
  },

  'rsa-2048.sign': {
    kind: 'benchmark',
    description: 'RSA-2048 PKCS#1 v1.5 signing with SHA-256, through OpenSSL, with the key generated once in setup. The baseline the migration moves away from.',
    subject: { algorithm: 'RSA-2048', standard: 'PKCS#1 v1.5', message_bytes: 32 },
    build: [NODE],
    config: { source: { label: 'RSA-2048, the configuration being migrated', details: { algorithm: 'RSA-2048', padding: 'PKCS#1 v1.5', digest: 'SHA-256' } }, target: PQC_SIG },
    not_tested: ['key generation is outside the measurement: it ran once in setup', 'no certificate or chain validation', 'no hardware security module'],
    setup: () => crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }),
    run: k => crypto.sign('sha256', MESSAGE, k.privateKey)
  },

  'x25519.derive': {
    kind: 'benchmark',
    description: 'X25519 key agreement between two key pairs generated once in setup, through OpenSSL.',
    subject: { algorithm: 'X25519', message_bytes: 0, purpose: 'the key establishment a hybrid transition keeps alongside ML-KEM' },
    build: [NODE],
    config: { source: { label: 'X25519 alone, as deployed today', details: { algorithm: 'X25519' } }, target: { label: 'X25519 as the classical half of a hybrid key exchange', details: { algorithm: 'X25519', note: 'the ML-KEM half is not measured here' } } },
    not_tested: ['the ML-KEM half of a hybrid exchange is not in this operation', 'no TLS handshake, no transcript hashing, no traffic keys'],
    setup: () => ({ a: crypto.generateKeyPairSync('x25519'), b: crypto.generateKeyPairSync('x25519') }),
    run: s => crypto.diffieHellman({ privateKey: s.a.privateKey, publicKey: s.b.publicKey })
  }
};

module.exports = { ops, NODE };
