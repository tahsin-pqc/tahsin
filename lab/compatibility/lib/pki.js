// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// Throwaway certificate chains, generated fresh for each run. Two profiles exist
// because the two halves of a TLS migration move separately: the classical chain
// stays RSA/SHA-256 while key exchange moves, and the post-quantum chain replaces
// authentication with ML-DSA-65. Changing one variable at a time is what makes a
// result readable.
'use strict';

const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const PROFILES = {
  rsa: {
    id: 'rsa2048',
    label: 'RSA-2048 / SHA-256, self-signed test CA and leaf for CN=localhost',
    dir: 'pki-rsa',
    keyArgs: ['-newkey', 'rsa:2048'],
    digest: ['-sha256']
  },
  mldsa: {
    id: 'mldsa65',
    label: 'ML-DSA-65, self-signed test CA and leaf for CN=localhost',
    dir: 'pki-mldsa',
    keyArgs: ['-newkey', 'mldsa65'],
    digest: []
  }
};

function makePki(bin, workdir, profileName) {
  const profile = PROFILES[profileName];
  if (!profile) throw new Error(`unknown PKI profile: ${profileName}`);
  const dir = path.join(workdir, profile.dir);
  fs.mkdirSync(dir, { recursive: true });
  const commands = [];
  const run = args => {
    commands.push([bin].concat(args));
    execFileSync(bin, args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'], timeout: 30000 });
  };
  run(['req', '-x509'].concat(profile.keyArgs, ['-nodes', '-keyout', 'ca.key', '-out', 'ca.crt', '-days', '2'], profile.digest, ['-subj', '/CN=Tahsin Compatibility Lab Test CA']));
  run(['req'].concat(profile.keyArgs, ['-nodes', '-keyout', 'leaf.key', '-out', 'leaf.csr', '-subj', '/CN=localhost']));
  run(['x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-out', 'leaf.crt', '-days', '2'].concat(profile.digest));

  const fingerprint = file => execFileSync(bin, ['x509', '-in', file, '-noout', '-fingerprint', '-sha256'], { cwd: dir, encoding: 'utf8' })
    .trim().replace(/^.*Fingerprint=/, '').replace(/:/g, '').toLowerCase();
  const text = execFileSync(bin, ['x509', '-in', 'leaf.crt', '-noout', '-text'], { cwd: dir, encoding: 'utf8' });
  const sigAlg = /Signature Algorithm:\s*([\w-]+)/.exec(text);
  const pubAlg = /Public Key Algorithm:\s*([\w-]+)/.exec(text);
  return {
    id: profile.id,
    profile: profile.label,
    dir: profile.dir,
    commands,
    ca_sha256: fingerprint('ca.crt'),
    leaf_sha256: fingerprint('leaf.crt'),
    leaf_signature_algorithm: sigAlg ? sigAlg[1] : null,
    leaf_public_key_algorithm: pubAlg ? pubAlg[1] : null
  };
}

module.exports = { makePki, PROFILES };
