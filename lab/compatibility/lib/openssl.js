// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// Identifies the library under test and what it can actually do. The group list
// comes from the binary itself; nothing is assumed from the version number.
'use strict';

const { execFileSync } = require('child_process');

function run(bin, args, timeout) {
  return execFileSync(bin, args, {
    encoding: 'utf8',
    timeout: timeout || 15000,
    stdio: ['ignore', 'pipe', 'pipe'],
    maxBuffer: 4 * 1024 * 1024
  });
}

function inspectBinary(bin) {
  const versionText = run(bin, ['version', '-a']).trim();
  const first = versionText.split(/\r?\n/)[0];
  const m = /^OpenSSL (\d+)\.(\d+)\.(\d+)/.exec(first);
  const built = /^built on:\s*(.+)$/m.exec(versionText);
  const openssldir = /^OPENSSLDIR:\s*"(.+)"$/m.exec(versionText);
  let groups = null;
  try {
    const listed = run(bin, ['list', '-tls-groups']).trim();
    const parsed = listed.split(':').map(s => s.trim()).filter(Boolean);
    if (parsed.length) groups = parsed;
  } catch {
    groups = null;
  }
  // Each line looks like `{ 2.16.840.1.101.3.4.3.18, id-ml-dsa-65, ML-DSA-65 } @ default`,
  // so every alias is collected, not just the first token.
  let signatureAlgorithms = null;
  try {
    const listed = run(bin, ['list', '-signature-algorithms']).trim();
    const parsed = [];
    for (const line of listed.split(/\r?\n/)) {
      const head = line.split('@')[0].replace(/[{}]/g, ' ');
      for (const token of head.split(',')) {
        const name = token.trim();
        if (name) parsed.push(name);
      }
    }
    if (parsed.length) signatureAlgorithms = parsed;
  } catch {
    signatureAlgorithms = null;
  }
  return {
    path: bin,
    version: first,
    version_number: m ? `${m[1]}.${m[2]}.${m[3]}` : null,
    built_on: built ? built[1].trim() : null,
    openssldir: openssldir ? openssldir[1] : null,
    groups,
    signature_algorithms: signatureAlgorithms,
    supports_x25519mlkem768: groups ? groups.includes('X25519MLKEM768') : null,
    supports_mlkem768: groups ? groups.includes('MLKEM768') : null,
    supports_mldsa65: signatureAlgorithms ? signatureAlgorithms.includes('ML-DSA-65') : null
  };
}

module.exports = { inspectBinary };
