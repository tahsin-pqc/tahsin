// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// The migration compatibility lab runs a named source configuration and a named
// target configuration against real implementations and records what happened.
// Nothing here models an outcome: every status comes from a process that ran.
'use strict';

const crypto = require('crypto');
const fs = require('fs');
const os = require('os');
const path = require('path');

const { inspectBinary } = require('./openssl');
const { makePki } = require('./pki');
const { runScenario } = require('./handshake');

// The first migration a bank can actually execute today: TLS 1.3 key exchange,
// then the certificate chain behind it. The source is X25519 with an RSA/SHA-256
// chain; the target is the hybrid group X25519MLKEM768 (ML-KEM-768 plus X25519),
// which OpenSSL 3.5 offers by default, and one row moves the chain to ML-DSA-65
// as well. A bank recognises this because it is the same change browsers and
// CDNs are making, and the key-exchange half needs no new certificate at all.
const SCENARIOS = [
  {
    id: 'baseline-classical',
    title: 'Source configuration: X25519 key exchange on both ends',
    rationale: 'Establishes that the classical configuration works in this environment before anything is migrated.',
    clientGroups: 'X25519',
    serverGroups: 'X25519',
    expectation: { outcome: 'success', group: 'X25519' },
    requires: []
  },
  {
    id: 'target-hybrid',
    title: 'Target configuration: X25519MLKEM768 preferred, X25519 kept as fallback',
    rationale: 'This is the configuration a migrated endpoint should ship: hybrid preferred, classical group still offered so older peers can connect.',
    clientGroups: 'X25519MLKEM768:X25519',
    serverGroups: 'X25519MLKEM768:X25519',
    expectation: { outcome: 'success', group: 'X25519MLKEM768' },
    requires: ['X25519MLKEM768']
  },
  {
    id: 'target-hybrid-mldsa-chain',
    title: 'Target with a post-quantum certificate chain: X25519MLKEM768 plus ML-DSA-65',
    rationale: 'Key exchange and certificates migrate separately; this runs both halves at once, so the result shows a post-quantum TLS 1.3 handshake rather than a hybrid guess.',
    clientGroups: 'X25519MLKEM768:X25519',
    serverGroups: 'X25519MLKEM768:X25519',
    expectation: { outcome: 'success', group: 'X25519MLKEM768', peer_signature_type: 'mldsa65' },
    requires: ['X25519MLKEM768'],
    requires_alg: ['ML-DSA-65'],
    pki: 'mldsa'
  },
  {
    id: 'rollout-hybrid-client-legacy-server',
    title: 'Mixed rollout, step 1: hybrid client against a classical-only server',
    rationale: 'Clients can be upgraded first only if the hybrid client still reaches servers that know nothing about ML-KEM.',
    clientGroups: 'X25519MLKEM768:X25519',
    serverGroups: 'X25519',
    expectation: { outcome: 'success', group: 'X25519' },
    requires: ['X25519MLKEM768']
  },
  {
    id: 'rollout-legacy-client-hybrid-server',
    title: 'Mixed rollout, step 2: classical-only client against a hybrid server',
    rationale: 'Servers can be upgraded first only if the hybrid server keeps a classical group for clients that have not moved yet.',
    clientGroups: 'X25519',
    serverGroups: 'X25519MLKEM768:X25519',
    expectation: { outcome: 'success', group: 'X25519' },
    requires: ['X25519MLKEM768']
  },
  {
    id: 'strict-hybrid-server-legacy-client',
    title: 'Break case: hybrid-only server against a classical-only client',
    rationale: 'Shows what is actually lost when a server drops the classical group: this is the failure a migration plan has to schedule, not assume away.',
    clientGroups: 'X25519',
    serverGroups: 'X25519MLKEM768',
    expectation: { outcome: 'failure', alert: 40 },
    requires: ['X25519MLKEM768']
  },
  {
    id: 'strict-hybrid-both',
    title: 'Target with the classical fallback removed on both ends',
    rationale: 'Confirms the hybrid group is negotiated when neither end offers a classical-only option.',
    clientGroups: 'X25519MLKEM768',
    serverGroups: 'X25519MLKEM768',
    expectation: { outcome: 'success', group: 'X25519MLKEM768' },
    requires: ['X25519MLKEM768']
  }
];

function canonical(value) {
  if (Array.isArray(value)) return '[' + value.map(canonical).join(',') + ']';
  if (value && typeof value === 'object') {
    return '{' + Object.keys(value).sort().map(k => JSON.stringify(k) + ':' + canonical(value[k])).join(',') + '}';
  }
  return JSON.stringify(value === undefined ? null : value);
}

const digest = value => crypto.createHash('sha256').update(canonical(value), 'utf8').digest('hex');

const statusOf = scenarios => {
  if (scenarios.some(s => s.status === 'fail')) return 'fail';
  const executed = scenarios.filter(s => s.status === 'pass' || s.status === 'fail').length;
  if (executed === 0) return 'not_tested';
  if (scenarios.some(s => s.status !== 'pass')) return 'partial';
  return 'pass';
};

async function runMatrix(options) {
  const opts = Object.assign({ opensslPath: process.env.TAHSIN_OPENSSL || 'openssl', repeat: 3, timeoutMs: 15000, keepLogsDir: null }, options || {});
  const repeat = Math.max(1, Math.min(20, Number(opts.repeat) || 1));
  const generatedAt = opts.generatedAt || new Date().toISOString();

  const base = {
    schema: 'tahsin.compatibility.result/v1',
    generated_at: generatedAt,
    evidence_kind: 'executed',
    scenario_set: 'tls13-key-exchange-and-certificate-chain',
    note: 'Every status below comes from a real s_server/s_client pair started by this harness. No outcome is modelled.',
    limitations: [
      'Both endpoints run on one host over loopback; no network path, middlebox, proxy or load balancer is in the path.',
      'TLS 1.3 only. TLS 1.2 and below are not exercised.',
      'Certificates are RSA-2048/SHA-256 in the classical scenarios and ML-DSA-65 in the post-quantum one. Other post-quantum signature algorithms, composite certificates and public trust stores are not tested.',
      'The peers are OpenSSL s_server and s_client from the same build. Browsers, Java, Go, Node and appliance stacks are not tested here.',
      'Within a row only the named variable changes: the group list, or the chain profile. Cipher suites, session resumption, 0-RTT and client authentication are not exercised.',
      'No performance, CPU-cost or latency claim is made; nothing here is a benchmark.'
    ],
    repeat,
    environment: { os: null, kernel: null, arch: os.arch(), node: process.version, openssl: { path: opts.opensslPath } },
    pki: null,
    scenarios: [],
    coverage: { tested: [], not_tested: [] }
  };

  let info;
  try {
    info = inspectBinary(opts.opensslPath);
  } catch (err) {
    const reason = `could not run the openssl binary (${opts.opensslPath}): ${String(err.message || err).split('\n')[0]}`;
    base.environment.openssl.error = reason;
    base.scenarios = SCENARIOS.map(s => blockedScenario(s, reason));
    base.verdict = 'not_tested';
    base.result_sha256 = digest(base);
    return base;
  }
  base.environment.os = readOs();
  base.environment.kernel = os.release();
  base.environment.openssl = info;

  const workdir = fs.mkdtempSync(path.join(os.tmpdir(), 'tahsin-compat-'));
  try {
    const pkiProfiles = { rsa: makePki(info.path, workdir, 'rsa') };
    let mldsaError = null;
    if (SCENARIOS.some(s => s.pki === 'mldsa')) {
      try {
        pkiProfiles.mldsa = makePki(info.path, workdir, 'mldsa');
      } catch (err) {
        mldsaError = String(err.message || err).split('\n')[0];
      }
    }
    base.pki = {
      profiles: Object.values(pkiProfiles).map(p => ({
        id: p.id,
        profile: p.profile,
        dir: p.dir,
        commands: p.commands,
        ca_sha256: p.ca_sha256,
        leaf_sha256: p.leaf_sha256,
        leaf_signature_algorithm: p.leaf_signature_algorithm,
        leaf_public_key_algorithm: p.leaf_public_key_algorithm
      }))
    };
    for (const scenario of SCENARIOS) {
      const requires = scenario.requires || [];
      if (requires.length && info.groups === null) {
        base.scenarios.push(notTestedScenario(scenario, `cannot enumerate TLS groups with ${info.path}; refusing to guess whether ${requires.join(', ')} is available`));
        continue;
      }
      const missing = requires.filter(g => !info.groups.includes(g));
      if (missing.length) {
        base.scenarios.push(notTestedScenario(scenario, `the installed library does not offer ${missing.join(', ')} (openssl ${info.version_number}); the scenario needs it to run`));
        continue;
      }
      const requiresAlg = scenario.requires_alg || [];
      if (requiresAlg.length && info.signature_algorithms === null) {
        base.scenarios.push(notTestedScenario(scenario, `cannot enumerate signature algorithms with ${info.path}; refusing to guess whether ${requiresAlg.join(', ')} is available`));
        continue;
      }
      const missingAlg = requiresAlg.filter(a => !info.signature_algorithms.includes(a));
      if (missingAlg.length) {
        base.scenarios.push(notTestedScenario(scenario, `the installed library does not offer ${missingAlg.join(', ')} (openssl ${info.version_number}); the scenario needs it to run`));
        continue;
      }
      if (scenario.pki === 'mldsa' && !pkiProfiles.mldsa) {
        base.scenarios.push(notTestedScenario(scenario, `could not create the ML-DSA-65 test chain: ${mldsaError}`));
        continue;
      }
      base.scenarios.push(await executeScenario(scenario, {
        info, workdir, repeat, timeoutMs: opts.timeoutMs, keepLogsDir: opts.keepLogsDir,
        pkiDir: pkiProfiles[scenario.pki || 'rsa'].dir
      }));
    }
  } finally {
    fs.rmSync(workdir, { recursive: true, force: true });
  }

  for (const s of base.scenarios) {
    (s.status === 'pass' ? base.coverage.tested : base.coverage.not_tested).push(s.id);
  }
  base.verdict = statusOf(base.scenarios);
  base.result_sha256 = digest(base);
  return base;
}

function readOs() {
  try {
    const t = fs.readFileSync('/etc/os-release', 'utf8');
    const m = /^PRETTY_NAME="?([^"\n]+)"?/m.exec(t);
    return m ? m[1] : null;
  } catch {
    return null;
  }
}

function blockedScenario(scenario, reason) {
  return {
    id: scenario.id,
    title: scenario.title,
    rationale: scenario.rationale,
    configuration: { client: { groups: scenario.clientGroups }, server: { groups: scenario.serverGroups }, pki: scenario.pki || 'rsa' },
    expectation: scenario.expectation,
    requires: scenario.requires || [],
    status: 'blocked',
    reason,
    attempts: []
  };
}

function notTestedScenario(scenario, reason) {
  const s = blockedScenario(scenario, reason);
  s.status = 'not_tested';
  return s;
}

async function executeScenario(scenario, ctx) {
  const entry = {
    id: scenario.id,
    title: scenario.title,
    rationale: scenario.rationale,
    configuration: { client: { groups: scenario.clientGroups }, server: { groups: scenario.serverGroups }, pki: scenario.pki || 'rsa' },
    expectation: scenario.expectation,
    requires: (scenario.requires || []).concat(scenario.requires_alg || []),
    status: 'fail',
    reason: null,
    attempts: [],
    summary: null
  };
  for (let n = 1; n <= ctx.repeat; n++) {
    entry.attempts.push(await runScenario(scenario, Object.assign({ attempt: n }, ctx)));
  }
  const succeeded = entry.attempts.filter(a => a.succeeded).length;
  entry.summary = {
    attempts: entry.attempts.length,
    succeeded,
    failed: entry.attempts.length - succeeded,
    groups: [...new Set(entry.attempts.map(a => a.observed.group).filter(Boolean))],
    alerts: [...new Set(entry.attempts.map(a => a.observed.alert).filter(v => v !== null && v !== undefined))]
  };
  const verdict = judge(scenario, entry.attempts);
  entry.status = verdict.status;
  entry.reason = verdict.reason;
  return entry;
}

function judge(scenario, attempts) {
  const expected = scenario.expectation;
  const mismatches = [];
  for (const a of attempts) {
    if (expected.outcome === 'success') {
      if (!a.succeeded) {
        mismatches.push(`attempt ${a.attempt} did not complete (exit ${a.exit_code}${a.observed.alert ? `, alert ${a.observed.alert}` : ''})`);
        continue;
      }
      if (expected.group && a.observed.group !== expected.group) {
        mismatches.push(`attempt ${a.attempt} negotiated ${a.observed.group || 'an unparsed group'}, expected ${expected.group}`);
      }
      if (expected.peer_signature_type && a.observed.peer_signature_type !== expected.peer_signature_type) {
        mismatches.push(`attempt ${a.attempt} authenticated with ${a.observed.peer_signature_type || 'an unparsed signature type'}, expected ${expected.peer_signature_type}`);
      }
    } else {
      if (a.succeeded) {
        mismatches.push(`attempt ${a.attempt} succeeded, expected a handshake failure`);
        continue;
      }
      if (expected.alert && a.observed.alert !== expected.alert) {
        mismatches.push(`attempt ${a.attempt} failed with ${a.observed.alert === null ? 'no parsed alert' : `alert ${a.observed.alert}`}, expected alert ${expected.alert}`);
      }
    }
  }
  if (mismatches.length) return { status: 'fail', reason: mismatches.join('; ') };
  return {
    status: 'pass',
    reason: expected.outcome === 'success'
      ? `all ${attempts.length} attempts completed and negotiated ${expected.group}${expected.peer_signature_type ? `, authenticated with ${expected.peer_signature_type}` : ''}`
      : `all ${attempts.length} attempts failed as expected (alert ${expected.alert})`
  };
}

module.exports = { SCENARIOS, runMatrix, canonicalJson: canonical, digest };
