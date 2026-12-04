// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// Tests for the migration compatibility lab. The lab is only worth anything if it
// refuses to call a modelled outcome a test, so most of these assertions are about
// evidence: real processes, recorded commands, recorded output, and an honest
// "not_tested" when the installed library cannot run the scenario.
//
// Run with: node --test lab/compatibility/test/compatibility.test.js
// Point TAHSIN_OPENSSL at an OpenSSL 3.5+ binary to exercise the hybrid scenarios;
// without one the hybrid scenarios must report not_tested (never pass).

const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const { SCENARIOS, runMatrix, canonicalJson, digest } = require('../lib/matrix');

const OPENSSL = process.env.TAHSIN_OPENSSL || 'openssl';
const hasBinary = p => {
  try { fs.accessSync(p, fs.constants.X_OK); return true; } catch { return false; }
};
const which = name => {
  for (const dir of (process.env.PATH || '').split(':')) {
    const p = path.join(dir, name);
    if (hasBinary(p)) return p;
  }
  return null;
};
const binaryAvailable = OPENSSL.includes('/') ? hasBinary(OPENSSL) : Boolean(which(OPENSSL));

// One matrix run is shared by the assertions that read it; a run is ~2s.
let cached = null;
const matrix = () => (cached = cached || runMatrix({ opensslPath: OPENSSL, repeat: 1, timeoutMs: 15000 }));
const scenario = (res, id) => res.scenarios.find(s => s.id === id);

test('the result records environment, exact commands, repeat count and observed output', async t => {
  if (!binaryAvailable) return t.skip(`no openssl binary at ${OPENSSL}`);
  const res = await matrix();

  assert.equal(res.schema, 'tahsin.compatibility.result/v1');
  assert.equal(res.evidence_kind, 'executed');
  assert.ok(res.environment.openssl.version.startsWith('OpenSSL '), 'records the library version string');
  // OpenSSL before 3.5 has no `list -tls-groups`, so there is no group list to record. The result must then
  // say nothing about groups and mark the hybrid scenarios not_tested, which is the point: an older library
  // cannot be reported as having run them.
  if (res.environment.openssl.groups === null) {
    assert.ok(res.scenarios.every(s => s.status !== 'pass' || !/hybrid|mlkem/i.test(s.id)), 'a library with no group list cannot pass a hybrid scenario');
    return;
  }
  assert.ok(Array.isArray(res.environment.openssl.groups), 'records the TLS group list the library offers');
  assert.equal(res.repeat, 1);
  assert.ok(res.scenarios.length >= 4, 'the matrix has a source, a target and the mixed-rollout cases');
  assert.match(res.result_sha256, /^[0-9a-f]{64}$/);

  for (const s of res.scenarios) {
    assert.ok(s.rationale && s.rationale.length > 20, `${s.id}: says why the scenario matters`);
    assert.ok(s.configuration.client.groups && s.configuration.server.groups, `${s.id}: names both configurations`);
    if (s.status === 'pass' || s.status === 'fail') {
      assert.equal(s.attempts.length, 1, `${s.id}: one attempt per repeat`);
    } else {
      assert.equal(s.attempts.length, 0, `${s.id}: a scenario that did not run has no attempts`);
    }
    for (const a of s.attempts) {
      assert.ok(Array.isArray(a.command) && a.command.length > 4, `${s.id}: records the exact command`);
      assert.equal(a.command[0], res.environment.openssl.path, `${s.id}: command uses the recorded binary`);
      assert.ok(a.command.includes('-groups'), `${s.id}: command pins the group list`);
      assert.equal(typeof a.exit_code, 'number');
      assert.match(a.output_sha256, /^[0-9a-f]{64}$/, `${s.id}: keeps a digest of the full observed output`);
      assert.ok(a.output_bytes > 0);
      assert.ok(a.observed && typeof a.observed === 'object');
      assert.ok(Array.isArray(a.observed_lines), `${s.id}: keeps the decisive output lines verbatim`);
    }
  }
  // The digest must cover the whole result, so an edited result is detectable.
  const copy = JSON.parse(JSON.stringify(res));
  delete copy.result_sha256;
  assert.equal(digest(copy), res.result_sha256);
  assert.equal(canonicalJson(copy), canonicalJson(JSON.parse(JSON.stringify(copy))));
});

test('source configuration: X25519 on both ends negotiates X25519', async t => {
  if (!binaryAvailable) return t.skip(`no openssl binary at ${OPENSSL}`);
  const s = scenario(await matrix(), 'baseline-classical');
  assert.ok(s, 'scenario exists');
  assert.equal(s.status, 'pass', s.reason || '');
  assert.equal(s.attempts[0].observed.group, 'X25519');
});

test('target configuration: X25519MLKEM768 on both ends negotiates the hybrid group', async t => {
  if (!binaryAvailable) return t.skip(`no openssl binary at ${OPENSSL}`);
  const res = await matrix();
  const s = scenario(res, 'target-hybrid');
  if (!res.environment.openssl.supports_x25519mlkem768) {
    // An honest lab does not pretend: without the group in the library, this is not tested.
    assert.equal(s.status, 'not_tested');
    assert.match(s.reason, /X25519MLKEM768/);
    assert.notEqual(res.verdict, 'pass');
    return;
  }
  assert.equal(s.status, 'pass', s.reason || '');
  assert.equal(s.attempts[0].observed.group, 'X25519MLKEM768');
  assert.equal(s.attempts[0].observed.group_id, '0x11ec', 'the ServerHello key_share carries 0x11ec');
});

test('post-quantum chain: an ML-DSA-65 leaf authenticates a hybrid handshake', async t => {
  if (!binaryAvailable) return t.skip(`no openssl binary at ${OPENSSL}`);
  const res = await matrix();
  const s = scenario(res, 'target-hybrid-mldsa-chain');
  const mldsa = res.pki.profiles.find(p => p.id === 'mldsa65');
  if (!res.environment.openssl.supports_mldsa65 || !mldsa) {
    // The library cannot make or verify an ML-DSA chain: say so, do not guess.
    assert.equal(s.status, 'not_tested');
    // The reason may name the missing signature support or, on a library that has neither, the missing group
    // list. Either way it has to say something a reader can check.
    assert.ok(typeof s.reason === 'string' && s.reason.trim().length > 10, 'a scenario that did not run says why: ' + JSON.stringify(s.reason));
    return;
  }
  assert.equal(s.status, 'pass', s.reason || '');
  assert.equal(s.attempts[0].observed.peer_signature_type, 'mldsa65');
  assert.equal(s.attempts[0].observed.group, 'X25519MLKEM768');
  assert.equal(mldsa.leaf_signature_algorithm, 'ML-DSA-65');
  assert.equal(mldsa.leaf_public_key_algorithm, 'ML-DSA-65');
  assert.match(mldsa.leaf_sha256, /^[0-9a-f]{64}$/);
});

test('mixed rollout: a hybrid client still connects to a classical-only server, on X25519', async t => {
  if (!binaryAvailable) return t.skip(`no openssl binary at ${OPENSSL}`);
  const res = await matrix();
  const s = scenario(res, 'rollout-hybrid-client-legacy-server');
  if (!res.environment.openssl.supports_x25519mlkem768) {
    assert.equal(s.status, 'not_tested');
    return;
  }
  assert.equal(s.status, 'pass', s.reason || '');
  assert.equal(s.attempts[0].observed.group, 'X25519', 'fallback is the classical group, not a silent downgrade to nothing');
});

test('mixed rollout: a classical-only client still connects to a hybrid server, on X25519', async t => {
  if (!binaryAvailable) return t.skip(`no openssl binary at ${OPENSSL}`);
  const res = await matrix();
  const s = scenario(res, 'rollout-legacy-client-hybrid-server');
  if (!res.environment.openssl.supports_x25519mlkem768) {
    assert.equal(s.status, 'not_tested');
    return;
  }
  assert.equal(s.status, 'pass', s.reason || '');
  assert.equal(s.attempts[0].observed.group, 'X25519');
});

test('a hybrid-only server rejects a classical-only client, and the failure is recorded as the expected outcome', async t => {
  if (!binaryAvailable) return t.skip(`no openssl binary at ${OPENSSL}`);
  const res = await matrix();
  const s = scenario(res, 'strict-hybrid-server-legacy-client');
  if (!res.environment.openssl.supports_x25519mlkem768) {
    assert.equal(s.status, 'not_tested');
    return;
  }
  assert.equal(s.status, 'pass', 'the expectation is failure and failure happened, so the check passes');
  assert.equal(s.expectation.outcome, 'failure');
  assert.notEqual(s.attempts[0].exit_code, 0, 'the client really failed');
  assert.equal(s.attempts[0].observed.alert, 40, 'TLS alert 40: handshake_failure');
  assert.equal(s.attempts[0].observed.group, null, 'no group was negotiated');
  // s_client still prints a session block on failure; the result must not read
  // that block as a completed handshake.
  assert.equal(s.attempts[0].observed.established, false);
  assert.equal(s.attempts[0].observed.cipher, null);
  assert.equal(s.attempts[0].observed.verification, null);
});

test('a library without X25519MLKEM768 yields not_tested, never a pass', async t => {
  const old = '/usr/bin/openssl';
  if (!hasBinary(old)) return t.skip('no system openssl to use as a negative control');
  const probe = require('child_process').spawnSync(old, ['version'], { encoding: 'utf8' });
  const res = await runMatrix({ opensslPath: old, repeat: 1, timeoutMs: 15000 });
  const hybrid = res.scenarios.filter(s => s.requires.includes('X25519MLKEM768'));
  assert.ok(hybrid.length >= 3, 'the matrix has hybrid scenarios');
  for (const s of hybrid) {
    assert.equal(s.status, 'not_tested', `${s.id} must not run on a library without the group`);
    assert.ok(s.reason && s.reason.length > 10, `${s.id} says what blocked it`);
    assert.equal(s.attempts.length, 0, `${s.id} records no fabricated attempts`);
  }
  assert.equal(res.verdict, 'partial');
  assert.ok(probe.stdout.startsWith('OpenSSL '), 'the negative control really is an openssl binary');
});

test('a scenario that cannot execute is blocked, not passed', async () => {
  const res = await runMatrix({ opensslPath: '/nonexistent/openssl', repeat: 1, timeoutMs: 5000 });
  assert.equal(res.verdict, 'not_tested');
  assert.ok(res.scenarios.every(s => s.status === 'blocked'));
  assert.ok(res.scenarios.every(s => s.attempts.length === 0));
  assert.ok(res.scenarios.every(s => /openssl/i.test(s.reason)));
});
