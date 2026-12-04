#!/usr/bin/env node
// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// Convert a compatibility matrix result into the one Migration Lab result format.
//
//   node lab/compatibility/to-lab-run.js --in lab/compatibility/results/<run>.json --out lab/results/<name>.lab-run.json
//
// The compatibility harness answers a different question from a benchmark (did this pair negotiate, yes or no)
// and it was written to its own JSON. Shipping two result formats would mean two things to verify, two places
// for the caveats to go missing, and a reader who has to learn both. So the matrix result is the raw evidence
// and this converts it into `tahsin-lab-run/1`, kind "compatibility": one observation per attempt, expected and
// observed outcome, no timing block. lab/verify.js then checks it like any other lab run.
const fs = require('fs'), os = require('os'), path = require('path'), crypto = require('crypto');
const { spawnSync } = require('child_process');
const R = require('../result');

const ROOT = path.join(__dirname, '..', '..');
const sha256File = p => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
const pkgVersion = () => { try { return JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version; } catch (e) { return 'unknown'; } };

function git() {
  const c = spawnSync('git', ['rev-parse', '--short', 'HEAD'], { cwd: ROOT, encoding: 'utf8' });
  if (c.status !== 0) return { commit: null, dirty: null };
  const s = spawnSync('git', ['status', '--porcelain'], { cwd: ROOT, encoding: 'utf8' });
  return { commit: c.stdout.trim() || null, dirty: s.status === 0 ? s.stdout.trim().length > 0 : null };
}

const HARNESS = [
  'lab/compatibility/lib/matrix.js',
  'lab/compatibility/lib/handshake.js',
  'lab/compatibility/lib/openssl.js',
  'lab/compatibility/lib/parse.js',
  'lab/compatibility/lib/pki.js'
];

const outcome = o => {
  if (!o) return 'no result';
  if (o.group) return 'negotiated ' + o.group;
  if (o.alert) return 'alert ' + o.alert;
  return o.outcome || 'no result';
};

function convert(src) {
  const attempts = [];
  (src.scenarios || []).forEach(s => (s.attempts || []).forEach(a => attempts.push({ scenario: s, attempt: a })));

  // expected and observed are written the same way, so the verifier's rule (ok means the two strings match) is
  // the real check: a scenario that expects X25519 and negotiates MLKEM768 is a mismatch, not a success.
  const observations = attempts.map((x, i) => {
    const want = String(x.scenario.expectation.outcome) + (x.scenario.expectation.group ? ' (' + x.scenario.expectation.group + ')' : '');
    const gotGroup = x.attempt.observed && x.attempt.observed.group;
    const got = (x.attempt.succeeded ? 'success' : 'failure') + (x.attempt.succeeded && gotGroup ? ' (' + gotGroup + ')' : '');
    return {
      iteration: i,
      ok: want === got,
      expected: want,
      observed: got,
      detail: x.scenario.id + ' attempt ' + x.attempt.attempt + ': ' + outcome(x.attempt.observed) + (x.scenario.reason ? '; ' + x.scenario.reason : '')
    };
  });

  const groups = Array.from(new Set((src.scenarios || []).map(s => [s.configuration.client.groups, s.configuration.server.groups].join(' / '))));
  const pki = Array.from(new Set((src.scenarios || []).map(s => s.configuration.pki)));

  const commands = [{ argv: ['node', 'lab/compatibility/run.js'].concat(process.argv.slice(2)), exit_code: 0, cwd: '.' }]
    .concat(attempts.slice(0, 1).map(x => ({ argv: x.attempt.command, exit_code: Number(x.attempt.exit_code) || 0, cwd: 'lab/compatibility' })));

  const g = git();
  const env = src.environment || {};
  const cpus = os.cpus();
  const body = {
    format: R.FORMAT,
    generated_at: new Date().toISOString(),
    tool: { name: 'tahsin-lab-compatibility', version: pkgVersion(), commit: g.commit, dirty: g.dirty },
    operation: {
      name: 'tls13.handshake.compatibility',
      kind: 'compatibility',
      description: 'Does this pair of OpenSSL endpoints complete a TLS 1.3 handshake on the configured group list and certificate chain, or refuse it?',
      subject: {
        protocol: 'TLS 1.3',
        peers: 'OpenSSL s_server and s_client from the build named in build.versions',
        scenario_set: src.scenario_set,
        scenarios: (src.scenarios || []).map(s => s.id),
        group_pairs: groups,
        pki_profiles: pki,
        repeat_per_scenario: src.repeat
      }
    },
    config: {
      source: {
        label: 'current configuration: classical key exchange, RSA-2048/SHA-256 chain',
        details: { pki: 'rsa', note: 'the baseline every migration starts from; it must work before anything is migrated' }
      },
      target: {
        label: 'post-quantum target: ML-KEM groups (alone or hybrid) and an ML-DSA-65 chain',
        details: { pki: pki.filter(p => p !== 'rsa'), note: 'each row changes one variable against the baseline' }
      }
    },
    build: {
      files: HARNESS.filter(p => fs.existsSync(path.join(ROOT, p))).map(p => ({
        path: p, sha256: sha256File(path.join(ROOT, p)), bytes: fs.statSync(path.join(ROOT, p)).size,
        note: 'the harness that decided the outcome'
      })),
      versions: [
        { name: 'openssl', version: String((env.openssl && env.openssl.version_number) || 'unknown') },
        { name: 'node', version: String(env.node || process.version) }
      ]
    },
    environment: {
      os: { platform: String(env.os || os.platform()), release: String(env.kernel || os.release()), arch: String(env.arch || os.arch()) },
      cpu: { model: String((cpus[0] && cpus[0].model) || 'unknown').trim(), logical_cores: cpus.length },
      memory_bytes: os.totalmem(),
      runtime: { node: process.version, openssl: process.versions.openssl || 'unknown' }
    },
    commands,
    repeat: { count: observations.length, warmup: 0 },
    started_at: String(src.generated_at || new Date().toISOString()),
    finished_at: String(src.generated_at || new Date().toISOString()),
    observations,
    timing: null,
    not_tested: (src.limitations || []).concat([
      'no timing, cost or performance claim is made by this run: it records outcomes, not durations',
      'one host over loopback: no network path, middlebox, proxy or load balancer is exercised'
    ]),
    notes: [
      String(src.note || ''),
      'the recorded outcome of each attempt is what the endpoints did, not a model of what they would do',
      'dirty: true means the checkout had uncommitted changes when the run started, so the commit alone does not reproduce it'
    ].filter(Boolean),
    extensions: {
      compatibility: {
        source_schema: src.schema,
        source_result_sha256: src.result_sha256,
        evidence_kind: src.evidence_kind,
        verdict: src.verdict,
        coverage: src.coverage
      }
    }
  };
  return R.seal(body);
}

function main() {
  const argv = process.argv.slice(2);
  const one = (n, d) => { const i = argv.indexOf('--' + n); return i >= 0 && argv[i + 1] !== undefined ? argv[i + 1] : d; };
  const inp = one('in');
  if (!inp) { console.error('tahsin-lab: --in <compatibility result.json> is required'); process.exit(2); }
  const src = JSON.parse(fs.readFileSync(inp, 'utf8'));
  const out = convert(src);
  const v = R.verify(out);
  if (!v.ok) {
    console.error('the conversion produced a result its own verifier rejects: ' + v.checks.filter(c => !c.ok).map(c => c.name + ' (' + c.detail + ')').join('; '));
    process.exit(1);
  }
  const target = one('out');
  const json = JSON.stringify(out, null, 2) + '\n';
  if (target) { fs.mkdirSync(path.dirname(path.resolve(target)), { recursive: true }); fs.writeFileSync(target, json); }
  else process.stdout.write(json);
  console.log(out.run_id + '  ' + out.operation.name + '  ' + out.observations.filter(o => o.ok).length + ' of ' + out.observations.length + ' attempts matched expectation');
  console.log('  sha256 ' + out.hash.value);
  if (target) console.log('  wrote ' + target);
}

if (require.main === module) main();
module.exports = { convert, HARNESS };
