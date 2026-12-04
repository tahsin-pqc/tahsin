// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
//
// Runs one scenario: start a real s_server with the scenario's server group list,
// connect a real s_client with the client group list, keep the transcript. The
// port is chosen per attempt and replaced by <port> in the recorded command so
// the result is reproducible without being tied to one machine's socket.
'use strict';

const { spawn } = require('child_process');
const crypto = require('crypto');
const fs = require('fs');
const net = require('net');
const path = require('path');

const { parseClientOutput } = require('./parse');

const sleep = ms => new Promise(r => setTimeout(r, ms));

function freePort() {
  return new Promise((resolve, reject) => {
    const srv = net.createServer();
    srv.unref();
    srv.once('error', reject);
    srv.listen(0, '127.0.0.1', () => {
      const { port } = srv.address();
      srv.close(() => resolve(port));
    });
  });
}

function probe(port) {
  return new Promise(resolve => {
    const socket = net.connect(port, '127.0.0.1');
    const done = ok => { socket.destroy(); resolve(ok); };
    socket.setTimeout(250, () => done(false));
    socket.once('connect', () => done(true));
    socket.once('error', () => done(false));
  });
}

async function waitForPort(port, child, timeoutMs) {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (child.exitCode !== null) return false;
    if (await probe(port)) return true;
    await sleep(25);
  }
  return false;
}

function runProcess(bin, args, options) {
  const started = Date.now();
  return new Promise(resolve => {
    const child = spawn(bin, args, { cwd: options.cwd, stdio: ['pipe', 'pipe', 'pipe'] });
    const out = [];
    const err = [];
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill('SIGKILL'); }, options.timeoutMs);
    child.stdout.on('data', d => out.push(d));
    child.stderr.on('data', d => err.push(d));
    if (options.stdin !== undefined) {
      child.stdin.on('error', () => {});
      child.stdin.end(options.stdin);
    } else {
      child.stdin.end();
    }
    child.once('error', e => {
      clearTimeout(timer);
      resolve({ exit_code: null, stdout: Buffer.concat(out), stderr: Buffer.concat(err), timed_out: timedOut, duration_ms: Date.now() - started, error: e.message });
    });
    child.once('close', code => {
      clearTimeout(timer);
      resolve({ exit_code: code, stdout: Buffer.concat(out), stderr: Buffer.concat(err), timed_out: timedOut, duration_ms: Date.now() - started, error: null });
    });
  });
}

const sha256 = buf => crypto.createHash('sha256').update(buf).digest('hex');

async function runScenario(scenario, ctx) {
  const { info, workdir, timeoutMs, keepLogsDir, attempt } = ctx;
  const dir = ctx.pkiDir;
  const serverArgs = port => ['s_server', '-accept', `127.0.0.1:${port}`, '-cert', `${dir}/leaf.crt`, '-key', `${dir}/leaf.key`, '-cert_chain', `${dir}/ca.crt`, '-tls1_3', '-groups', scenario.serverGroups, '-quiet'];
  const clientArgs = port => ['s_client', '-connect', `127.0.0.1:${port}`, '-tls1_3', '-groups', scenario.clientGroups, '-CAfile', `${dir}/ca.crt`, '-servername', 'localhost', '-msg', '-no_ign_eof'];

  const clientCommand = [info.path].concat(clientArgs('<port>'));
  const serverCommand = [info.path].concat(serverArgs('<port>'));

  let last = null;
  for (let retry = 0; retry < 3; retry++) {
    const port = await freePort();
    const server = spawn(info.path, serverArgs(port), { cwd: workdir, stdio: ['ignore', 'pipe', 'pipe'] });
    const serverOut = [];
    const serverErr = [];
    server.stdout.on('data', d => serverOut.push(d));
    server.stderr.on('data', d => serverErr.push(d));
    const serverExited = new Promise(r => server.once('close', code => r(code)));

    const ready = await waitForPort(port, server, 4000);
    if (!ready) {
      const code = await Promise.race([serverExited, sleep(1000).then(() => 'timeout')]);
      last = failedAttempt({ attempt, scenario, info, port, clientCommand, serverCommand, server: { code, out: Buffer.concat(serverOut), err: Buffer.concat(serverErr) }, reason: 'the server did not start listening' });
      if (retry === 2) break;
      continue;
    }

    const client = await runProcess(info.path, clientArgs(port), { cwd: workdir, timeoutMs, stdin: '' });
    if (server.exitCode === null) server.kill('SIGTERM');
    const serverCode = await Promise.race([serverExited, sleep(2000).then(() => { server.kill('SIGKILL'); return null; })]);

    const combined = Buffer.concat([client.stdout, Buffer.from('\n--- stderr ---\n'), client.stderr]);
    const text = combined.toString('utf8');
    const observed = parseClientOutput(text);
    const connectionRefused = /Connection refused|connect:errno=111/i.test(text);
    last = {
      attempt,
      command: clientCommand,
      server_command: serverCommand,
      port,
      duration_ms: client.duration_ms,
      exit_code: client.exit_code,
      timed_out: client.timed_out,
      succeeded: client.exit_code === 0 && observed.established === true && observed.protocol === 'TLSv1.3' && observed.verification === 'OK',
      observed,
      observed_lines: observed.observed_lines,
      output_sha256: sha256(combined),
      output_bytes: combined.length,
      server: {
        exit_code: serverCode,
        output_sha256: sha256(Buffer.concat([Buffer.concat(serverOut), Buffer.concat(serverErr)])),
        output_bytes: Buffer.concat(serverOut).length + Buffer.concat(serverErr).length
      }
    };
    if (keepLogsDir) {
      fs.mkdirSync(keepLogsDir, { recursive: true });
      fs.writeFileSync(path.join(keepLogsDir, `${scenario.id}-attempt-${attempt}.client.log`), combined);
      fs.writeFileSync(path.join(keepLogsDir, `${scenario.id}-attempt-${attempt}.server.log`), Buffer.concat([Buffer.concat(serverOut), Buffer.concat(serverErr)]));
    }
    if (!connectionRefused) break;
  }
  return last;
}

function failedAttempt({ attempt, scenario, info, port, clientCommand, serverCommand, server, reason }) {
  return {
    attempt,
    command: clientCommand,
    server_command: serverCommand,
    port,
    duration_ms: 0,
    exit_code: null,
    timed_out: false,
    succeeded: false,
    observed: { established: false, protocol: null, cipher: null, verification: null, group: null, group_id: null, alert: null, peer_signature_type: null, observed_lines: [] },
    observed_lines: [],
    output_sha256: sha256(Buffer.alloc(0)),
    output_bytes: 0,
    error: reason,
    server: { exit_code: server.code, output_sha256: sha256(Buffer.concat([server.out, server.err])), output_bytes: server.out.length + server.err.length }
  };
}

module.exports = { runScenario };
