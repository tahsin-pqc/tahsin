// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
'use strict';
// The worker is an ES module for Cloudflare, so it cannot be imported here; the host check is
// read out of it and exercised directly. It is the one part of the worker that decides what the
// edge will connect to, so it is the part worth a test.
const test = require('node:test'), assert = require('node:assert'), fs = require('node:fs'), path = require('node:path');
const src = fs.readFileSync(path.join(__dirname, '..', 'worker', 'handshake.js'), 'utf8');
const body = src.match(/function isDnsName[\s\S]*?\n}\n/);
const isDnsName = new Function(body[0] + '; return isDnsName;')();

test('worker: host must be a DNS name, not a URL, a port, a path or an IP address', () => {
  for (const ok of ['example.com', 'sub.example.co.uk', 'tahsin-pqc.github.io', 'a-b.example.com']) {
    assert.equal(isDnsName(ok), true, ok + ' should be accepted');
  }
  for (const bad of ['https://example.com', 'example.com:443', 'example.com/path', '1.2.3.4', 'localhost',
    '-bad.com', 'bad-.com', 'exa mple.com', 'example..com', 'user@example.com', '::1', '']) {
    assert.equal(isDnsName(bad), false, JSON.stringify(bad) + ' should be refused');
  }
});
