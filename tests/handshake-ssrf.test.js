// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The Vercel handshake function takes a host from the caller and connects to it. These tests hold the
// boundary that stops it being an SSRF: a name is resolved first, every answer must be a public address,
// and the connection is pinned to the address that was checked. No test opens a socket.
const test = require('node:test');
const assert = require('node:assert');
const path = require('node:path');
const H = require(path.join(__dirname, '..', 'worker', 'vercel', 'api', 'handshake.js')).__test;

test('the address rule refuses private, loopback, link-local and metadata ranges', () => {
  const blocked = [
    '0.0.0.0', '10.0.0.5', '10.255.255.254', '100.64.1.1', '127.0.0.1', '127.9.9.9',
    '169.254.169.254', '169.254.1.1', '172.16.0.1', '172.31.255.255', '192.0.0.1',
    '192.168.0.1', '198.18.0.1', '198.51.100.7', '203.0.113.9', '224.0.0.1', '255.255.255.255',
    '::', '::1', 'fc00::1', 'fd12:3456::1', 'fe80::1', 'ff02::1', '2001:db8::1',
    '::ffff:10.0.0.1', '::ffff:169.254.169.254', '::ffff:127.0.0.1', '64:ff9b::a00:1',
    'not-an-address', '', '1.2.3', '1.2.3.4.5', '256.1.1.1',
  ];
  for (const a of blocked) assert.strictEqual(H.isPublicAddress(a), false, a + ' must be refused');
});

test('the address rule allows ordinary public addresses', () => {
  for (const a of ['93.184.216.34', '1.1.1.1', '8.8.8.8', '2606:2800:220:1:248:1893:25c8:1946', '2a00:1450:4001:80f::200e']) {
    assert.strictEqual(H.isPublicAddress(a), true, a + ' must be allowed');
  }
});

test('the host rule refuses IP literals and reserved names before any lookup', () => {
  for (const h of ['127.0.0.1', '10.0.0.1', '169.254.169.254', '[::1]', 'localhost', 'printer.local', 'svc.internal', 'x.test', 'x.invalid', 'abc']) {
    assert.strictEqual(H.isDnsName(h), false, h + ' must be refused as a name');
  }
  for (const h of ['example.com', 'www.tahsin-pqc.github.io', 'a-b.co.uk']) {
    assert.strictEqual(H.isDnsName(h), true, h + ' must be accepted as a name');
  }
});

test('a public-looking name that resolves to a private address is refused', async () => {
  const lookup = { lookup: async () => [{ address: '10.0.0.5', family: 4 }] };
  const r = await H.checkAddress('169.254.169.254.nip.io', lookup);
  assert.strictEqual(r.ok, false);
  assert.match(r.reason, /will not connect to/);
});

test('a name resolving to the cloud metadata address is refused', async () => {
  const r = await H.checkAddress('metadata.example.com', { lookup: async () => [{ address: '169.254.169.254', family: 4 }] });
  assert.strictEqual(r.ok, false);
});

test('one private answer among public ones is enough to refuse', async () => {
  const r = await H.checkAddress('rebind.example.com', { lookup: async () => [
    { address: '93.184.216.34', family: 4 },
    { address: '192.168.1.10', family: 4 },
  ] });
  assert.strictEqual(r.ok, false);
  assert.match(r.reason, /will not connect to/);
});

test('a probe of a name that resolves inward is refused, not merely discouraged', async () => {
  // If the guard failed, this call would try to open a TLS socket to 127.0.0.1 and the test would hang
  // or fail on the connection instead of returning a refusal.
  const r = await H.probeHost('loopback.example.com', { lookup: async () => [{ address: '127.0.0.1', family: 4 }] });
  assert.strictEqual(r.refused, true);
  assert.match(r.reason, /will not connect to/);
  assert.strictEqual(r.per_version, undefined);
});

test('a name that does not resolve is refused rather than probed', async () => {
  const r = await H.probeHost('nx.example.com', { lookup: async () => { const e = new Error('nope'); e.code = 'ENOTFOUND'; throw e; } });
  assert.strictEqual(r.refused, true);
  assert.match(r.reason, /did not resolve/);
});

test('the certificate chain length is bounded', () => {
  assert.ok(Number.isInteger(H.MAX_CHAIN) && H.MAX_CHAIN > 0 && H.MAX_CHAIN <= 16, 'chain cap must be a small positive integer');
});

// The headers probe follows redirects, so a hop is a destination the caller did not choose. It uses the
// same guard on every hop.
const HS = require(path.join(__dirname, '..', 'worker', 'vercel', 'api', 'headers.js')).__test;

test('the headers probe refuses a name that resolves inward, before it connects', async () => {
  const r = await HS.probeHost('inward.example.com', { lookup: async () => [{ address: '10.0.0.5', family: 4 }] });
  assert.strictEqual(r.refused, true);
  assert.match(r.reason, /will not connect to/);
});

test('the headers probe refuses the metadata address', async () => {
  const r = await HS.probeHost('meta.example.com', { lookup: async () => [{ address: '169.254.169.254', family: 4 }] });
  assert.strictEqual(r.refused, true);
});

test('the headers probe refuses a name that does not resolve', async () => {
  const r = await HS.probeHost('nx.example.com', { lookup: async () => { const e = new Error('nope'); e.code = 'ENOTFOUND'; throw e; } });
  assert.strictEqual(r.refused, true);
  assert.match(r.reason, /did not resolve/);
});

test('the address rule refuses cloud metadata addresses that look public', () => {
  for (const a of ['168.63.129.16', '169.254.169.254', '100.100.100.200', '192.0.0.192']) {
    assert.strictEqual(H.isPublicAddress(a), false, a + ' is a metadata service and must be refused');
  }
});

test('IPv6 is allowed by range, so special-purpose and 6to4 forms are refused', () => {
  for (const a of ['2002:0a00:0001::1', 'fd00:ec2::254', '2001:0000:4136:e378::1', '2001:db8::1', '::ffff:93.184.216.34']) {
    assert.strictEqual(H.isPublicAddress(a), false, a + ' must be refused');
  }
  assert.strictEqual(H.isPublicAddress('2606:2800:220:1:248:1893:25c8:1946'), true);
});
