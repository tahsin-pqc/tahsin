// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Two copies of one control: the destination guard the Vercel function runs, and the copy the Cloudflare
// Worker carries because a Worker pasted into a dashboard cannot import a file. Two layers that disagree
// about what counts as a public address is the defect this test exists to prevent, so it compares the
// text byte for byte and then runs both copies over the same addresses.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), vm = require('node:vm');
const root = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(root, f), 'utf8');

function block(file) {
  const src = read(file);
  const begin = src.indexOf('// GUARD-BEGIN');
  const end = src.indexOf('// GUARD-END');
  assert.ok(begin !== -1 && end > begin, file + ' has no GUARD-BEGIN/GUARD-END markers');
  return src.slice(begin, end + '// GUARD-END'.length);
}

const VERCEL = 'worker/vercel/api/_ssrf.js';
const WORKER = 'worker/handshake.js';

test('the worker carries the guard byte for byte', () => {
  assert.equal(block(WORKER), block(VERCEL),
    'worker/handshake.js and worker/vercel/api/_ssrf.js disagree about the destination guard');
});

test('the copied block needs no import, and the one part that does stays out of it', () => {
  const b = block(VERCEL);
  assert.ok(!/require\(/.test(b), 'the block requires a module, so a Worker cannot carry it unchanged');
  assert.ok(!/\bdns\./.test(b), 'the block uses node:dns, which a Worker does not have');
  assert.ok(/function isIp\(/.test(b), 'the block lost the import-free address-family check');
  // resolvePublic needs node:dns, so it must stay outside the markers: a reader of the worker copy should
  // not be shown a resolve-and-pin step that a Worker cannot perform.
  const src = read(VERCEL);
  assert.ok(src.indexOf('async function resolvePublic') > src.indexOf('// GUARD-END'),
    'resolvePublic moved inside the copied block');
});

test('both copies classify the same addresses the same way', () => {
  // The worker copy runs with no node:net in scope, which is its real situation; the Vercel copy runs with
  // net.isIP. Same verdicts on both paths is what makes the copy a guard rather than a lookalike.
  // Each copy runs in the environment it really runs in: the Vercel one with node:net in scope, the worker
  // one without it, which is why the block carries its own address-family fallback.
  const net = require('node:net');
  const worker = vm.runInContext(block(WORKER) + '\n;({ classifyIp });', vm.createContext({}));
  const vercel = vm.runInContext(block(VERCEL) + '\n;({ classifyIp });', vm.createContext({ net }));
  const table = ['8.8.8.8', '1.1.1.1', '10.0.0.1', '172.16.5.4', '192.168.1.1', '127.0.0.1', '0.0.0.0',
    '169.254.169.254', '168.63.129.16', '100.100.100.200', '224.0.0.1', '240.0.0.1', '198.18.0.1',
    '01.2.3.4', '256.1.1.1', '8.8.8', '::1', '::', 'fe80::1', 'fc00::1', 'fd00:ec2::254', '2001:db8::1',
    '2002::1', '64:ff9b::1.2.3.4', '::ffff:127.0.0.1', '2606:4700::1111', 'example.com', '', 'not an ip'];
  const bad = table.filter(a => JSON.stringify(worker.classifyIp(a)) !== JSON.stringify(vercel.classifyIp(a)));
  assert.deepEqual(bad, [], 'the two copies disagree about: ' + bad.join(', '));
  // And the verdicts themselves: public stays public, everything else is refused.
  for (const a of ['8.8.8.8', '1.1.1.1', '2606:4700::1111']) assert.equal(vercel.classifyIp(a).ok, true, a);
  for (const a of ['10.0.0.1', '169.254.169.254', '127.0.0.1', '::1', 'fd00:ec2::254', '01.2.3.4', 'example.com']) {
    assert.equal(vercel.classifyIp(a).ok, false, a);
  }
});

test('the worker actually calls the rule, and says what it cannot check', () => {
  const src = read(WORKER);
  const after = src.slice(src.indexOf('// GUARD-END'));
  assert.ok(/classifyIp\(/.test(after), 'the worker copies the guard but never calls it');
  assert.ok(!/from 'node:dns'|require\('node:dns'\)/.test(src), 'the worker imports node:dns, which it does not have');
  assert.ok(/cannot see the address it connected to|cannot: node:dns is not there/.test(src),
    'the worker no longer says which half of the rule it cannot apply');
});
