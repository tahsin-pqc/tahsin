// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Fast-check properties cover the same untrusted formats as scripts/fuzz-parsers.js.
// The existing mutation fuzzer and its smoke/regression tests remain untouched.
const test = require('node:test');
const assert = require('node:assert/strict');
const fc = require('fast-check');
const fs = require('node:fs');
const path = require('node:path');
const { M } = require('./helpers');

const parse = M.parsers.parseSource;
const SEED = 20261212;
const RUNS = 30;
const fcOptions = { seed: SEED, numRuns: RUNS, endOnFailure: true };
const token = fc.stringMatching(/^[A-Za-z][A-Za-z0-9_-]{5,30}$/).filter(value => !['cipherlist_standard', 'TLS1_2'].includes(value));

function outputShapeAndStable(text, parseImpl = parse) {
  const first = parseImpl(text);
  const second = parseImpl(text);
  assert.ok(first && typeof first.mode === 'string');
  assert.ok(Array.isArray(first.items));
  assert.ok(Array.isArray(first.warnings));
  assert.ok(Array.isArray(first.errors));
  assert.deepEqual(second, first, 'same input must produce the same parse result');
  return first;
}

function hasNamedFinding(text, name, mode, parseImpl = parse) {
  const r = outputShapeAndStable(text, parseImpl);
  assert.equal(r.mode, mode, `expected ${mode}, got ${r.mode}`);
  assert.ok(r.items.some(item => item.text === name), `expected finding ${name}`);
}

function proveFindingsMutationIsCaught(property) {
  const broken = text => ({ ...parse(text), items: [] });
  const result = fc.check(fc.property(property.arbitrary, x => property.check(x, broken)), fcOptions);
  assert.equal(result.failed, true, 'deliberately dropping all findings must falsify this property');
}

const cbomArbitrary = fc.integer({ min: 2048, max: 8192 }).map(bits => {
  const name = `RSA-${bits}`;
  return {
    text: JSON.stringify({
      bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
      components: [{ type: 'cryptographic-asset', name,
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'pke' } } }]
    }),
    name
  };
});

const nmapArbitrary = token.map(name => ({
  name,
  text: `<nmaprun><host><address addr="192.0.2.1"/><ports><port protocol="tcp" portid="443"><state state="open"/><service name="https" tunnel="ssl"/><script id="ssl-enum-ciphers"><table key="TLSv1.2"><table key="ciphers"><table><elem key="name">${name}</elem></table></table></table></script></port></ports></host></nmaprun>`
}));

const testsslJsonArbitrary = fc.constantFrom('AES-256', 'CHACHA20-POLY1305', 'ECDHE-RSA-AES128-GCM-SHA256').map(name => ({
  name,
  text: JSON.stringify([
    { id: 'cipherlist_standard', finding: [name, 'TLS_AES_128_GCM_SHA256'] },
    { id: 'TLS1_2', finding: 'offered' }
  ])
}));

const testsslTextArbitrary = fc.constantFrom('TLS_AES_256_GCM_SHA384', 'ECDHE-RSA-AES128-GCM-SHA256', 'Cipher suite: AES-256-GCM-SHA384').map(name => ({
  name,
  text: `Testing protocols via sockets except NPN+ALPN\n TLS 1.2 ECDHE-RSA-AES256-GCM-SHA384\n TLS 1.3 TLS_AES_128_GCM_SHA256\n${name}\n`
}));

const pemFiles = fs.readdirSync(path.join(__dirname, 'fixtures', 'certs'))
  .filter(name => name.endsWith('.crt'))
  .map(name => path.join(__dirname, 'fixtures', 'certs', name));
const pemArbitrary = fc.constantFrom(...pemFiles).map(file => ({ text: fs.readFileSync(file, 'utf8'), file }));

const tlsConfigArbitrary = fc.constantFrom('TLSv1.2', 'TLSv1.3').map(version => ({
  name: version,
  text: `ssl_protocols ${version};\nssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\n`
}));

const sshConfigArbitrary = fc.constantFrom('curve25519-sha256', 'diffie-hellman-group14-sha256', 'ecdh-sha2-nistp256').map(name => ({
  name,
  text: `Host *\n  KexAlgorithms ${name}\n  Ciphers aes128-gcm@openssh.com\n`
}));

const surfaceProperties = [
  {
    label: 'CycloneDX / CBOM JSON', arbitrary: cbomArbitrary,
    check: (x, impl = parse) => hasNamedFinding(x.text, x.name, 'cbom', impl)
  },
  {
    label: 'nmap XML', arbitrary: nmapArbitrary,
    check: (x, impl = parse) => hasNamedFinding(x.text, x.name, 'nmap-xml', impl)
  },
  {
    label: 'testssl JSON', arbitrary: testsslJsonArbitrary,
    check: (x, impl = parse) => hasNamedFinding(x.text, x.name, 'testssl-json', impl)
  },
  {
    label: 'testssl text', arbitrary: testsslTextArbitrary,
    check: (x, impl = parse) => {
      const r = outputShapeAndStable(x.text, impl);
      assert.ok(['scan', 'list'].includes(r.mode));
      assert.ok(r.items.some(item => item.text === x.name), `expected finding ${x.name}`);
    }
  },
  {
    label: 'PEM certificate', arbitrary: pemArbitrary,
    check: (x, impl = parse) => {
      const r = outputShapeAndStable(x.text, impl);
      assert.equal(r.mode, 'x509-pem');
      assert.ok(r.items.length > 0, `expected certificate-derived algorithm from ${path.basename(x.file)}`);
    }
  },
  {
    label: 'OpenSSL / TLS config', arbitrary: tlsConfigArbitrary,
    check: (x, impl = parse) => hasNamedFinding(x.text, x.name, 'tls-config', impl)
  },
  {
    label: 'SSH config', arbitrary: sshConfigArbitrary,
    check: (x, impl = parse) => hasNamedFinding(x.text, x.name, 'ssh-audit', impl)
  }
];

for (const property of surfaceProperties) {
  test(`fast-check: ${property.label} yields stable findings`, () => {
    fc.assert(fc.property(property.arbitrary, x => property.check(x)), fcOptions);
    proveFindingsMutationIsCaught(property);
  });
}

test('fast-check: private-key blocks are always rejected', () => {
  const property = fc.property(
    fc.record({
      prefix: fc.string({ maxLength: 80 }),
      label: fc.constantFrom('PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY'),
      suffix: fc.string({ maxLength: 80 })
    }),
    ({ prefix, label, suffix }) => {
      const text = `${prefix}\n-----BEGIN ${label}-----\nQUJDREVGR0g=\n-----END ${label}-----\nRSA-2048\n${suffix}`;
      const r = outputShapeAndStable(text);
      assert.ok(r.errors.includes('secret'), JSON.stringify(r.errors));
      assert.equal(r.items.length, 0);
    }
  );
  fc.assert(property, fcOptions);
  const mutant = text => {
    const r = parse(text);
    return { ...r, errors: r.errors.filter(error => error !== 'secret') };
  };
  const mutation = fc.check(fc.property(
    fc.constant('-----BEGIN PRIVATE KEY-----\nQUJDREVGR0g=\n-----END PRIVATE KEY-----\nRSA-2048'),
    text => assert.ok(outputShapeAndStable(text, mutant).errors.includes('secret'))
  ), fcOptions);
  assert.equal(mutation.failed, true, 'removing the secret refusal must falsify this property');
});

test('fast-check: dangerous JSON keys never pollute Object.prototype', () => {
  const arbitrary = fc.constantFrom('__proto__', 'constructor', 'prototype').map(key =>
    JSON.stringify({
      bomFormat: 'CycloneDX', specVersion: '1.6', version: 1,
      [key]: { pollutedByInput: true },
      components: [{
        type: 'cryptographic-asset', name: 'RSA-2048',
        [key]: { pollutedByInput: true },
        cryptoProperties: { assetType: 'algorithm', algorithmProperties: { primitive: 'pke' } }
      }]
    })
  );
  const safeCheck = (text, parseImpl = parse) => {
    const before = Object.getOwnPropertyNames(Object.prototype).sort();
    outputShapeAndStable(text, parseImpl);
    assert.deepEqual(Object.getOwnPropertyNames(Object.prototype).sort(), before);
    assert.equal(Object.prototype.pollutedByInput, undefined);
  };
  fc.assert(fc.property(arbitrary, text => safeCheck(text)), fcOptions);
  const mutant = text => {
    const r = parse(text);
    Object.prototype.pollutedByInput = true;
    return r;
  };
  const mutation = fc.check(fc.property(arbitrary, text => {
    try { safeCheck(text, mutant); }
    finally { delete Object.prototype.pollutedByInput; }
  }), fcOptions);
  delete Object.prototype.pollutedByInput;
  assert.equal(mutation.failed, true, 'a prototype-polluting mutation must falsify this property');
});

test('fast-check: bounded parser input stays below the time budget', () => {
  const arbitrary = fc.string({ maxLength: 1200 }).map(noise => `TLSv1.2\nRSA-2048\n${noise}`);
  const withinBudget = (text, parseImpl = parse) => {
    const started = performance.now();
    const r = outputShapeAndStable(text, parseImpl);
    assert.ok(r.items.some(item => item.text === 'RSA-2048'));
    assert.ok(performance.now() - started < 1000, 'two bounded-size parses exceeded one second');
  };
  fc.assert(fc.property(arbitrary, text => withinBudget(text)), fcOptions);
  const slow = text => {
    const started = performance.now();
    while (performance.now() - started < 1100) { /* deliberate slow-parser mutant */ }
    return parse(text);
  };
  const mutation = fc.check(fc.property(fc.constant('TLSv1.2\nRSA-2048'), text => withinBudget(text, slow)), {
    seed: SEED, numRuns: 1, endOnFailure: true
  });
  assert.equal(mutation.failed, true, 'a slow-parser mutation must falsify the time property');
});
