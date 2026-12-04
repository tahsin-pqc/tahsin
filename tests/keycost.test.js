// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Tests for the real-key Shor cost estimate (src/keycost.js).
// The key fixtures under tests/fixtures/pubkeys/ are public keys and certificates only; the matching
// private keys were generated in a temporary directory and deleted, and are not in this repository.
// Every expected number below is either read from the key itself (size, curve) or taken from the
// published model in src/equations.js, which has its own tests against the cited papers.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const M = require('../src/index.js');
const K = M.keycost;
const fx = n => fs.readFileSync(path.join(__dirname, 'fixtures', 'pubkeys', n), 'utf8');
const fxb = n => new Uint8Array(fs.readFileSync(path.join(__dirname, 'fixtures', 'pubkeys', n)));
const read = n => K.analyse({ text: fx(n) });

// --- a tiny DER writer, only for the shapes no key generator here produces (DSA, PQC, odd curves) ---
const TLV = (tag, body) => {
  const len = body.length;
  const head = len < 128 ? Buffer.from([tag, len])
    : len < 256 ? Buffer.from([tag, 0x81, len])
      : Buffer.from([tag, 0x82, (len >> 8) & 255, len & 255]);
  return Buffer.concat([head, Buffer.from(body)]);
};
const oidBytes = s => Buffer.from(s.split('.').reduce((acc, part, i) => {
  if (i === 0) return [40 * +part];
  return acc;
}, []).concat([]));
// encode an OID from its dotted string (first two arcs combined, base-128 for the rest)
function encOid(dotted) {
  const p = dotted.split('.').map(Number), out = [40 * p[0] + p[1]];
  for (const v of p.slice(2)) {
    const st = []; let x = v;
    do { st.unshift(x & 0x7f); x = Math.floor(x / 128); } while (x > 0);
    st.forEach((b, i) => out.push(i === st.length - 1 ? b : b | 0x80));
  }
  return TLV(0x06, out);
}
const spki = (algOid, params, keyBytes) => TLV(0x30, Buffer.concat([
  TLV(0x30, params ? Buffer.concat([encOid(algOid), params]) : encOid(algOid)),
  TLV(0x03, Buffer.concat([Buffer.from([0]), Buffer.from(keyBytes || [0x04, 1, 2, 3])]))
]));
const b64 = buf => buf.toString('base64').match(/.{1,64}/g).join('\n');
const pem = (label, buf) => '-----BEGIN ' + label + '-----\n' + b64(buf) + '\n-----END ' + label + '-----\n';

test('sha256 matches the published test vectors', () => {
  const enc = s => new TextEncoder().encode(s);
  assert.equal(K.hex(K.sha256(enc(''))), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(K.hex(K.sha256(enc('abc'))), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
  assert.equal(K.hex(K.sha256(enc('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq'))),
    '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1');
});

test('reads RSA-2048 as a certificate, an SPKI and a PKCS#1 key, all one key', () => {
  const cert = read('rsa2048-cert.pem'), pub = read('rsa2048-pub.pem'), p1 = read('rsa2048-pkcs1.pem');
  for (const r of [cert, pub, p1]) {
    assert.ok(r.ok, JSON.stringify(r));
    assert.equal(r.key.alg, 'RSA');
    assert.equal(r.key.bits, 2048);
    assert.equal(r.key.exponent, 65537);
  }
  assert.equal(cert.key.source, 'certificate');
  assert.equal(cert.key.cn, 'Tahsin Test RSA 2048');
  assert.equal(pub.key.source, 'public-key');
  assert.equal(p1.key.source, 'pkcs1');
  // the same key in three encodings is one identity
  assert.equal(cert.key.fingerprint, pub.key.fingerprint);
  assert.equal(cert.key.fingerprint, p1.key.fingerprint);
  assert.match(cert.key.fingerprint, /^SHA-256:([0-9A-F]{2}:){31}[0-9A-F]{2}$/);
});

test('reads DER bytes as well as PEM text', () => {
  const cert = K.analyse({ bytes: fxb('rsa2048-cert.der') });
  assert.ok(cert.ok); assert.equal(cert.key.bits, 2048); assert.equal(cert.key.source, 'certificate');
  const ec = K.analyse({ bytes: fxb('p256-pub.der') });
  assert.ok(ec.ok); assert.equal(ec.key.alg, 'ECDSA'); assert.equal(ec.key.curve, 'P-256');
});

test('reads ECDSA curves and reports the curve name and field size', () => {
  const cases = [['p256-pub.pem', 'P-256', 256], ['p256-cert.pem', 'P-256', 256], ['p384-pub.pem', 'P-384', 384], ['secp256k1-pub.pem', 'secp256k1', 256]];
  for (const [f, curve, bits] of cases) {
    const r = read(f);
    assert.ok(r.ok, f + ' ' + JSON.stringify(r));
    assert.equal(r.key.alg, 'ECDSA', f);
    assert.equal(r.key.curve, curve, f);
    assert.equal(r.key.bits, bits, f);
  }
  assert.equal(read('p256-cert.pem').key.cn, 'Tahsin Test P-256');
});

test('reads a certificate request and its subject', () => {
  const r = read('rsa2048-csr.pem');
  assert.ok(r.ok, JSON.stringify(r));
  assert.equal(r.key.source, 'request');
  assert.equal(r.key.bits, 2048);
  assert.equal(r.key.cn, 'Tahsin Test CSR');
  assert.equal(r.estimate.toffoli, 5.20e12);
});

test('reads Ed25519 as a 255-bit curve', () => {
  const r = read('ed25519-pub.pem');
  assert.ok(r.ok); assert.equal(r.key.alg, 'Ed25519'); assert.equal(r.key.bits, 255);
  assert.equal(r.estimate.qubitsBasis, 'closed-form');
  assert.equal(r.estimate.toffoliBasis, 'scaled');
});

test('tabulated sizes give the paper\'s numbers, with the paper named', () => {
  const want = [
    ['rsa2048-pub.pem', 4098, 5.20e12], ['rsa3072-pub.pem', 6146, 1.86e13],
    ['p256-pub.pem', 2330, 1.26e11], ['p384-pub.pem', 3484, 4.52e11]
  ];
  for (const [f, q, t] of want) {
    const r = read(f);
    assert.equal(r.estimate.qubits, q, f);
    assert.equal(r.estimate.toffoli, t, f);
    assert.equal(r.estimate.qubitsBasis, 'table', f);
    assert.equal(r.estimate.toffoliBasis, 'table', f);
    assert.equal(r.estimate.model.url, 'https://arxiv.org/abs/1706.06752');
    assert.equal(r.estimate.model.year, 2017);
  }
});

test('a size the paper does not tabulate is scaled and labelled as scaled', () => {
  const r = read('rsa4096-pub.pem');
  assert.ok(r.ok); assert.equal(r.key.bits, 4096);
  assert.equal(r.estimate.qubitsBasis, 'closed-form');
  assert.equal(r.estimate.qubits, 2 * 4096 + 2);          // the closed form that reproduces the paper's rows
  assert.equal(r.estimate.toffoliBasis, 'scaled');
  assert.equal(r.estimate.anchorLabel, 'RSA-3072');        // nearest tabulated row
  const expected = 1.86e13 * Math.pow(4096 / 3072, 3);
  assert.ok(Math.abs(r.estimate.toffoli - expected) < 1e6);
  assert.ok(r.estimate.toffoli > 1.86e13, 'a larger key must cost more');
  // and the closed form reproduces every tabulated row exactly
  for (const [bits, q] of [[1024, 2050], [2048, 4098], [3072, 6146]]) assert.equal(2 * bits + 2, q);
});

test('physical estimates appear only for RSA-2048, with their assumptions and years', () => {
  const r = read('rsa2048-pub.pem');
  assert.equal(r.estimate.physical.length, 2);
  const ids = r.estimate.physical.map(p => p.id).sort();
  assert.deepEqual(ids, ['gidney-2025', 'gidney-ekera-2019']);
  const ge = r.estimate.physical.find(p => p.id === 'gidney-ekera-2019');
  assert.equal(ge.qubits, '20,000,000'); assert.equal(ge.time, '8 hours');
  assert.equal(ge.year, 2019); assert.ok(ge.url.includes('1905.09749'));
  assert.equal(ge.assumptions.length, 1);
  assert.ok(ge.assumptions[0].en.includes('10^-3'));
  assert.ok(ge.assumptions[0].ar.length > 10);
  for (const f of ['rsa3072-pub.pem', 'p256-pub.pem']) {
    const o = read(f);
    assert.equal(o.estimate.physical.length, 0, f);
    assert.equal(o.estimate.physicalNote, 'no-published-physical', f);
  }
});

test('classical and quantum-effective strength come from the site model', () => {
  assert.equal(read('rsa2048-pub.pem').estimate.classical, 112);
  assert.equal(read('rsa3072-pub.pem').estimate.classical, 128);
  assert.equal(read('p256-pub.pem').estimate.classical, 128);
  assert.equal(read('p384-pub.pem').estimate.classical, 192);
  for (const f of ['rsa2048-pub.pem', 'p256-pub.pem', 'ed25519-pub.pem']) assert.equal(read(f).estimate.quantum, 0, f);
});

test('a same-size curve the paper does not list says so', () => {
  const r = read('secp256k1-pub.pem');
  assert.ok(r.estimate.sizeNote, 'expected a note for secp256k1');
  assert.ok(r.estimate.sizeNote.en.includes('P-256'));
  assert.equal(read('p256-pub.pem').estimate.sizeNote, null);
});

test('refuses a private key without reading it', () => {
  const fake = '-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEA\n-----END PRIVATE KEY-----\n';
  for (const label of ['PRIVATE KEY', 'RSA PRIVATE KEY', 'EC PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'OPENSSH PRIVATE KEY']) {
    const r = K.analyse({ text: fake.replace('PRIVATE KEY', label) });
    assert.equal(r.ok, false);
    assert.equal(r.error, 'private-key', label);
  }
});

test('refuses what it cannot price, by name', () => {
  const dsa = pem('PUBLIC KEY', spki('1.2.840.10040.4.1'));
  assert.equal(K.analyse({ text: dsa }).error, 'dsa');
  const pqc = pem('PUBLIC KEY', spki('2.16.840.1.101.3.4.3.18'));
  const r = K.analyse({ text: pqc });
  assert.equal(r.ok, false); assert.equal(r.error, 'pqc'); assert.equal(r.detail, 'ML-DSA-65');
  const odd = pem('PUBLIC KEY', spki('1.2.840.10045.2.1', encOid('1.3.132.0.99')));
  const u = K.analyse({ text: odd });
  assert.equal(u.ok, false); assert.equal(u.error, 'unknown-curve'); assert.ok(u.detail.includes('1.3.132.0.99'));
  assert.equal(K.analyse({ text: 'hello world' }).error, 'no-pem');
  assert.equal(K.analyse({ text: '' }).error, 'empty');
  assert.equal(K.analyse({ text: '-----BEGIN CERTIFICATE-----\nAAAA\n' }).error, 'bad-pem');
  assert.equal(K.analyse({ bytes: new Uint8Array(70000) }).error, 'too-large');
  assert.equal(K.analyse({ bytes: new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x05]) }).error, 'not-a-key');
});

test('an RSA key whose modulus or exponent is not usable is refused', () => {
  const int = (n, len) => { const b = Buffer.alloc(len); b.writeUIntBE(n, len - 1, 1); return TLV(0x02, b); };
  const even = TLV(0x30, Buffer.concat([TLV(0x02, Buffer.concat([Buffer.from([0x40]), Buffer.alloc(255, 0x10), Buffer.from([0x02])])), TLV(0x02, [0x01, 0x00, 0x01])]));
  const r1 = K.analyse({ bytes: spki('1.2.840.113549.1.1.1', null, even) });
  assert.equal(r1.ok, false); assert.equal(r1.error, 'bad-modulus');
  const tiny = TLV(0x30, Buffer.concat([TLV(0x02, Buffer.concat([Buffer.from([0x40]), Buffer.alloc(31, 0x11), Buffer.from([0x01])])), TLV(0x02, [0x01, 0x00, 0x01])]));
  const r2 = K.analyse({ bytes: spki('1.2.840.113549.1.1.1', null, tiny) });
  assert.equal(r2.ok, false); assert.equal(r2.error, 'range');
});

test('e=3 is priced but flagged', () => {
  const n = Buffer.concat([Buffer.from([0x40]), Buffer.alloc(255, 0x11), Buffer.from([0x01])]);
  const k = TLV(0x30, Buffer.concat([TLV(0x02, n), TLV(0x02, [0x03])]));
  const r = K.analyse({ bytes: spki('1.2.840.113549.1.1.1', null, k) });
  assert.ok(r.ok); assert.equal(r.key.exponent, 3); assert.deepEqual(r.key.warnings, ['exponent-3']);
});

test('the exports carry the numbers, the sources and the "not a measurement" line', () => {
  const r = read('rsa2048-pub.pem');
  const json = JSON.parse(K.toJSON(r));
  assert.equal(json.estimate.logicalQubits, 4098);
  assert.equal(json.estimate.toffoliGates, 5.20e12);
  assert.equal(json.key.bits, 2048);
  assert.ok(json.estimate.model.cite.includes('Roetteler'));
  assert.ok(json.disclaimer.includes('not a measurement'));
  assert.ok(json.generated.match(/^\d{4}-\d\d-\d\dT/));

  const csv = K.toCSV(r, 'en');
  assert.ok(csv.startsWith('\ufeff'));
  assert.ok(csv.includes('Logical qubits'));
  assert.ok(csv.includes('"4,098"'));
  assert.ok(csv.includes('Roetteler'));
  assert.ok(csv.includes('not a measurement'));
  assert.ok(K.toCSV(r, 'ar').includes('كيوبتات منطقية'));
  // a CSV cell can never start with a formula character
  for (const line of csv.split('\r\n')) assert.ok(!/^[=+\-@]/.test(line), 'formula-looking cell: ' + line);

  const html = K.toHTML(r, 'en');
  assert.ok(html.startsWith('<!doctype html>'));
  assert.ok(html.includes('Content-Security-Policy'));
  assert.ok(html.includes('4,098') && html.includes('5.20 x 10^12'));
  assert.ok(html.includes('1706.06752'));
  assert.ok(html.includes(r.key.fingerprint));
  assert.ok(K.toHTML(r, 'ar').includes('dir="rtl"'));

  const scaled = read('rsa4096-pub.pem');
  assert.ok(K.toCSV(scaled, 'en').includes('scaled cubically from RSA-3072'));
  assert.ok(K.toHTML(scaled, 'en').includes('scaled cubically from RSA-3072'));
});

test('exports keep the physical assumptions and never leak a raw source id', () => {
  const r = read('rsa2048-cert.pem');
  const html = K.toHTML(r, 'en');
  assert.ok(html.includes('Published physical estimates'));
  // both published estimates' hardware assumptions travel with the file
  assert.ok(html.includes('0.1% gate error'));
  assert.ok(html.includes('control-system reaction time') || html.includes('reaction time'));
  assert.ok(html.includes('20,000,000'));
  // a reader of the CSV never sees an internal id where a citation belongs
  const csv = K.toCSV(r, 'en');
  assert.ok(!/roetteler-2017|gidney-\d/.test(csv), 'raw source id in CSV');
  // at the reference size the ratio row is meaningless and is left out
  assert.ok(!csv.includes('Ratio to RSA-2048'));
  assert.ok(!html.includes('Ratio to the RSA-2048 estimate'));
  // an EC key below the reference still states the ratio, in words a reader can use
  const ec = read('p256-pub.pem');
  assert.ok(K.toCSV(ec, 'en').includes('1/41'));
  assert.ok(K.toHTML(ec, 'en').includes('1/41'));
});

test('a published time shows in one language at a time', () => {
  const r = read('rsa2048-cert.pem');
  const times = r.estimate.rows.filter(x => x.id.indexOf('physical-time') === 0);
  assert.equal(times.length, 2);
  for (const t of times) {
    assert.equal(typeof t.display, 'string');
    assert.ok(!t.display.includes(','), 'joined list: ' + t.display);
    assert.ok(t.displayAr && t.displayAr !== t.display, 'no Arabic form for ' + t.display);
  }
  assert.ok(K.toCSV(r, 'ar').includes('8 \u0633\u0627\u0639\u0627\u062a'));
  assert.ok(K.toCSV(r, 'en').includes('8 hours'));
  assert.ok(K.toHTML(r, 'ar').includes('8 \u0633\u0627\u0639\u0627\u062a'));
});

test('the estimate never presents a scaled figure as the paper\'s', () => {
  for (const f of ['rsa2048-pub.pem', 'rsa3072-pub.pem', 'p256-pub.pem', 'p384-pub.pem', 'rsa4096-pub.pem', 'ed25519-pub.pem', 'secp256k1-pub.pem']) {
    const r = read(f);
    const row = r.estimate.rows.find(x => x.id === 'toffoli');
    assert.equal(row.basis, r.estimate.toffoliBasis, f);
    if (r.estimate.toffoliBasis === 'scaled') assert.ok(r.estimate.anchorLabel, f);
  }
});
