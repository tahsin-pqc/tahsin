// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path');
const { M } = require('./helpers');
const K = M.keystore;
// The fixtures are real files produced by keytool in a Linux box:
//   keytool -importcert -noprompt -alias testcert -file ../certs/rsa2048.crt -keystore store.jks -storetype JKS -storepass changeit
//   keytool -importcert -noprompt -alias testcert -file ../certs/rsa2048.crt -keystore store.p12 -storetype PKCS12 -storepass changeit
//   keytool -genkeypair -alias key1 -keyalg RSA -keysize 2048 -dname "CN=tahsin-test" -keystore key.p12 -storetype PKCS12 -storepass changeit -keypass changeit -validity 365
// They are kept base64-encoded so the bytes survive a text-only commit path unchanged.
const fx = n => new Uint8Array(Buffer.from(fs.readFileSync(path.join(__dirname, 'fixtures', 'keystore', n + '.b64'), 'utf8').replace(/\s+/g, ''), 'base64'));
const F = n => fx(n);

test('a real JKS keystore made by keytool is read: alias, entry kind and certificate', () => {
  const r = K.parseJks(F('store.jks'), 'changeit');
  assert.equal(r.ok, true, r.error);
  assert.equal(r.version, 2);
  assert.equal(r.entries.length, 1);
  assert.equal(r.entries[0].alias, 'testcert');
  assert.equal(r.entries[0].kind, 'trusted-certificate');
  assert.equal(r.certificates.length, 1);
  assert.equal(r.integrity, 'ok');
  const a = K.assetsFromStore(r);
  assert.ok(a.items.some(i => /sha256WithRSAEncryption/.test(i.text)), JSON.stringify(a.items.map(i => i.text)));
  assert.ok(a.items.some(i => /rsaEncryption 2048/.test(i.text)));
});

test('a JKS opened with the wrong password says the integrity check failed', () => {
  const r = K.parseJks(F('store.jks'), 'wrong-password');
  assert.equal(r.ok, true);
  assert.equal(r.integrity, 'failed');
  assert.ok(r.notes.includes('jks-integrity-failed'));
  assert.equal(K.parseJks(F('store.jks'), '').integrity, 'not-checked');
});

test('a real PKCS#12 made by keytool is decrypted with the password and its certificate read', async () => {
  const r = await K.parsePkcs12(F('store.p12'), 'changeit');
  assert.equal(r.ok, true, r.error);
  assert.equal(r.encryptedSafes, 1);
  assert.equal(r.certificates.length, 1);
  const a = K.assetsFromStore(r);
  assert.ok(a.items.some(i => /rsaEncryption 2048/.test(i.text)), JSON.stringify(a.items.map(i => i.text)));
});

test('a PKCS#12 with the wrong password is refused, not reported as empty', async () => {
  const r = await K.parsePkcs12(F('store.p12'), 'wrong-password');
  assert.equal(r.certificates.length, 0);
  assert.ok(r.notes.includes('pbe-decrypt-failed'), JSON.stringify(r.notes));
});

test('a PKCS#12 with no password asks for one instead of guessing', async () => {
  const r = await K.parsePkcs12(F('store.p12'), '');
  assert.equal(r.certificates.length, 0);
  assert.ok(r.notes.includes('pkcs12-password-needed'), JSON.stringify(r.notes));
});

test('a private key is counted and never decrypted, displayed or returned', async () => {
  const r = await K.parsePkcs12(F('key.p12'), 'changeit');
  assert.equal(r.ok, true, r.error);
  assert.ok(r.privateKeys >= 1, JSON.stringify(r.entries));
  const dump = JSON.stringify(r);
  assert.equal(/BEGIN [A-Z ]*PRIVATE KEY/.test(dump), false, 'no key material in the result');
  assert.equal(/MIIE[A-Za-z0-9+/]{40}/.test(dump), false, 'no base64 key blob in the result');
  for (const e of r.entries) assert.equal(typeof e.kind, 'string');
});

test('a file that is neither format is refused by name', async () => {
  assert.equal((await K.read(new Uint8Array([1, 2, 3, 4, 5]), '')).error, 'unknown-format');
  assert.equal((await K.read(new Uint8Array([]), '')).error, 'empty');
  assert.equal(K.parseJks(F('store.p12'), 'changeit').error, 'not-jks');
  assert.equal((await K.read(new Uint8Array([0x30, 0x00]), '')).ok, false);
});

test('a truncated JKS is reported as damaged, not as an empty keystore', () => {
  const full = F('store.jks');
  const cut = full.subarray(0, 40);
  const r = K.parseJks(cut, 'changeit');
  assert.equal(r.ok, false);
  assert.match(String(r.error), /jks-damaged|too-short/);
});

test('a keystore with no certificate yields no assets and says so', () => {
  const a = K.assetsFromStore({ certificates: [] });
  assert.equal(a.items.length, 0);
  assert.ok(a.warnings.includes('keystore-no-certificates'));
});

// The iteration count and salt come from the file, and PBKDF2 cost grows linearly with both, so a
// 2.5 KB PKCS#12 could hold the page for minutes. These build the smallest PFX that reaches the
// PBES2 parser, so the bound can be tested without a fixture of that size.
const TLV = (tag, body) => { const l = body.length; const len = l < 128 ? [l] : l < 256 ? [0x81, l] : [0x82, l >> 8, l & 255]; return Buffer.from([tag].concat(len, Array.from(body))); };
const SEQ = (...k) => TLV(0x30, Buffer.concat(k));
const OID = h => TLV(0x06, Buffer.from(h, 'hex'));
const OCTET = b => TLV(0x04, b);
const CTX0 = b => TLV(0xa0, b);
const INT = n => { const b = []; let v = n; do { b.unshift(v & 255); v = Math.floor(v / 256); } while (v > 0); if (b[0] & 0x80) b.unshift(0); return TLV(0x02, Buffer.from(b)); };
function pfxWithIterations(iter) {
  const pbes2 = SEQ(OID('2a864886f70d01050d'), SEQ(
    SEQ(OID('2a864886f70d01050c'), SEQ(OCTET(Buffer.alloc(8, 7)), INT(iter))),
    SEQ(OID('60864801650304012a'), OCTET(Buffer.alloc(16, 3)))
  ));
  const encryptedData = SEQ(INT(0), SEQ(OID('2a864886f70d010701'), pbes2, CTX0(Buffer.alloc(32, 9))));
  const safeContents = SEQ(SEQ(OID('2a864886f70d010706'), CTX0(encryptedData)));
  return new Uint8Array(SEQ(INT(3), SEQ(OID('2a864886f70d010701'), CTX0(OCTET(safeContents)))));
}

test('a PKCS#12 that asks for billions of KDF iterations is refused, not run', async () => {
  const t0 = Date.now();
  const r = await K.parsePkcs12(pfxWithIterations(2000000000), 'x');
  const ms = Date.now() - t0;
  assert.ok(r.notes.includes('kdf-iterations-too-large:2000000000'), JSON.stringify(r.notes));
  assert.ok(ms < 1000, 'refused before deriving anything, took ' + ms + ' ms');
  assert.equal(r.certificates.length, 0);
});

test('a PKCS#12 with zero iterations is refused by name', async () => {
  const r = await K.parsePkcs12(pfxWithIterations(0), 'x');
  assert.ok(r.notes.includes('kdf-iterations-invalid'), JSON.stringify(r.notes));
});

test('an oversized salt in the KDF parameters is refused', async () => {
  const pbes2 = SEQ(OID('2a864886f70d01050d'), SEQ(
    SEQ(OID('2a864886f70d01050c'), SEQ(OCTET(Buffer.alloc(4096, 7)), INT(2048))),
    SEQ(OID('60864801650304012a'), OCTET(Buffer.alloc(16, 3)))
  ));
  const encryptedData = SEQ(INT(0), SEQ(OID('2a864886f70d010701'), pbes2, CTX0(Buffer.alloc(32, 9))));
  const safeContents = SEQ(SEQ(OID('2a864886f70d010706'), CTX0(encryptedData)));
  const r = await K.parsePkcs12(new Uint8Array(SEQ(INT(3), SEQ(OID('2a864886f70d010701'), CTX0(OCTET(safeContents))))), 'x');
  assert.ok(r.notes.some(n => /^kdf-salt-too-large/.test(n)), JSON.stringify(r.notes));
});
