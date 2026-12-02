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
