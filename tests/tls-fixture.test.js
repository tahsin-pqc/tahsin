// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The loopback TLS identity is generated per process (cli/lib/loopcert.js), so no certificate in this
// repo carries an expiry date that can pass. These two assertions hold that: one keeps a committed
// certificate from coming back, the other keeps the generated one's validity window from shrinking.
const test = require('node:test'), assert = require('node:assert');
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const root = path.join(__dirname, '..');
const loopcert = require('../cli/lib/loopcert');

const walk = (dir, out = []) => {
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) walk(p, out); else out.push(p);
  }
  return out;
};

test('no certificate or key is committed under cli/', () => {
  const files = walk(path.join(root, 'cli'))
    .filter(f => /\.(pem|crt|cer|key|p12|pfx)$/i.test(f))
    .map(f => path.relative(root, f));
  assert.deepStrictEqual(files, [],
    'a certificate is committed under cli/; generate it at run time like cli/lib/loopcert.js does');
});

// The generator sets notAfter to exactly a day from the moment it runs, so a check a fraction of a
// second later reads a hair under 24h; a minute of slack is enough to tell that apart from a window
// that was actually shortened.
test('the generated loopback certificate is valid for a day ahead', () => {
  const cert = new crypto.X509Certificate(loopcert.loopKeyPair().cert);
  // validToDate is Node 22's reading of notAfter; Node 20, which test.yml and proof.yml pin, has no
  // such property and the suite failed there on `undefined.getTime()`. validTo is the same field of
  // the same certificate, printed by OpenSSL, so the date is read from it when the Date object is
  // absent. The assertion below is unchanged: it still checks the date, not that a field exists.
  const notAfter = cert.validToDate ? cert.validToDate.getTime() : Date.parse(cert.validTo);
  assert.ok(Number.isFinite(notAfter), 'notAfter could not be read from the generated certificate: ' + cert.validTo);
  const hours = (notAfter - Date.now()) / 3600000;
  assert.ok(hours >= 24 - 1 / 60,
    `the loopback certificate expires in ${hours.toFixed(2)}h; it must be valid for at least 24h ahead so no suite goes red at an awkward hour`);
});
