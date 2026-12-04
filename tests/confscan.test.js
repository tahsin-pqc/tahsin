// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// TLS config + SSH audit tests (roadmap phase 1.1 / 1.3). Expected values hand-checked.
const { M } = require('./helpers');
const assert = require('assert');
let n = 0; const t = (name, fn) => { fn(); n++; console.log('ok', name); };
const P = M.parsers;

const NGINX = `# production web server
server {
    listen 443 ssl;
    ssl_protocols TLSv1.1 TLSv1.2;
    ssl_ciphers 'ECDHE-RSA-AES256-GCM-SHA384:TLS_RSA_WITH_AES_128_CBC_SHA:HIGH:!aNULL:!MD5';
    ssl_ecdh_curve X25519:secp256r1;
    ssl_prefer_server_ciphers on;
}`;

const APACHE = `SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256
SSLOpenSSLConfCmd Curves X25519:secp384r1`;

t('nginx config: protocols, named suites and curves become findings', () => {
  const r = P.parseSource(NGINX);
  assert.strictEqual(r.mode, 'tls-config');
  const texts = r.items.map(i => i.text);
  assert.ok(texts.includes('TLSv1.1'), texts.join());
  assert.ok(texts.includes('TLSv1.2'));
  assert.ok(texts.includes('ECDHE-RSA-AES256-GCM-SHA384'));
  assert.ok(texts.includes('TLS_RSA_WITH_AES_128_CBC_SHA'));
  assert.ok(texts.includes('X25519') && texts.includes('secp256r1'));
  assert.ok(r.warnings.includes('tls13-missing'), 'no TLS 1.3 -> notice');
  assert.ok(r.warnings.includes('tls-expr-not-expanded'), 'HIGH:!aNULL -> expression notice');
});

t('apache config: disabled versions are not findings; TLS 1.3 clears the notice', () => {
  const r = P.parseSource(APACHE);
  assert.strictEqual(r.mode, 'tls-config');
  const texts = r.items.map(i => i.text);
  assert.ok(!texts.includes('TLSv1.0') && !texts.includes('TLSv1.1'), texts.join());
  assert.ok(texts.includes('TLSv1.2') && texts.includes('TLSv1.3'));
  assert.ok(texts.includes('ECDHE-ECDSA-AES128-GCM-SHA256'));
  assert.ok(texts.includes('secp384r1'));
  assert.ok(!r.warnings.includes('tls13-missing'));
});

t('TLS config findings classify correctly end to end', () => {
  const r = P.parseSource(NGINX);
  const a = M.analyze.analyze({ sources: [{ label: 'nginx.conf', items: r.items, mode: r.mode, life: 10 }] });
  const tls11 = a.items.find(i => i.text === 'TLSv1.1');
  const staticRsa = a.items.find(i => /TLS_RSA_WITH/.test(i.text));
  assert.strictEqual(tls11.status, 'weak');
  assert.strictEqual(tls11.pr, 'P0');
  assert.strictEqual(staticRsa.status, 'vulnerable');
  assert.ok(staticRsa.staticRsa, 'static RSA flag');
  assert.deepStrictEqual(staticRsa.parts.map(p => p.join(':')), ['RSA:kex', 'AES-128:encryption', 'SHA-1:hash']);
});

const SSHD = `# hardening attempt
KexAlgorithms curve25519-sha256,diffie-hellman-group14-sha1,diffie-hellman-group1-sha1
Ciphers aes128-ctr,aes256-gcm@openssh.com,chacha20-poly1305@openssh.com
MACs hmac-sha2-256,hmac-sha1
HostKeyAlgorithms ssh-ed25519,ssh-rsa
PubkeyAcceptedAlgorithms ssh-ed25519,ecdsa-sha2-nistp256`;

function rsaPubBlob(bits) {
  // build a real ssh-rsa blob: string "ssh-rsa", mpint e=65537, mpint n of the given bit size
  const n = Buffer.alloc(bits / 8); n[0] = 0x80 | 1; n[n.length - 1] = 1;
  const e = Buffer.from([1, 0, 1]);
  const str = b => { const l = Buffer.alloc(4); l.writeUInt32BE(b.length); return Buffer.concat([l, b]); };
  return Buffer.concat([str(Buffer.from('ssh-rsa')), str(e), str(Buffer.concat([Buffer.from([0]), n]))]).toString('base64');
}

t('sshd_config: every algorithm list is read per directive', () => {
  const r = P.parseSource(SSHD);
  assert.strictEqual(r.mode, 'ssh-audit');
  const byWhere = {};
  r.items.forEach(i => { (byWhere[i.where] = byWhere[i.where] || []).push(i.text); });
  assert.deepStrictEqual(byWhere['sshd_config KexAlgorithms'].sort(), ['curve25519-sha256', 'diffie-hellman-group1-sha1', 'diffie-hellman-group14-sha1'].sort());
  assert.ok(byWhere['sshd_config Ciphers'].includes('aes256-gcm@openssh.com'));
  assert.ok(byWhere['sshd_config MACs'].includes('hmac-sha1'));
  assert.ok(byWhere['sshd_config HostKeyAlgorithms'].includes('ssh-rsa'));
});

t('ssh algorithm classifications: sha1 kex weak, ssh-rsa weak, ed25519 vulnerable, chacha ok', () => {
  const c = x => M.core.classify(x);
  assert.strictEqual(c('diffie-hellman-group1-sha1').status, 'weak');
  assert.strictEqual(c('diffie-hellman-group14-sha1').status, 'weak');
  assert.strictEqual(c('ssh-rsa').status, 'weak');
  assert.ok(c('ssh-rsa').rules.map(r2 => r2.id).includes('sshrsa'));
  assert.strictEqual(c('ssh-dss').status, 'weak');
  assert.strictEqual(c('ssh-ed25519').status, 'vulnerable');
  assert.strictEqual(c('ecdsa-sha2-nistp256').status, 'vulnerable');
  assert.strictEqual(c('curve25519-sha256').status, 'vulnerable');
  assert.strictEqual(c('chacha20-poly1305@openssh.com').status, 'ok');
  assert.strictEqual(c('hmac-sha2-256').status, 'ok');
});

t('authorized_keys: key types and RSA bit length read from public blobs, aggregated', () => {
  const keys = ['ssh-rsa ' + rsaPubBlob(2048) + ' admin@example.com', 'ssh-rsa ' + rsaPubBlob(1024) + ' old@example.com', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeKeyMaterialForTestingOnly12 user@example.com'].join('\n');
  const r = P.parseSource(keys);
  const texts = r.items.map(i => i.text).sort();
  assert.ok(texts.includes('SSH public key ssh-rsa 2048'), texts.join());
  assert.ok(texts.includes('SSH public key ssh-rsa 1024'), texts.join());
  assert.ok(texts.includes('SSH public key ssh-ed25519'), texts.join());
  const blob = JSON.stringify(r);
  assert.ok(!blob.includes('admin@example.com') && !blob.includes('FakeKeyMaterial'), 'no comments or key material copied');
  assert.strictEqual(M.core.classify('SSH public key ssh-rsa 1024').status, 'weak');
});

t('relative SSH lists raise the honest notice', () => {
  const r = P.parseSource('KexAlgorithms -diffie-hellman-group1-sha1\nCiphers +aes128-ctr');
  assert.ok(r.warnings.includes('ssh-relative-list'));
  const texts = r.items.map(i => i.text);
  assert.ok(texts.includes('diffie-hellman-group1-sha1'), 'listed names still analysed');
  assert.ok(texts.includes('aes128-ctr'));
});

t('private keys are still refused before any of this runs', () => {
  const r = P.parseSource('-----BEGIN OPENSSH PRIVATE KEY-----\nabc');
  assert.ok(r.errors.includes('secret'));
});

t('real OpenSSH default sshd_config and ssh_config: commented-out examples are not findings', () => {
  const fs = require('fs'), path = require('path');
  for (const f of ['openssh-portable-sshd_config', 'openssh-portable-ssh_config']) {
    const r = P.parseSource(fs.readFileSync(path.join(__dirname, 'fixtures', f), 'utf8'));
    assert.strictEqual(r.mode, 'ssh-audit', f);
    assert.deepStrictEqual(r.items, [], f);
    assert.ok(r.warnings.includes('no-assets'), f);
  }
});

t('real default nginx.conf: its commented ssl_ciphers example is not a finding', () => {
  const fs = require('fs'), path = require('path');
  const r = P.parseSource(fs.readFileSync(path.join(__dirname, 'fixtures', 'nginx-default-nginx.conf'), 'utf8'));
  assert.strictEqual(r.mode, 'tls-config');
  assert.deepStrictEqual(r.items, []);
  assert.ok(r.warnings.includes('no-assets'));
});

t('real Apache httpd-ssl.conf sample is refused whole because a comment shows an example password', () => {
  const fs = require('fs'), path = require('path');
  const r = P.parseSource(fs.readFileSync(path.join(__dirname, 'fixtures', 'apache-httpd-ssl.conf.in'), 'utf8'));
  assert.ok(r.errors.includes('secret'));
  assert.deepStrictEqual(r.items, []);
});

t('Apache "SSLProtocol all -SSLv3" gives no false "TLS 1.3 missing" notice', () => {
  const r = P.parseSource('SSLProtocol all -SSLv3\nSSLCipherSuite HIGH:!MD5');
  assert.ok(!r.warnings.includes('tls13-missing'));
  assert.ok(r.warnings.includes('tls-expr-not-expanded'));
});

t('haproxy config with no TLS lines is a config, not a text list', () => {
  const r = P.parseSource(require('fs').readFileSync(require('path').join(__dirname, 'fixtures', 'haproxy-option-http_proxy.cfg'), 'utf8'));
  assert.deepStrictEqual(r.errors, []);
  assert.strictEqual(r.items.length, 0);
});

t('haproxy ssl directives: global defaults and bind line', () => {
  const r = P.parseSource(`global
    ssl-default-bind-ciphers ECDHE-RSA-AES128-GCM-SHA256:AES128-SHA:RC4-SHA
    ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tlsv10
frontend fe
    bind :443 ssl crt /etc/ssl/site.pem ssl-min-ver TLSv1.0 force-tlsv11 curves X25519,P-256
`);
  assert.deepStrictEqual(r.errors, []);
  const tx = r.items.map(i => i.text);
  ['ECDHE-RSA-AES128-GCM-SHA256', 'AES128-SHA', 'RC4-SHA', 'TLS_AES_128_GCM_SHA256', 'TLSv1.2', 'TLSv1.0', 'TLSv1.1', 'X25519'].forEach(x => assert.ok(tx.includes(x), x));
  assert.ok(!tx.includes('global') && !tx.includes('frontend fe'));
});

t('postfix tls protocol parameters', () => {
  const r = P.parseSource('smtpd_tls_protocols = !SSLv2, !SSLv3, >=TLSv1.0\nsmtp_tls_mandatory_protocols = >=TLSv1.2\n');
  assert.deepStrictEqual(r.errors, []);
  const tx = r.items.map(i => i.text);
  assert.ok(tx.includes('TLSv1.0') && tx.includes('TLSv1.2'));
  assert.ok(!tx.includes('SSLv2') && !tx.includes('SSLv3'));
});

console.log(n + ' tls/ssh config tests passed');
