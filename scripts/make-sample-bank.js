// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Generates data/sample-bank-cbom.json: a deterministic, synthetic CBOM for a mid-size bank.
//
// Why a generator and not a hand-written file: the dashboard needs a dataset big enough to be
// worth charting, and a reviewer must be able to reproduce it byte for byte instead of trusting
// a JSON blob. The PRNG is seeded with a fixed constant and nothing here reads the clock, the
// filesystem or the network, so `node scripts/make-sample-bank.js` always writes the same bytes.
// The output is SYNTHETIC: the hostnames are plausible, not real, and the file is labelled as a
// sample everywhere it is used.
//
// Run: node scripts/make-sample-bank.js          (writes data/sample-bank-cbom.json)
//      node scripts/make-sample-bank.js --check  (fails if the committed file is not reproducible)
const fs = require('fs'), crypto = require('crypto');
const OUT = 'data/sample-bank-cbom.json';

// mulberry32: 32-bit seeded PRNG, same sequence in every Node version and browser.
function prng(seed) {
  let a = seed >>> 0;
  return function () {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rnd = prng(0x7a4512);
const pick = xs => xs[Math.floor(rnd() * xs.length)];

// A mid-size bank's outward and inward facing estate: payments, core, channels, security, ops.
const HOSTS = [
  'swift-gw', 'iso20022-rtgs-edge', 'card-auth-hsm', 'fx-settlement-api', 'core-ledger', 'openbanking-mtls',
  'atm-switch-gw', 'treasury-portal', 'mobile-api', 'internet-banking', 'payments-clearing', 'fraud-scoring',
  'kms-broker', 'vpn-concentrator', 'ldap-primary', 'smtp-relay', 'sftp-clearing', 'data-warehouse',
  'bi-gateway', 'api-gw', 'pos-authorizer', 'statement-engine', 'loan-origination', 'trade-finance',
  'regulatory-reporting', 'swift-mt', 'tokenization-svc', 'hsm-mgmt', 'backup-vault', 'dns-resolver',
  'waf-edge', 'citrix-gateway', 'jump-host', 'container-registry', 'ci-runner', 'siem-ingest',
  'cas-proxy', 'merchant-portal', 'corporate-banking', 'mobile-wallet', 'qr-payments', 'reconciliation',
  'aml-screening', 'sanctions-filter', 'kyc-service', 'card-issuing', 'dispute-mgmt', 'loyalty-api',
  'branch-teller', 'call-center-cti', 'ivr-gateway', 'email-gateway', 'edw-etl', 'data-lake',
  'feature-store', 'risk-engine', 'liquidity-monitor', 'collateral-mgmt', 'custody-svc', 'funds-transfer',
  'payroll-batch', 'eod-batch', 'archive-ilm', 'dr-site-gw', 'pki-ca', 'pki-ocsp', 'timestamp-authority',
  'code-signing', 'artifact-vault', 'secrets-vault', 'config-mgmt', 'log-shipper', 'patch-server',
  'edr-console', 'proxy-squid', 'dnssec-signer', 'ntp-primary', 'radius-auth', 'branch-router',
  'atm-router', 'clearing-gw', 'swift-aaa', 'payment-hub', 'token-vault', 'pin-mailer', 'ussd-gateway',
  'sms-gateway', 'openapi-portal', 'uat-gateway', 'hsm-partition', 'statement-archive', 'trade-repo',
];

// The mix a 2026 bank actually holds: mostly RSA and P-256 still, a growing PQC slice, and a
// long tail of things that should have been retired years ago. Weights are the second value.
const ALGOS = [
  ['RSA-2048', 18], ['RSA-3072', 6], ['RSA-4096', 3], ['RSA-1024', 2],
  ['ECDSA-P256', 10], ['ECDSA-P384', 4], ['Ed25519', 3], ['ECDH-P256', 8], ['X25519', 5], ['DH-2048', 2],
  ['AES-128-GCM', 6], ['AES-256-GCM', 9], ['AES-256-CBC', 4], ['AES-128-CBC', 2],
  ['3DES', 2], ['SHA-1', 4], ['SHA-256', 8], ['SHA-384', 3], ['MD5', 1],
  ['X25519MLKEM768', 3], ['ML-KEM-768', 2], ['ML-DSA-65', 2], ['SLH-DSA-128s', 1],
];
const POOL = ALGOS.flatMap(([name, w]) => Array(w).fill(name));

function components() {
  const out = [];
  const ref = n => 'crypto-' + n;
  let n = 0;
  for (const host of HOSTS) {
    // 3 to 5 crypto assets per service: a key exchange, a signature, a bulk cipher, and often
    // a hash or a protocol suite.
    const k = 3 + Math.floor(rnd() * 3);
    const seen = new Set();
    for (let i = 0; i < k; i++) {
      const algo = pick(POOL);
      const name = algo + ' (' + host + ')';
      if (seen.has(name)) continue;
      seen.add(name);
      n++;
      out.push({
        type: 'cryptographic-asset',
        name,
        'bom-ref': ref(n),
        cryptoProperties: { assetType: 'algorithm' },
        evidence: { occurrences: [{ location: 'services/' + host + '/' + pick(['tls.conf', 'app.properties', 'keystore.p12', 'signing.cfg', 'jwt.java']) }] },
      });
    }
  }
  // Shared library-level findings: the same algorithm name appears once, without a host, which is
  // how a scanner reports code-level use. These dedupe to a handful of assets with high counts.
  for (const algo of ['SHA-1', 'MD5', '3DES', 'RSA-1024', 'AES-128-CBC']) {
    for (let i = 0; i < 3; i++) {
      n++;
      out.push({
        type: 'cryptographic-asset',
        name: algo,
        'bom-ref': ref(n),
        cryptoProperties: { assetType: 'algorithm' },
        evidence: { occurrences: [{ location: 'lib/' + pick(['legacy-crypto', 'vendor-sdk', 'batch-util']) + '/' + pick(['hash', 'cipher', 'kdf']) + '.jar' }] },
      });
    }
  }
  return out;
}

const doc = {
  bomFormat: 'CycloneDX',
  specVersion: '1.6',
  version: 1,
  metadata: {
    // Labelled as synthetic in the document itself, not only in the page that shows it.
    component: { type: 'application', name: 'SAMPLE: synthetic bank inventory (generated, not a real scan)' },
  },
  components: components(),
};
const body = JSON.stringify(doc, null, 2) + '\n';
if (process.argv.includes('--check')) {
  const have = fs.existsSync(OUT) ? fs.readFileSync(OUT, 'utf8') : '';
  if (have !== body) { console.error(OUT + ' is not what the generator produces: run node scripts/make-sample-bank.js'); process.exit(1); }
  console.log(OUT + ' is reproducible (' + doc.components.length + ' components, sha256 ' + crypto.createHash('sha256').update(body).digest('hex').slice(0, 16) + ')');
} else {
  fs.writeFileSync(OUT, body);
  console.log('wrote ' + OUT + ': ' + doc.components.length + ' components, ' + body.length + ' bytes, sha256 ' + crypto.createHash('sha256').update(body).digest('hex'));
}
