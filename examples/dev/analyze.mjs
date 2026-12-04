// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Example 1: analyze a CycloneDX CBOM string and read the result.
// Run it: node examples/dev/analyze.mjs
import { analyze } from '../../tahsin.mjs';

const cbom = JSON.stringify({
  bomFormat: 'CycloneDX', specVersion: '1.6',
  components: [
    { type: 'cryptographic-asset', name: 'RSA-2048', cryptoProperties: { assetType: 'algorithm' } },
    { type: 'cryptographic-asset', name: 'ECDH-P256', cryptoProperties: { assetType: 'algorithm' } },
    { type: 'cryptographic-asset', name: 'ML-KEM-768', cryptoProperties: { assetType: 'algorithm' } }
  ]
});

const result = analyze({
  Y: 5,                                   // years your migration will take
  Z: 15,                                  // years your data must stay secret
  sources: [{ label: 'my-app', text: cbom, life: 10 }]
});

console.log('readiness', result.ready + '%', '(' + result.level + ')');
console.log('assets', result.list.length, 'at risk', result.counts.atRisk);
for (const asset of result.list) console.log(asset.pr, asset.text, asset.status);
