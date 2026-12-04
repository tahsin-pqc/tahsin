// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// Example 2: analyze a scanner output and export machine-readable JSON
// for your own dashboard or CI job.
// Run it: node examples/dev/json.mjs
import { readFileSync, writeFileSync } from 'node:fs';
import { analyze, toJSON } from '../../tahsin.mjs';

const text = readFileSync(new URL('../../sample-scan.txt', import.meta.url), 'utf8');
const result = analyze({ sources: [{ label: 'scan', text, life: 12 }] });
const json = toJSON(result, '2026-12-01');
const data = JSON.parse(json);

writeFileSync('results.json', json);
console.log('wrote results.json', json.length, 'bytes');
console.log('progress', data.progress_percent + '%', 'risk', data.risk_level, 'assets', data.assets.length);
