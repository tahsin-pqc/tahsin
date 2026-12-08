// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// One version, one source. package.json carries it; cli/VERSION is written from it.
//
// cli/VERSION is read by three things that must never disagree: the CLI build stamps it into
// pqcheck.js, packaging/build-deb.sh names the .deb from it, and the generated pages print it.
// v1.24.7 shipped a .deb named 1.24.6 because package.json was bumped and this file was not, so
// the file is now generated instead of edited. A test (tests/version.test.js) fails when they differ;
// this script is the fix the failure message names.
//
// Run: node scripts/sync-version.mjs          write cli/VERSION from package.json
//      node scripts/sync-version.mjs --check  exit 1 when they differ (CI and npm run verify)
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const version = JSON.parse(fs.readFileSync(path.join(ROOT, 'package.json'), 'utf8')).version;
if (!/^\d+\.\d+\.\d+$/.test(version)) {
  console.error('package.json version is not x.y.z: ' + JSON.stringify(version));
  process.exit(1);
}
const file = path.join(ROOT, 'cli', 'VERSION');
const current = fs.existsSync(file) ? fs.readFileSync(file, 'utf8').trim() : '';
if (process.argv.includes('--check')) {
  if (current !== version) {
    console.error('cli/VERSION says ' + (current || '(missing)') + ', package.json says ' + version +
      ': run node scripts/sync-version.mjs, then rebuild the pages.');
    process.exit(1);
  }
  console.log('cli/VERSION matches package.json (' + version + ')');
} else {
  fs.writeFileSync(file, version + '\n');
  console.log('cli/VERSION written from package.json: ' + version);
}
