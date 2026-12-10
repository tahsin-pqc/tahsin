// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// The install guides for Windows and Kali name the workflow and the job that run their steps, and a
// guide step with no job behind it is a claim nobody checks. These checks keep the two halves together:
// the workflow installs the release the guides name, from the release page, and each job carries a real
// assertion (a `throw` on Windows, `::error` + `exit 1` on Kali) rather than printing what happened.
//
// They cannot run the jobs. They hold the file to the documents, and the documents to the release that
// proof/manifest.json says is published; the run itself is the other half, and the support matrix says
// plainly that no run id exists yet.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');
const read = f => fs.readFileSync(path.join(ROOT, f), 'utf8');
const manifest = JSON.parse(read('proof/manifest.json'));
const release = String(manifest.release || '').replace(/^v/, '');
const WF = '.github/workflows/release-install.yml';

// A tiny reader for the one shape this workflow uses: top-level jobs, each a block of lines indented
// two spaces deeper than the job key. A YAML parser would be a dependency the CLI does not have.
function jobs(src) {
  const out = {};
  let cur = null;
  for (const line of src.split('\n')) {
    const m = /^  ([a-z][a-z0-9-]*):\s*$/.exec(line);
    if (m) { cur = m[1]; out[cur] = []; continue; }
    if (cur) out[cur].push(line);
  }
  for (const k of Object.keys(out)) out[k] = out[k].join('\n');
  return out;
}

test('the release-install workflow exists and covers Windows and Kali', () => {
  assert.ok(fs.existsSync(path.join(ROOT, WF)), WF + ' is missing: the guides name a job that does not exist');
  const src = read(WF);
  const j = jobs(src);
  for (const name of ['windows', 'kali']) {
    assert.ok(j[name], WF + ' has no `' + name + '` job, and an install guide names it');
  }
  assert.match(j.windows, /runs-on: windows-latest/, 'the Windows job does not run on a Windows runner');
  assert.match(j.kali, /image: kalilinux\/kali-rolling/, 'the Kali job does not run in a Kali container');
  // The trigger that makes the claim checkable: the moment a release is published.
  assert.match(src, /release:\s*\n\s*types: \[published\]/, 'the workflow does not run when a release is published');
  assert.ok(/schedule:/.test(src), 'the workflow has no schedule, so a guide that drifts from the release page is never noticed');
});

test('the workflow installs the release the guides name, from the release page', () => {
  const src = read(WF);
  const urls = [...src.matchAll(/releases\/download\/v(\d+\.\d+\.\d+)\//g)].map(m => m[1]);
  // The workflow builds its URLs from the resolved version, so it names no version of its own: that is
  // the point. What it must not do is pin one, which would go stale at the next release.
  assert.deepEqual([...new Set(urls)], [], WF + ' pins release URLs (' + [...new Set(urls)].join(', ') + '): it must resolve the version and build the URL from it');
  for (const need of ['pqcheck_${V}_all.deb', 'SHA256SUMS-cli.txt', 'install.ps1', 'install.sh', 'pqcheck-win-x64.exe']) {
    assert.ok(src.includes(need), WF + ' never fetches ' + need + ', and the guides name it');
  }
  assert.match(src, /releases\/latest/, 'the workflow never resolves the newest published release, so a scheduled run has no version to install');
});

test('each platform job runs the line its guide gives, and can fail', () => {
  const j = jobs(read(WF));
  const windows = read('cli/INSTALL.md');
  const kali = read('cli/INSTALL.md');
  // The Windows guide's one-liner, and the job's, are the same URL shape.
  assert.ok(windows.includes('releases/download/v' + release + '/install.ps1'), 'cli/INSTALL.md does not give the install.ps1 one-liner');
  assert.match(j.windows, /install\.ps1/, 'the Windows job does not run install.ps1');
  assert.ok(kali.includes('sudo apt install ./pqcheck_' + release + '_all.deb'), 'cli/INSTALL.md does not give the apt install line');
  assert.match(j.kali, /apt install -y "\.\/pqcheck_\$\{V\}_all\.deb"/, 'the Kali job does not run the apt install line the guide gives');
  // Both jobs assert; neither only prints. A job that cannot fail proves nothing.
  assert.match(j.windows, /throw "/, 'the Windows job never throws: a step that cannot fail is a step that proves nothing');
  assert.match(j.kali, /::error/, 'the Kali job never annotates an error');
  assert.match(j.kali, /exit 1/, 'the Kali job never exits non-zero');
});

test('the guides say which job covers them, and macOS says it has none', () => {
  for (const f of ['docs/INSTALL.md', 'cli/INSTALL.md']) {
    assert.ok(read(f).includes('release-install.yml'), f + ' does not name the workflow that runs its install steps');
  }
  const mac = read('cli/INSTALL.md');
  assert.match(mac, /no workflow downloads\s+or installs pqcheck on macOS|no job installs on macOS/i,
    'cli/INSTALL.md must say plainly that no job covers macOS, rather than leaving a route that looks tested');
  const matrix = read('docs/SUPPORT_MATRIX.md');
  assert.match(matrix, /release-install\.yml`? job `kali`/, 'docs/SUPPORT_MATRIX.md does not record the Kali release-page job');
  assert.match(matrix, /release-install\.yml`? job `windows`/, 'docs/SUPPORT_MATRIX.md does not record the Windows release-page job');
  assert.match(matrix, /no run id yet/, 'the support matrix must not imply the new jobs have a recorded run');
});
