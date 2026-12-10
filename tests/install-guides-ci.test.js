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
const { spawnSync } = require('node:child_process');

// The two exit-status checks below run the workflow's own Windows steps under PowerShell. GitHub's
// ubuntu and windows runners both have it; a machine without it skips them rather than failing.
const pwsh = ['pwsh', 'pwsh.exe'].find(cmd => {
  const r = spawnSync(cmd, ['-NoProfile', '-Command', 'exit 0']);
  return !r.error && r.status === 0;
});
const skip = pwsh ? false : 'PowerShell is not installed on this machine; GitHub runners have it';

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

// A step whose last command exits non-zero on purpose fails the step even when every assertion in it
// passed: GitHub's pwsh wrapper ends the step with $LASTEXITCODE when that variable is set. The scope
// step is exactly that shape - `pqcheck scan` refuses with 2, which is the correct behaviour - and it
// failed that way in run 48548676806 after printing its own success line. These checks run each
// Windows step under the same wrapper GitHub uses, with a stub `pqcheck` that exits 2.
const WF_PATH = path.join(ROOT, '.github/workflows/release-install.yml');

function windowsSteps() {
  const src = fs.readFileSync(WF_PATH, 'utf8');
  const win = src.slice(src.indexOf('  windows:'), src.indexOf('\n  kali:'));
  const out = [];
  let cur = null;
  for (const line of win.split('\n')) {
    const m = /^ {6}- name: (.+)$/.exec(line);
    if (m) { cur = { name: m[1].replace(/^['"]|['"]$/g, ''), lines: [] }; out.push(cur); continue; }
    if (cur) cur.lines.push(line);
  }
  return out.map(s => {
    const text = s.lines.join('\n');
    const i = text.indexOf('run: |');
    if (i < 0) return { name: s.name, run: null };
    const body = text.slice(i + 'run: |'.length).split('\n');
    const indented = body.filter(l => l.trim() === '' || /^ {10}/.test(l)).map(l => l.replace(/^ {10}/, ''));
    return { name: s.name, run: indented.join('\n').replace(/\s+$/, '') };
  }).filter(s => s.run);
}

// The pwsh template GitHub runs: the step's script, then the step's exit status taken from the last
// native command unless the script ended with an exit of its own.
const ghWrapper = script => "$ErrorActionPreference = 'stop'\n" + script +
  "\nif ((Test-Path -LiteralPath variable:\\LASTEXITCODE)) { exit $LASTEXITCODE }\n";

test('every Windows step ends deliberately, whatever its last command returned', () => {
  for (const s of windowsSteps()) {
    if (/what this run proved/.test(s.name)) continue; // no native command in it
    assert.match(s.run, /\n\s*exit 0\s*$/, 'the step "' + s.name + '" does not end with an explicit exit 0: a command that fails on purpose leaves its status to the step');
  }
});

test('the scope step passes under the runner wrapper, with a pqcheck that refuses with exit 2', { skip }, () => {
  const scope = windowsSteps().find(s => /scope rule/.test(s.name));
  assert.ok(scope, 'the Windows job no longer has a scope step');
  const tmp = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'wf-exit-'));
  fs.mkdirSync(path.join(tmp, 'work'));
  const bin = path.join(tmp, 'bin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'pqcheck'), '#!/bin/sh\nexit 2\n', { mode: 0o755 });
  const env = Object.assign({}, process.env, {
    PATH: bin + ':' + process.env.PATH,
    RUNNER_TEMP: tmp,
    GITHUB_STEP_SUMMARY: path.join(tmp, 'summary.md'),
  });
  const run = script => spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-Command', ghWrapper(script)], { encoding: 'utf8', env });

  const good = run(scope.run);
  assert.equal(good.status, 0, 'the scope step does not end with a zero status: ' + (good.stdout || '') + (good.stderr || ''));
  assert.match(good.stdout, /refused with exit 2/, 'the scope step did not reach its own success line');

  // The same step without its final exit, which is what failed in run 48548676806.
  const bad = run(scope.run.replace(/\n\s*exit 0\s*$/, ''));
  assert.notEqual(bad.status, 0, 'a step whose last command exits 2 by design still ends zero without an explicit exit: this check cannot fail');
});
