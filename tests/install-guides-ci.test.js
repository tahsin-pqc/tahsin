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

test('the release-install workflow exists and covers Windows, macOS and Kali', () => {
  assert.ok(fs.existsSync(path.join(ROOT, WF)), WF + ' is missing: the guides name a job that does not exist');
  const src = read(WF);
  const j = jobs(src);
  for (const name of ['windows', 'kali']) {
    assert.ok(j[name], WF + ' has no `' + name + '` job, and an install guide names it');
  }
  const macJob = jobs(read('.github/workflows/macos-install.yml')).macos;
  const label = (macJob.match(/runs-on: (\S+)/) || [])[1];
  assert.ok(/^macos-\d+(-intel)?$/.test(label || ''),
    'the macOS job must pin a specific macOS label, not ' + label + ': a `-latest` label is the one that kept missing and it moves the image under the job');
  assert.ok(read('cli/INSTALL.md').includes('`' + label + '`'),
    'cli/INSTALL.md must name the runner label the macOS job actually uses (' + label + ')');
  const mac = jobs(read('.github/workflows/macos-install.yml'));
  assert.ok(mac.macos, '.github/workflows/macos-install.yml has no `macos` job, and the macOS guide names it');
  assert.ok(!j.macos, WF + ' still carries the macOS job: it has its own workflow so a stuck macOS queue cannot fail the Windows and Kali proof');
  assert.match(j.windows, /runs-on: windows-latest/, 'the Windows job does not run on a Windows runner');
  assert.match(j.kali, /image: kalinux|image: kalilinux\/kali-rolling/, 'the Kali job does not run in a Kali container');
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

test('the guides say which job covers them, and macOS names the one line its job does not run', () => {
  for (const f of ['docs/INSTALL.md', 'cli/INSTALL.md']) {
    assert.ok(read(f).includes('release-install.yml'), f + ' does not name the workflow that runs its install steps');
  }
  assert.ok(read('docs/SUPPORT_MATRIX.md').includes('macos-install.yml'), 'docs/SUPPORT_MATRIX.md does not name the workflow that runs the macOS row');
  const mac = read('cli/INSTALL.md');
  assert.match(mac, /Job `macos` in `\.github\/workflows\/macos-install\.yml` runs these three steps/,
    'cli/INSTALL.md must name the macOS workflow and job that run its route');
  assert.match(mac, /runner image already has it|one line of this section no job executes/i,
    'cli/INSTALL.md must say which macOS line the job does not execute (the Node install), rather than implying every line is covered');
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
const MAC_WF_PATH = path.join(ROOT, '.github/workflows/macos-install.yml');

function jobSteps(job, file) {
  const src = fs.readFileSync(file === 'macos-install.yml' ? MAC_WF_PATH : WF_PATH, 'utf8');
  const start = src.indexOf('  ' + job + ':');
  const next = src.slice(start + 3).search(/^ {2}[a-z][a-z0-9-]*:\s*$/m);
  const body = src.slice(start, next < 0 ? undefined : start + 3 + next);
  const out = [];
  let cur = null;
  for (const line of body.split('\n')) {
    const m = /^ {6}- name: (.+)$/.exec(line);
    if (m) { cur = { name: m[1].replace(/^['"]|['"]$/g, ''), lines: [] }; out.push(cur); continue; }
    if (cur) cur.lines.push(line);
  }
  return out.map(s => {
    const text = s.lines.join('\n');
    const i = text.indexOf('run: |');
    if (i < 0) return { name: s.name, run: null };
    const lines = text.slice(i + 'run: |'.length).split('\n');
    const indented = lines.filter(l => l.trim() === '' || /^ {10}/.test(l)).map(l => l.replace(/^ {10}/, ''));
    return { name: s.name, run: indented.join('\n').replace(/\s+$/, '') };
  }).filter(s => s.run);
}

// The pwsh template GitHub runs: the step's script, then the step's exit status taken from the last
// native command unless the script ended with an exit of its own.
const ghWrapper = script => "$ErrorActionPreference = 'stop'\n" + script +
  "\nif ((Test-Path -LiteralPath variable:\\LASTEXITCODE)) { exit $LASTEXITCODE }\n";

// A runner pool must not be able to fail a release. GitHub cancels a job that no runner has picked up
// after about fifteen minutes, and no workflow setting extends that: run 48579142623's macOS job was
// cancelled 15m02s after it was queued, with zero steps run and "The job was not acquired by Runner of
// type hosted even after multiple attempts", while macos-executable.yml - which sets
// `timeout-minutes: 120` - was cancelled at the same mark. So the macOS proof lives off the release
// path, on its own schedule, and no install job may carry a timeout small enough to look like a queue
// budget.
test('a runner pool cannot fail a release, and no job spends its budget on the queue', () => {
  const mac = read('.github/workflows/macos-install.yml');
  const onBlock = mac.slice(mac.indexOf('\non:'), mac.indexOf('\npermissions:'));
  assert.ok(!/^\s{2}release:/m.test(onBlock),
    'macos-install.yml triggers on `release`: a macOS queue that hands out no machine would then mark a published release red, which is what 48579142623 did');
  assert.match(onBlock, /^\s{2}workflow_dispatch:/m, 'macos-install.yml must stay runnable on demand');
  assert.match(onBlock, /^\s{2}schedule:/m,
    'macos-install.yml must run on its own schedule, so the macOS proof does not depend on a release to happen');

  for (const f of [WF_PATH, MAC_WF_PATH]) {
    const j = jobs(fs.readFileSync(f, 'utf8'));
    for (const [name, text] of Object.entries(j)) {
      const m = /timeout-minutes:\s*(\d+)/.exec(text);
      if (!m) continue;
      assert.ok(Number(m[1]) >= 60,
        path.basename(f) + ' job `' + name + '` sets timeout-minutes: ' + m[1] + '. A job timeout is a hang guard for work that has started, not a queue budget: the acquisition wait is not on that clock, so a small value only cuts the work short after a slow queue.');
    }
  }
});

// A step that runs a script has to be a step whose job has that file: fetched from the release page
// earlier in the job, written earlier in the job, or carried in the tree. The macOS job ran
// `PQCHECK_FILE=./pqcheck.js sh install.sh` while its download step fetched only pqcheck.js and
// SHA256SUMS-cli.txt, so it died on `sh: install.sh: No such file or directory` (exit 127) the first
// time a macOS runner was ever granted - nothing could catch it because no run had reached the step.
// This is that catch, and it is static: it reads the job, not the run.
function stepBlocks(jobText) {
  return jobText.split(/\n(?=      - )/).slice(1);
}
function matches(text, re) {
  const out = [];
  let m;
  while ((m = re.exec(text))) out.push(m[1]);
  return out;
}
function scriptsRun(block) {
  return [
    // sh install.sh, node pqcheck.js, bash cli/build.js
    ...matches(block, /(?:^|[\s;&|(])(?:sh|bash|zsh|dash|node)\s+["']?\.?\/?([\w.@+-]+\.(?:sh|js|mjs))["']?/gm),
    // & .\install.ps1, pwsh -File install.ps1, . "install.ps1"
    ...matches(block, /(?:&\s*|(?:pwsh|powershell)(?:\.exe)?\s+-File\s+|\.\s+)["']?([\w.@+-]+\.ps1)["']?/gm),
  ];
}
function filesTheJobGets(block) {
  return [
    // anything named on a curl line, and anything curl -o or a redirect or tee writes
    ...block.split('\n').filter(l => /\bcurl\b/.test(l)).flatMap(l => matches(l, /([\w.@+-]+\.(?:sh|js|mjs|ps1|exe|deb))\b/g)),
    ...matches(block, /(?:>>?|tee\s+(?:-a\s+)?|-o\s+)["']?([\w.@+-]+\.(?:sh|js|mjs|ps1|json|txt|sum|html))["']?/g),
    ...matches(block, /\b(?:iwr|irm|Invoke-WebRequest)\b[^\n]*\/([\w.@+-]+\.ps1)/g),
  ];
}

test('every script a step runs is a file the job downloads, writes, or carries in the tree', () => {
  const targets = [
    [WF, WF_PATH, ['windows', 'kali']],
    ['.github/workflows/macos-install.yml', MAC_WF_PATH, ['macos']],
  ];
  for (const [name, file, jobNames] of targets) {
    const j = jobs(fs.readFileSync(file, 'utf8'));
    for (const jobName of jobNames) {
      const have = new Set();
      for (const block of stepBlocks(j[jobName])) {
        for (const f of filesTheJobGets(block)) have.add(f);
        for (const run of scriptsRun(block)) {
          assert.ok(have.has(run) || fs.existsSync(path.join(ROOT, run)),
            name + ' job `' + jobName + '` runs `' + run + '`, and no step of that job downloads it from the release page, writes it, or carries it in the tree: that step fails with "No such file or directory" the first time it is reached');
        }
      }
    }
  }
});

test('every Windows and macOS step ends deliberately, whatever its last command returned', () => {
  for (const [job, file] of [['windows', 'release-install.yml'], ['macos', 'macos-install.yml']]) {
    for (const s of jobSteps(job, file)) {
      if (/what this run proved/.test(s.name)) continue; // no native command in it
      assert.match(s.run, /\n\s*exit 0\s*$/, job + ': the step "' + s.name + '" does not end with an explicit exit 0: a command that fails on purpose leaves its status to the step');
    }
  }
});

test('the scope step passes under the runner wrapper, with a pqcheck that refuses with exit 2', { skip }, () => {
  const scope = jobSteps('windows').find(s => /scope rule/.test(s.name));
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

// The macOS guide's route is the Node script from the release page, and the job must run those lines
// and not a convenient substitute: no macOS executable ships, so a job that installed one would be
// testing a file the guide does not point at.
test('the macOS job runs the route the macOS guide gives', () => {
  const job = jobSteps('macos', 'macos-install.yml');
  const all = job.map(s => s.run).join('\n');
  const guide = read('cli/INSTALL.md');
  for (const [needle, why] of [
    ['shasum -a 256 -c', "the guide's download check"],
    ['node pqcheck.js selftest', "the guide's third step"],
    ['PQCHECK_FILE=./pqcheck.js sh install.sh', "the guide's install line"],
  ]) {
    assert.ok(all.includes(needle), 'the macOS job does not run ' + needle + ' (' + why + ')');
    assert.ok(guide.includes(needle), 'cli/INSTALL.md no longer gives ' + needle + ', and the job still runs it');
  }
  assert.ok(!/pqcheck-macos-arm64/.test(all), 'the macOS job installs an executable, and this release carries none');
  assert.ok(/--key key\.json --out ci\.json/.test(all), 'the macOS job does not run the report cycle the other two do');
});

test('the macOS scope step passes with a pqcheck that refuses with exit 2, under bash -e', { skip }, () => {
  const scope = jobSteps('macos', 'macos-install.yml').find(s => /scope rule/.test(s.name));
  assert.ok(scope, 'the macOS job no longer has a scope step');
  const tmp = fs.mkdtempSync(path.join(require('node:os').tmpdir(), 'mac-scope-'));
  const bin = path.join(tmp, 'bin');
  fs.mkdirSync(bin);
  fs.writeFileSync(path.join(bin, 'pqcheck'), '#!/bin/sh\nexit 2\n', { mode: 0o755 });
  const env = Object.assign({}, process.env, { PATH: bin + ':' + process.env.PATH });
  const run = script => spawnSync('bash', ['-e', '-c', script], { encoding: 'utf8', env });
  const good = run(scope.run);
  assert.equal(good.status, 0, 'the macOS scope step does not end zero: ' + (good.stdout || '') + (good.stderr || ''));
  assert.match(good.stdout, /refused with exit 2/);
  // Without the capture-and-assert, `bash -e` ends the step with the refusal's 2.
  const bad = run(scope.run.replace(/set \+e[\s\S]*?\[ "\$rc" -eq 2 \][^\n]*\n/, 'pqcheck scan 127.0.0.1 --own example.org --ports 1 >/dev/null 2>&1\n'));
  assert.notEqual(bad.status, 0, 'a bash step that ends on a deliberate refusal still passes: this check cannot fail');
});
