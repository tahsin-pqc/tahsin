// Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
// install.ps1 read the release's SHA256SUMS-cli.txt as text and split it on newlines. GitHub serves a
// release asset as application/octet-stream, and PowerShell 7 hands that back as a byte array, so the
// split produced nothing, the "this release has no Windows build" guard fired on a file that was fine,
// and the Windows install route had never worked from a release page until release-install.yml ran it
// (run 48540989756). Windows PowerShell 5.1 returns a string for the same request, which is why reading
// the script was not enough to see it.
//
// These checks run the actual parsing block from install.ps1 under PowerShell, with the response as a
// byte array and as a string, and require the same line from both. They skip when PowerShell is not
// installed; GitHub's ubuntu and windows runners both have it, and `npm test` runs there.
const { test } = require('node:test');
const assert = require('node:assert');
const fs = require('node:fs');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const ROOT = path.join(__dirname, '..');
const src = fs.readFileSync(path.join(ROOT, 'packaging/install.ps1'), 'utf8');

const START = '# >>> sums-text';
const END = '# <<< sums-text';
const block = (() => {
  const a = src.indexOf(START);
  const b = src.indexOf(END);
  assert.ok(a >= 0 && b > a, 'install.ps1 no longer marks its sums-parsing block with ' + START + ' / ' + END);
  return src.slice(a, b);
})();

const pwsh = ['pwsh', 'pwsh.exe'].find(cmd => {
  const r = spawnSync(cmd, ['-NoProfile', '-Command', 'exit 0']);
  return !r.error && r.status === 0;
});

const skip = pwsh ? false : 'PowerShell is not installed on this machine; GitHub runners have it';

// [char]10 is LF, so this file needs no PowerShell backtick escapes.
const SCRIPT = String.raw`$ErrorActionPreference = 'Stop'
${block}
$lines = @('435418ce613d76f32f468e806e3cfe6735cf078e72de15ce580f11c75fd93115  install.ps1', '37561bd268d792f8a4efbb75a5594542e145880b542279d363892df276a2d5e0  pqcheck-win-x64.exe')
$text = $lines -join [char]10
$bytes = [Text.Encoding]::UTF8.GetBytes($text)
$a = Get-SumsText ([pscustomobject]@{ Content = $bytes })
$b = Get-SumsText ([pscustomobject]@{ Content = $text })
if ($a -ne $b) { Write-Output 'MISMATCH: byte array and string decode differently'; exit 1 }
$la = ($a -split "\r?\n" | Where-Object { $_ -match '\spqcheck-win-x64\.exe\s*$' } | Select-Object -First 1)
$lb = ($b -split "\r?\n" | Where-Object { $_ -match '\spqcheck-win-x64\.exe\s*$' } | Select-Object -First 1)
if (-not $la) { Write-Output 'NO LINE from the byte-array response'; exit 1 }
if ($la -ne $lb) { Write-Output 'MISMATCH: the two responses yield different lines'; exit 1 }
Write-Output ('OK ' + $la)
`;

test('install.ps1 finds the Windows line in the sums file whether it arrives as text or as bytes', { skip }, () => {
  const r = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-Command', SCRIPT], { encoding: 'utf8' });
  assert.equal(r.status, 0, 'the parsing block failed: ' + (r.stdout || '') + (r.stderr || ''));
  assert.match(r.stdout, /^OK 37561bd268d792f8a4efbb75a5594542e145880b542279d363892df276a2d5e0 {2}pqcheck-win-x64\.exe$/m,
    'the parsed line is not the pqcheck-win-x64.exe line: ' + r.stdout);
});

test('install.ps1 never splits the sums response without decoding it first', () => {
  assert.ok(/Get-SumsText \$resp/.test(src), 'install.ps1 does not pass the sums response through Get-SumsText');
  assert.ok(!/\(Invoke-WebRequest[^)]*SHA256SUMS-cli\.txt[^)]*\)\.Content/.test(src),
    'install.ps1 takes .Content straight from the sums request again: on PowerShell 7 that is a byte array, the split finds no line, and the guard fires on a good release');
  // The failure message has to name the shape it got, or the next occurrence looks like a release with
  // no Windows build all over again.
  assert.match(src, /arrived as \$kind/, 'the guard no longer says which shape the list arrived in');
});

// The same trap, one step later: the Windows job in release-install.yml reads the release's sums file
// to check the installed exe against it, and it did `(Invoke-WebRequest ...).Content` too. It failed on
// a release that lists the file (run 48547380030), after the install step had already succeeded. The
// workflow cannot use install.ps1's function - there is no checkout in that job, on purpose - so it
// carries the same decode inline, and this runs the workflow's own lines against a byte array.
const WF = '.github/workflows/release-install.yml';

function workflowSumsBlock() {
  const wf = fs.readFileSync(path.join(ROOT, WF), 'utf8');
  const a = wf.indexOf('          $resp = Invoke-WebRequest "$env:BASE/SHA256SUMS-cli.txt"');
  const b = wf.indexOf('          if (-not $line) {', a);
  assert.ok(a > 0 && b > a, WF + ' no longer has the sums read this check knows how to run');
  const lines = wf.slice(a, b).split('\n').map(l => l.replace(/^ {10}/, ''));
  // The download is the one line replaced: everything else is the workflow's own text.
  lines[0] = '$resp = [pscustomobject]@{ Content = $content }';
  return lines.join('\n');
}

test('the Windows job parses the sums file it downloads, byte array or text', { skip }, () => {
  const script = String.raw`$ErrorActionPreference = 'Stop'
$lines0 = @('435418ce613d76f32f468e806e3cfe6735cf078e72de15ce580f11c75fd93115  install.ps1', '37561bd268d792f8a4efbb75a5594542e145880b542279d363892df276a2d5e0  pqcheck-win-x64.exe')
$text = $lines0 -join [char]10
foreach ($content in @([Text.Encoding]::UTF8.GetBytes($text), $text)) {
${workflowSumsBlock()}
  if (-not $line) { Write-Output ('NO LINE for content type ' + $content.GetType().Name); exit 1 }
  Write-Output ('OK ' + $line)
}
`;
  const r = spawnSync(pwsh, ['-NoProfile', '-NonInteractive', '-Command', script], { encoding: 'utf8' });
  assert.equal(r.status, 0, 'the Windows job cannot find the line: ' + (r.stdout || '') + (r.stderr || ''));
  const oks = (r.stdout.match(/^OK 37561bd268d792f8a4efbb75a5594542e145880b542279d363892df276a2d5e0 {2}pqcheck-win-x64\.exe$/gm) || []).length;
  assert.equal(oks, 2, 'both a byte-array and a text response must yield the line, got: ' + r.stdout);
});

test('the Windows job never splits a downloaded response without decoding it first', () => {
  const wf = fs.readFileSync(path.join(ROOT, WF), 'utf8');
  assert.ok(!/\(Invoke-WebRequest[^)]*\)\.Content/.test(wf),
    WF + ' takes .Content straight from a request again: on PowerShell 7 that is a byte array and the split finds nothing');
  assert.match(wf, /-is \[byte\[\]\]/, WF + ' has no byte-array branch in its sums read');
  assert.match(wf, /arrived as \$kind/, WF + ' no longer says which shape the list arrived in');
});
