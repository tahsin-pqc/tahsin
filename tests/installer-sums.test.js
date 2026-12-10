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
