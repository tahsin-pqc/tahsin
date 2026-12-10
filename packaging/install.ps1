# Installs the pqcheck executable for Windows. The executable is NOT code-signed (signing certificates cost money):
# Windows SmartScreen may warn. This script reads the release's SHA256SUMS-cli.txt, finds the line for
# pqcheck-win-x64.exe, downloads the file, hashes it, and only then moves it into place. Nothing is installed when the
# list does not name the file, and nothing is installed when the hash does not match.
#   irm https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.55/install.ps1 | iex
#
# Read, not run: this file was rewritten where there was no PowerShell and no Windows machine, so it was checked by
# reading it rather than by executing it. It creates no directory and writes no file until the release's list names the
# .exe: the only file it writes before the hash check is the .download file, which it deletes again on a mismatch.
$ErrorActionPreference = 'Stop'
# The version is baked in, never "latest": between the signing push and the release publish, latest still names the
# previous release, and the site's one-liner would install that build with a passing checksum.
$v = if ($env:PQCHECK_VERSION) { $env:PQCHECK_VERSION } else { '1.29.55' }
$base = "https://github.com/tahsin-pqc/tahsin/releases/download/v$v"
$dir = Join-Path $env:LOCALAPPDATA 'pqcheck'
$exe = Join-Path $dir 'pqcheck.exe'
$tmp = "$exe.download"
$sums = $null
# GitHub serves a release asset as application/octet-stream, and PowerShell 7 then hands back the body
# as a byte array, not a string. Splitting that produced nothing and the guard below fired on a file
# that was fine: run 48540989756, the first run of release-install.yml, which is the only time this
# route was ever executed. Windows PowerShell 5.1 returns a string for the same request, so a script
# that works in one and not the other is exactly the kind of thing only a test can keep fixed.
# >>> sums-text (tests/installer-sums.test.js runs the block between these two markers)
function Get-SumsText($response) {
  $c = $response.Content
  if ($c -is [byte[]]) { return [Text.Encoding]::UTF8.GetString($c) }
  if ($c -is [string]) { return $c }
  return [string]$c
}
# <<< sums-text
$resp = Invoke-WebRequest "$base/SHA256SUMS-cli.txt" -UseBasicParsing
$sums = Get-SumsText $resp
$lines = $sums -split "\r?\n" | Where-Object { $_.Trim() -ne '' }
$line = $lines | Where-Object { $_ -match '\spqcheck-win-x64\.exe\s*$' } | Select-Object -First 1
if (-not $line) {
  # Say which shape the list arrived in, so a repeat of this failure names its own cause instead of
  # looking like a release with no Windows build.
  $kind = if ($resp.Content -is [byte[]]) { 'a byte array (application/octet-stream)' } else { 'a ' + $resp.Content.GetType().Name }
  throw "this release has no Windows build: pqcheck-win-x64.exe is not listed in SHA256SUMS-cli.txt, so there is nothing to install and nothing was downloaded. The list arrived as $kind and parsed to $($sums.Length) characters in $($lines.Count) non-empty line(s), and none of them names pqcheck-win-x64.exe. The .exe is built by a CI run on a Windows runner; if a release has none, use an earlier release that lists it, or the Node route (run pqcheck.js with Node.js 18 or newer)."
}
$want = ($line -split '\s+')[0].ToLower()
New-Item -ItemType Directory -Force $dir | Out-Null
Invoke-WebRequest "$base/pqcheck-win-x64.exe" -OutFile $tmp -UseBasicParsing
$got = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
if ($want -ne $got) {
  Remove-Item $tmp -Force
  throw "checksum mismatch (want $want, got $got). Nothing was installed."
}
if (Test-Path $exe) {
  # The move below overwrites the previous build, so this installer leaves no copy of it behind: a user who is
  # upgrading to get away from the loopback key does not end up with the old build still on disk under a .bak name.
  Write-Host "replacing the previous build at $exe; this installer keeps no backup of it"
}
Move-Item $tmp $exe -Force
$p = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($p -notlike "*$dir*") { [Environment]::SetEnvironmentVariable('Path', "$p;$dir", 'User') }
& $exe version
Write-Host "installed to $exe (open a new terminal to use 'pqcheck')"
