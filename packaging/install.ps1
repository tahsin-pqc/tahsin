# Installs the pqcheck executable for Windows. The executable is NOT code-signed (signing certificates cost money):
# Windows SmartScreen may warn. This script reads the release's SHA256SUMS-cli.txt, finds the line for
# pqcheck-win-x64.exe, downloads the file, hashes it, and only then moves it into place. Nothing is installed when the
# list does not name the file, and nothing is installed when the hash does not match.
#   irm https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.35/install.ps1 | iex
#
# Read, not run: this file was rewritten where there was no PowerShell and no Windows machine, so it was checked by
# reading it rather than by executing it. It creates no directory and writes no file until the release's list names the
# .exe: the only file it writes before the hash check is the .download file, which it deletes again on a mismatch.
$ErrorActionPreference = 'Stop'
# The version is baked in, never "latest": between the signing push and the release publish, latest still names the
# previous release, and the site's one-liner would install that build with a passing checksum.
$v = if ($env:PQCHECK_VERSION) { $env:PQCHECK_VERSION } else { '1.29.35' }
$base = "https://github.com/tahsin-pqc/tahsin/releases/download/v$v"
$dir = Join-Path $env:LOCALAPPDATA 'pqcheck'
$exe = Join-Path $dir 'pqcheck.exe'
$tmp = "$exe.download"
$sums = (Invoke-WebRequest "$base/SHA256SUMS-cli.txt" -UseBasicParsing).Content
$line = $sums -split "`n" | Where-Object { $_ -match '\spqcheck-win-x64\.exe\s*$' } | Select-Object -First 1
if (-not $line) {
  throw "this release has no Windows build: pqcheck-win-x64.exe is not listed in SHA256SUMS-cli.txt, so there is nothing to install and nothing was downloaded. The .exe is built by a CI run on a Windows runner; if a release has none, use an earlier release that lists it, or the Node route (run pqcheck.js with Node.js 18 or newer)."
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
