# Installs the pqcheck executable for Windows. The executable is NOT code-signed (signing certificates cost money):
# Windows SmartScreen may warn. This script checks the SHA-256 against the release's SHA256SUMS-cli.txt before it keeps the file.
#   irm https://github.com/tahsin-pqc/tahsin/releases/latest/download/install.ps1 | iex
$ErrorActionPreference = 'Stop'
$base = if ($env:PQCHECK_VERSION) { "https://github.com/tahsin-pqc/tahsin/releases/download/v$($env:PQCHECK_VERSION)" } else { 'https://github.com/tahsin-pqc/tahsin/releases/latest/download' }
$dir = Join-Path $env:LOCALAPPDATA 'pqcheck'; New-Item -ItemType Directory -Force $dir | Out-Null
$exe = Join-Path $dir 'pqcheck.exe'; $tmp = "$exe.download"
Invoke-WebRequest "$base/pqcheck-win-x64.exe" -OutFile $tmp
$sums = (Invoke-WebRequest "$base/SHA256SUMS-cli.txt").Content
$want = ($sums -split "`n" | Where-Object { $_ -match ' pqcheck-win-x64\.exe\s*$' } | Select-Object -First 1) -split ' ' | Select-Object -First 1
$got = (Get-FileHash $tmp -Algorithm SHA256).Hash.ToLower()
if (-not $want -or $want.ToLower() -ne $got) { Remove-Item $tmp -Force; throw "checksum mismatch (want $want, got $got). Nothing was installed." }
Move-Item $tmp $exe -Force
$p = [Environment]::GetEnvironmentVariable('Path', 'User'); if ($p -notlike "*$dir*") { [Environment]::SetEnvironmentVariable('Path', "$p;$dir", 'User') }
& $exe version; Write-Host "installed to $exe (open a new terminal to use 'pqcheck')"
