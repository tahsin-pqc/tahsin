# Installing pqcheck

Free only. Nothing here needs a paid account, certificate or service. After any install, run these two and paste the output if something looks wrong:

```
pqcheck version
pqcheck selftest
```

`selftest` uses only your own machine (a throwaway server on 127.0.0.1 and a throwaway key in memory). It writes no file and contacts nothing else.

## Status of each route (read this first)

| Route | Built here | Run on a real machine |
|---|---|---|
| Linux, Node script (`pqcheck.js`) | yes | run on Linux in a sandbox only |
| Kali / Debian `.deb` | built with dpkg-deb | **never installed on real Kali or Debian** |
| Windows `.exe` | built by GitHub Actions; its smoke test (version, doctor, import, verify, scope refusal) passed on a GitHub Windows runner | **not run on a real Windows PC by us** |
| macOS binary | **not built in v1.21.1** (the free macOS runner did not start; no macOS asset is in this release) | no |
| Termux (Android) | installer tested with a fake prefix | **no real device** |

There is no macOS executable in v1.21.1. On a Mac, use the Node route below (Node 18 or newer); it is the way until a later release adds the macOS asset after its job has run green. The Node route works on all three systems if you have Node 18 or newer (Node 24 or newer also tests hybrid key exchange with its own OpenSSL).

## Kali Linux / Debian / Ubuntu

```
sudo apt install ./pqcheck_1.21.1_all.deb     # needs nodejs >= 18
pqcheck selftest
```
No .deb yet? Use the Node route: `sudo apt install nodejs`, then `sh install.sh` (installs under /usr/local as root, else ~/.local; checks SHA-256 against SHA256SUMS-cli.txt, or use `PQCHECK_FILE=./pqcheck.js sh install.sh` offline). Optional extras Tahsin only reads files from: `sudo apt install nmap tshark sslyze testssl.sh`. Remove: `sudo apt remove pqcheck`.
If `pqcheck: command not found` after the Node route, add `~/.local/bin` to PATH.

## Windows 10/11

1. Install Node 18 or newer from nodejs.org (free) and run `node pqcheck.js selftest` with the pqcheck.js from the release. Or, once the release workflow has produced it, `irm https://github.com/tahsin-pqc/tahsin/releases/latest/download/install.ps1 | iex`, which downloads pqcheck-win-x64.exe, checks it against SHA256SUMS-cli.txt and refuses on mismatch.
2. Then `pqcheck selftest` in a new terminal.
3. The `.exe` is **not code-signed** (signing costs money). SmartScreen may warn: "More info", then "Run anyway", only after comparing its SHA-256 yourself if you did not use install.ps1: `Get-FileHash pqcheck-win-x64.exe -Algorithm SHA256` against SHA256SUMS-cli.txt.
4. `pqcheck dash` takes `--ascii`, and `NO_COLOR=1` turns colour off. Not tested on Windows by us. Any check the local Node/OpenSSL cannot perform is meant to print "not assessed"; selftest shows which.

## macOS

1. `brew install node` (free) or nodejs.org, then `node pqcheck.js selftest`. `sh install.sh` also works (it checks SHA-256 with shasum).
2. v1.21.1 ships no macOS executable. It was not built or tested. Use `node pqcheck.js` as in step 1. Not tested on macOS by us.

## Termux (Android)

`pkg install nodejs`, then `PQCHECK_FILE=pqcheck.js sh install.sh`, then `pqcheck selftest`. Use `pqcheck dash report.json` in a narrow terminal. No systemd; use cron for repeats.

## First real run

```
pqcheck keygen
pqcheck look example.org                      # public view of any domain, labelled not authorised
pqcheck scope add example.org
pqcheck scope consent example.org             # asks name and email of who agreed; recorded, not verified
pqcheck web example.org --check-ports         # deep checks, declared hosts only
pqcheck verify pqcheck-report-YYYY-MM-DD.json
```
