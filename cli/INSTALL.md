# Installing pqcheck

Free only. Nothing here needs a paid account, certificate or service. After any install, run these two and paste the output if something looks wrong:

```
pqcheck version
pqcheck selftest
```

`selftest` uses only your own machine (a throwaway server on 127.0.0.1 and a throwaway key in memory). It writes no file and contacts nothing else.

## Status of each route (read this first)

| Route | State |
|---|---|
| Linux, Node script (`pqcheck.js`) | built and smoke-tested by CI on a Linux runner (CI run 47164970263, green) |
| Kali `.deb` | CI installs it in a Kali container and imports real nmap, sslyze, testssl and tshark output (same run, green). **Not yet installed by a person on a real Kali machine.** |
| Windows `.exe` | built and smoke-tested by CI on a Windows runner (version, doctor, import, verify, scope refusal; same run, green). **Not run by a person on a real Windows machine. Not code-signed.** |
| macOS | **no native macOS build exists.** The macOS runner never started, so v1.21.1 ships without a macOS asset. Use the Node script route below. The native build is untested. |
| Termux (Android) | installer tested with a fake prefix only. **No real device.** |

The Node route works on Linux, Windows and macOS with Node 18 or newer (Node 24 or newer also tests hybrid key exchange with its own OpenSSL).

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

There is no native macOS binary in this release (the CI macOS runner did not start). Use the Node script, which is the same program:

1. `brew install node` (free) or nodejs.org.
2. Download `pqcheck.js` and `SHA256SUMS-cli.txt` from the release page, check it: `shasum -a 256 pqcheck.js` against the line for pqcheck.js.
3. `node pqcheck.js selftest`. To get a `pqcheck` command, `PQCHECK_FILE=./pqcheck.js sh install.sh` (installs under ~/.local, checks nothing online) or `sh install.sh` (downloads pqcheck.js and verifies its SHA-256).

Nothing here has been run on macOS by us. A native build, when one exists, will be unsigned and not notarised, and Gatekeeper will warn.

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
