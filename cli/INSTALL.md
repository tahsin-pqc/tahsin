# Installing pqcheck

The short, end-to-end version of this page (prerequisites, first run, what the output means, what to
do on failure) is [../docs/INSTALL.md](../docs/INSTALL.md). This page keeps the per-system detail.

Free only. Nothing here needs a paid account, certificate or service. After any install, run these two and paste the output if something looks wrong:

```
pqcheck version
pqcheck selftest
```

`selftest` uses only your own machine (a throwaway server on 127.0.0.1 and a throwaway key in memory). It writes no file and contacts nothing else.

## Status of each route (read this first)

| Route | State |
|---|---|
| Linux, Node script (`pqcheck.js`) | built and smoke-tested by the release workflow on a Linux runner; the run id is in the release notes, not in this tree |
| Kali `.deb` | CI installs it in a Kali container and imports real nmap, sslyze, testssl and tshark output (same run, green). **Not yet installed by a person on a real Kali machine.** |
| Windows `.exe` | built and smoke-tested by CI on a Windows runner (version, doctor, import, verify, scope refusal; same run, green). **Not run by a person on a real Windows machine. Not code-signed.** |
| macOS (arm64) | **Not in v1.29.34.** The current macOS build is the v1.29.33 one, built and smoke-tested by CI on an Apple Silicon runner (version, doctor, import, verify, scope refusal; same run, green). **Not run by a person on a real Mac, not code-signed and not notarised**, and the security advisory does not affect it. The Node script route below is the same program. |
| Termux (Android) | installer tested with a fake prefix only. **No real device.** |

The Node route works on Linux, Windows and macOS with Node 18 or newer (Node 24 or newer also tests hybrid key exchange with its own OpenSSL).

## Kali Linux / Debian / Ubuntu

```
sudo apt update
sudo apt install ./pqcheck_1.29.33_all.deb      # the package the published release carries; apt also installs what it needs
pqcheck-verify-install                           # runs every command once, prints ok / FAIL / SKIP
```

What apt does with the package (`Depends` and `Recommends` in its control file):

| Package | Role | If it is missing |
|---|---|---|
| `nodejs` (18 or newer) | required, apt installs it | pqcheck cannot run |
| `nmap`, `tshark`, `sslyze`, `testssl.sh` | recommended: apt installs them by default; `--no-install-recommends` skips them | Tahsin names the missing tool (`pqcheck doctor`) and carries on: you can still scan declared hosts with its own TLS probe, import files from tools run elsewhere, report and verify |
| `metasploit-framework` | suggested only, never installed for you | file import/export of Metasploit XML and resource scripts still works; only reading a live workspace needs it |

Nothing from those tools is bundled. Kali installs testssl.sh as the command `testssl`; pqcheck looks for both names.

**Two `.deb` names.** `pqcheck_1.29.33_all.deb` is the package the published release carries: download it from the Releases page. `pqcheck_1.29.34_all.deb` is the one this tree builds: `sh packaging/build-deb.sh` writes `dist/pqcheck_1.29.34_all.deb`, and the installed `pqcheck version` reports 1.29.34. It has no release page yet, so build it here and install the file it writes.

Commands after install: `pqcheck COMMAND`, and each command also as its own program: pqcheck-scan, pqcheck-host, pqcheck-web, pqcheck-look, pqcheck-osint, pqcheck-import, pqcheck-export, pqcheck-verify, pqcheck-scope, pqcheck-selftest, pqcheck-doctor, pqcheck-keygen, pqcheck-dash, pqcheck-chain, pqcheck-diff, pqcheck-config, pqcheck-report, pqcheck-repo, pqcheck-update-check. `pqcheck-scan HOST` is the same as `pqcheck scan HOST`. `pqcheck-verify-install --online` also runs the three commands that use the internet (look, osint, update-check). Tab completion for bash and zsh and `man pqcheck` come with the package. Remove: `sudo apt remove pqcheck`.

No .deb? `sh install.sh` (from the same Releases page) installs the Node script and all the pqcheck-* names under /usr/local as root, else ~/.local; it checks SHA-256 against SHA256SUMS-cli.txt, or `PQCHECK_FILE=./pqcheck.js sh install.sh` offline. Then `sudo apt install nodejs nmap tshark sslyze testssl.sh` for the optional tools. If `pqcheck: command not found`, add `~/.local/bin` to PATH.

## Windows 10/11

1. Install Node 18 or newer from nodejs.org (free) and run `node pqcheck.js selftest` with the pqcheck.js from the release. Or, once the release workflow has produced it, `irm https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.33/install.ps1 | iex`, which downloads pqcheck-win-x64.exe, checks it against SHA256SUMS-cli.txt and refuses on mismatch.
2. Then `pqcheck selftest` in a new terminal.
3. The `.exe` is **not code-signed** (signing costs money). SmartScreen may warn: "More info", then "Run anyway", only after comparing its SHA-256 yourself if you did not use install.ps1: `Get-FileHash pqcheck-win-x64.exe -Algorithm SHA256` against SHA256SUMS-cli.txt.
4. `pqcheck dash` takes `--ascii`, and `NO_COLOR=1` turns colour off. Not tested on Windows by us. Any check the local Node/OpenSSL cannot perform is meant to print "not assessed"; selftest shows which.

## macOS

v1.29.34 carries no macOS file. The last macOS build is the v1.29.33 `pqcheck-macos-arm64`, built and smoke-tested on a GitHub Apple Silicon runner and never run on a real Mac; the security advisory does not affect it. It is unsigned and not notarised, so Gatekeeper will warn; compare its SHA-256 with the `pqcheck-macos-arm64` line in the v1.29.33 `SHA256SUMS-cli.txt` before you keep it. The Node script is the same program:

1. `brew install node` (free) or nodejs.org.
2. Download `pqcheck.js` and `SHA256SUMS-cli.txt` from the release page, check it: `shasum -a 256 pqcheck.js` against the line for pqcheck.js.
3. `node pqcheck.js selftest`. To get a `pqcheck` command, `PQCHECK_FILE=./pqcheck.js sh install.sh` (installs under ~/.local, checks nothing online) or `sh install.sh` (downloads pqcheck.js and verifies its SHA-256).

Nothing here has been run on a real Mac by us: the arm64 executable was built and smoke-tested on a runner only.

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

## Removing an install

Each route is undone by its own tool, and neither one touches your reports, keys or scope file.

- **Debian package:** `sudo apt remove pqcheck`. That removes `/usr/bin/pqcheck`, the 23 `/usr/bin/pqcheck-*` launchers and `/usr/lib/pqcheck/`.
- **install.sh (the curl route):** run the same script with `--uninstall` and the same prefix you installed with. Without a prefix it picks the same one it installed to (root: `/usr/local`, otherwise `~/.local`); with one, pass it again:

  ```
  curl -fsSL https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.33/install.sh | sh -s -- --uninstall
  PREFIX=/usr/local sh install.sh --uninstall
  ```

  It removes only what it wrote: `$PREFIX/lib/pqcheck/pqcheck.js`, that directory if it is then empty, and the `pqcheck` and `pqcheck-<command>` entries in `$PREFIX/bin` that still point at that file (a symlink to it, or a wrapper that runs it). Anything else in those directories is left alone, including the install record `$PREFIX/lib/pqcheck/pqcheck.installed.sha256` when it does not hold a hash this installer wrote. If install.sh fails after writing the files, it now removes what it wrote before it exits.

  **One record per prefix.** The record of what was installed lives in the prefix, not in your home directory, so two users who install into the same prefix share it: the second install overwrites the first one's record, and either user's `--uninstall` removes the whole install, not only their own copy. Install into your own prefix (`PREFIX=$HOME/.local`, the default when you are not root) if that matters.

## Importing a capture on a fresh install

The package no longer ships a sample capture, so `pqcheck-verify-install` skips the import step unless you give it one:

```
PQCHECK_EXAMPLE=/path/to/capture.pcap pqcheck-verify-install
```

Any capture you are allowed to read works: a handshake on a host you own, or one from a test VM. `pqcheck import capture.pcap` runs the same step by hand.

## Rebuilding pqcheck.js from source

The source of record for the published release is the tagged tree itself: `git archive --format=tar.gz v1.29.33` writes it, and the "Source code" archives GitHub attaches to the tag are the same files. Unpack it, run `node cli/build.js`, and `sha256sum pqcheck.js` should match the `pqcheck.js` line in `SHA256SUMS-cli.txt`.

`SHA256SUMS.txt` covers the published site files, not the CLI build: pqcheck.js is not produced from them. The tagged tree is the only input the CLI needs.
