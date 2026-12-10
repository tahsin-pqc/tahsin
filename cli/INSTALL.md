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

| Route | Built and tested from this tree | Installed from the release page |
|---|---|---|
| Linux, Node script (`pqcheck.js`) | the release workflow builds it on a Linux runner; the run id is in the release notes, not in this tree | not run: the guides below cover Kali and Windows, and those two are the jobs that exist |
| Kali `.deb` | `cli-build.yml` jobs `kali-deb` and `kali-clean` install it in a Kali container and import real nmap, sslyze, testssl and tshark output | `release-install.yml` job `kali`: the published `.deb`, checked against the release's own `SHA256SUMS-cli.txt`, installed with the lines below, then `pqcheck-verify-install`. **Not yet installed by a person on a real Kali machine.** |
| Windows `.exe` | `cli-build.yml` job `executables` smoke-tests it on a Windows runner: version, doctor, import, verify, and a scan refused with exit 2 | `release-install.yml` job `windows`: the published `install.ps1` one-liner, then version, selftest, doctor, a signed report that verifies, and the same refusal. **Not run by a person on a real Windows machine. Not code-signed.** |
| macOS (arm64) | **No macOS file in v1.29.57.** The last macOS build is the v1.29.33 one, built and smoke-tested by CI on an Apple Silicon runner (version, doctor, import, verify, scope refusal; same run, green). **Not run by a person on a real Mac, not code-signed and not notarised**, and the security advisory does not affect it. The Node script route below is the same program. | `macos-install.yml` job `macos`: the Node route from the release page - the download and its `shasum -a 256 -c`, `node pqcheck.js selftest`, `PQCHECK_FILE=./pqcheck.js sh install.sh`, then version, doctor, the report cycle and the scope refusal. **Not run by a person on a real Mac.** |
| Termux (Android) | installer tested with a fake prefix only. **No real device.** | no job: there is no Termux runner, and inventing one would not be a device |

A step written below and not run by a job is a claim nobody checks. `release-install.yml` (`kali`,
`windows`) and `macos-install.yml` (`macos`) are the whole list of install steps this project proves;
the Termux section says plainly that no job covers it.

The Node route works on Linux, Windows and macOS with Node 18 or newer (Node 24 or newer also tests hybrid key exchange with its own OpenSSL).

## Kali Linux / Debian / Ubuntu

```
curl -fLO https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.57/pqcheck_1.29.57_all.deb
curl -fsSLO https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.57/SHA256SUMS-cli.txt
grep '  pqcheck_1.29.57_all.deb$' SHA256SUMS-cli.txt > deb.sum
sha256sum -c deb.sum                             # must print: pqcheck_1.29.57_all.deb: OK
sudo apt update
sudo apt install ./pqcheck_1.29.57_all.deb      # the package the published release carries; apt also installs what it needs
pqcheck-verify-install                           # runs every command once, prints ok / FAIL / SKIP
```

Job `kali` in `.github/workflows/release-install.yml` runs exactly these lines against the release
page, and then checks three things a reader cannot see from the output: the installed
`/usr/lib/pqcheck/pqcheck.js` is the release's own `pqcheck.js` byte for byte, `pqcheck version` prints
the version the release is tagged with, and the four Recommends (`nmap`, `tshark`, `sslyze`,
`testssl.sh`) really were installed, which is the one line of the table above that could quietly stop
being true. It runs `apt install` with `-y`; that flag is the only difference, because a container
cannot answer the prompt.

What apt does with the package (`Depends` and `Recommends` in its control file):

| Package | Role | If it is missing |
|---|---|---|
| `nodejs` (18 or newer) | required, apt installs it | pqcheck cannot run |
| `nmap`, `tshark`, `sslyze`, `testssl.sh` | recommended: apt installs them by default; `--no-install-recommends` skips them | Tahsin names the missing tool (`pqcheck doctor`) and carries on: you can still scan declared hosts with its own TLS probe, import files from tools run elsewhere, report and verify |
| `metasploit-framework` | suggested only, never installed for you | file import/export of Metasploit XML and resource scripts still works; only reading a live workspace needs it |

Nothing from those tools is bundled. Kali installs testssl.sh as the command `testssl`; pqcheck looks for both names.

**One `.deb` name.** `pqcheck_1.29.57_all.deb` is the package the published release carries: download it from the Releases page. `sh packaging/build-deb.sh` builds the same package from this tree into `dist/pqcheck_1.29.58_all.deb`, and the installed `pqcheck version` reports 1.29.58.

Commands after install: `pqcheck COMMAND`, and each command also as its own program: pqcheck-scan, pqcheck-host, pqcheck-web, pqcheck-look, pqcheck-osint, pqcheck-import, pqcheck-export, pqcheck-verify, pqcheck-scope, pqcheck-selftest, pqcheck-doctor, pqcheck-keygen, pqcheck-dash, pqcheck-chain, pqcheck-diff, pqcheck-config, pqcheck-report, pqcheck-repo, pqcheck-update-check. `pqcheck-scan HOST` is the same as `pqcheck scan HOST`. `pqcheck-verify-install --online` also runs the three commands that use the internet (look, osint, update-check). Tab completion for bash and zsh and `man pqcheck` come with the package. Remove: `sudo apt remove pqcheck`.

No .deb? `sh install.sh` (from the same Releases page) installs the Node script and all the pqcheck-* names under /usr/local as root, else ~/.local; it checks SHA-256 against SHA256SUMS-cli.txt, or `PQCHECK_FILE=./pqcheck.js sh install.sh` offline. Then `sudo apt install nodejs nmap tshark sslyze testssl.sh` for the optional tools. If `pqcheck: command not found`, add `~/.local/bin` to PATH.

## Windows 10/11

Job `windows` in `.github/workflows/release-install.yml` runs the steps below on a hosted Windows
runner, in this order, against the release page. A step that is not in that job is a claim nobody
checks, so this list stops where the job stops.

1. Install it, in PowerShell:

   ```
   irm https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.57/install.ps1 | iex
   ```

   It downloads `pqcheck-win-x64.exe`, reads the line for it in the release's `SHA256SUMS-cli.txt`,
   hashes the download, and refuses on a mismatch; on success it moves the file to
   `%LOCALAPPDATA%\pqcheck\pqcheck.exe` and adds that directory to your user `PATH`. Nothing is
   installed when the release lists no Windows build or the hash does not match.
2. Open a new terminal, so `pqcheck` resolves. The job reads the directory back out of the user `PATH`
   and fails when the installer did not write it: that is the part of "open a new terminal" a script
   can check.
3. `pqcheck version` must print the release's version and `- by Osama Mohamed`; `pqcheck selftest`
   must end with `All checks passed`; `pqcheck doctor` must exit 0.
4. A signed report, with no network and no external tool:

   ```
   pqcheck import ci-cbom.json --key key.json --out ci.json
   pqcheck verify ci.json --key key.json
   pqcheck report ci.json --out ci.html --key key.json
   ```

   `import` reads a CycloneDX CBOM, `verify` prints `VALID.`, and `report` writes one self-contained
   HTML page. The job writes its own three-algorithm CBOM and checks the counts it produces, so a
   change in the importer or the classifier fails the job instead of passing quietly.
5. An edited report must be refused: the job changes one field of that report and requires `verify` to
   exit non-zero.
6. `pqcheck scan 127.0.0.1 --own example.org --ports 1` must exit 2: the tool refuses to scan a host
   that was not declared.

Two things are true and are not checked by that job. The `.exe` is **not code-signed** (a certificate
costs money), so SmartScreen may warn: "More info", then "Run anyway". And no person has run any of
this on a real Windows PC, only a hosted runner. If you would rather check the file yourself than
trust `install.ps1`, compare it to the release's own list:

```
Get-FileHash $env:LOCALAPPDATA\pqcheck\pqcheck.exe -Algorithm SHA256
```

against the `pqcheck-win-x64.exe` line of `SHA256SUMS-cli.txt`. The job does that comparison too, and
flips one byte of a copy to prove the comparison can fail.

`pqcheck dash` takes `--ascii`, and `NO_COLOR=1` turns colour off. Any check the local OpenSSL cannot
perform prints "not assessed"; `selftest` shows which.

## macOS

The release carries no macOS executable, so the route below is the Node script, which is the same
program. Job `macos` in `.github/workflows/macos-install.yml` runs these three steps on a
`macos-15-intel` runner, against the release page. The label is pinned, and it is Intel, because the
Apple Silicon macOS pool is the one that keeps handing out no machine: it served a runner on 2026-12-05
and refused three dispatches on 2026-12-10. Nothing in this route depends on the architecture, which is
why an Intel runner can prove it. The job runs on a six-hourly schedule and on demand, not on a release:
GitHub cancels a macOS job that no runner has picked up after about fifteen minutes, whatever timeout
the workflow sets, so a short pool would otherwise turn a good release red. The release path
(`release-install.yml`) covers Windows and Kali, whose runners have never been refused.

1. Node 18 or newer: `brew install node` (free) or nodejs.org. The job checks the runner's Node is 18
   or newer instead of running `brew install node`, because the runner image already has it; that is
   the one line of this section no job executes, and it is a package install, not this project's code.
2. Download `pqcheck.js`, `install.sh` and `SHA256SUMS-cli.txt` from the release page and check both
   downloads: `shasum -a 256 -c` against the `pqcheck.js` line and against the `install.sh` line. The
   next step runs `install.sh`, so it has to be fetched too, and it is checked the same way.
3. `node pqcheck.js selftest`, then `PQCHECK_FILE=./pqcheck.js sh install.sh` to get a `pqcheck`
   command under `~/.local`. The job then checks the installed file is the release's `pqcheck.js` byte
   for byte, runs `version` and `doctor`, imports a CBOM to a signed report that verifies, refuses an
   edited one, and requires a scan of an undeclared host to exit 2.

What that does not prove: that a person ran it on a real Mac, or on Apple Silicon. It is a hosted Intel
macOS 15 runner, and Gatekeeper behaviour on a real machine is still unknown from here.

The last macOS executable is the v1.29.33 `pqcheck-macos-arm64`, built and smoke-tested on a GitHub
Apple Silicon runner and never run on a real Mac; the security advisory does not affect it. It is
unsigned and not notarised, so Gatekeeper will warn; compare its SHA-256 with the `pqcheck-macos-arm64`
line in the v1.29.33 `SHA256SUMS-cli.txt` before you keep it. A release that ships a macOS file would
put that route back in this section and in the job together.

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
  curl -fsSL https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.57/install.sh | sh -s -- --uninstall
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

The source of record for the published release is the tagged tree itself: `git archive --format=tar.gz v1.29.49` writes it, and the "Source code" archives GitHub attaches to the tag are the same files. Unpack it, run `node cli/build.js`, and `sha256sum pqcheck.js` should match the `pqcheck.js` line in `SHA256SUMS-cli.txt`.

`SHA256SUMS.txt` covers the published site files, not the CLI build: pqcheck.js is not produced from them. The tagged tree is the only input the CLI needs.
