# Platform support matrix

TAH-010. What this project builds, on what, what was actually run, and what that does and does not
prove. A row marked "not verified" is a limit, not a promise.

Last updated: 2026-12-10. Every "last verified" line names the CI run it comes from. Nothing in this
table was verified on hardware this project does not have.

| platform | arch | package | built in CI | tested in CI | signing | last verified |
| --- | --- | --- | --- | --- | --- | --- |
| Linux | x64 | single-file executable (`pqcheck-linux-x64`), and a `.deb` | yes, `cli-build.yml` `executables` job on `ubuntu-latest` | smoke test on the runner: `version`, `doctor`, `import`, `verify`, and `scan` refused with exit 2 | none | run 47540945640, 2026-12-05, commit 6714aa7 |
| Debian / Kali | x64 | `.deb` from `packaging/build-deb.sh` | yes, `kali-deb` and `kali-clean` jobs on `ubuntu-latest` | install with `apt install ./file.deb`, every command once with the optional tools present and again with them removed, `install.sh` route on the same clean machine | none | run 47540945640, 2026-12-05, commit 6714aa7 |
| Debian / Kali | x64 | the `.deb` **from the release page**, installed with the lines in `cli/INSTALL.md` | not built here: it is the published file, checked against the release's `SHA256SUMS-cli.txt` | `release-install.yml` job `kali`: the `.deb`'s hash, `sudo apt install ./file.deb`, the installed `/usr/lib/pqcheck/pqcheck.js` compared with the release's `pqcheck.js`, `pqcheck-verify-install` with 0 failed, then the `install.sh` fallback and its `--uninstall` | none | added 2026-12-10; no run id yet, so this row is a claim about what the job does, not a result |
| macOS | any: the Node script; the job runs on an Intel x64 runner | the **Node script from the release page** (`pqcheck.js`), installed by the release's `install.sh` | not built here: it is the published file, checked with `shasum -a 256 -c` | `macos-install.yml` job `macos`: the downloads of `pqcheck.js` and `install.sh` and both their hashes (and a copy of `install.sh` with a byte added, required to miss), `node pqcheck.js selftest`, `PQCHECK_FILE=./pqcheck.js sh install.sh`, the installed file compared with the release's, `version`, `doctor`, a signed report that verifies, an edited report refused, and a scan of an undeclared host refused with exit 2 | none: the script is unsigned, and no macOS executable ships in this release | run 48569003898, 2026-12-10, on a hosted Intel macOS 15 runner through the Node-script route, every step of the job passed. Not a real Mac, and not Apple Silicon. The job is pinned to `macos-15-intel` and runs on a six-hourly schedule and on demand, not on a release: the Apple Silicon pool gave no machine on 2026-12-08 (five dispatches) or 2026-12-10 (three), this route is architecture-independent, and GitHub cancels an unacquired macOS job after about fifteen minutes whatever timeout the workflow sets |
| Windows | x64 | `pqcheck-win-x64.exe` **from the release page**, installed by the release's `install.ps1` | not built here: it is the published file | `release-install.yml` job `windows`: the guide's one-liner, the installed file compared with the release's hash (and a one-byte-flipped copy required to miss), `version`, `selftest`, `doctor`, a signed report that verifies, an edited report refused, and a scan of an undeclared host refused with exit 2 | none: unsigned, so SmartScreen warns | added 2026-12-10; no run id yet, so this row is a claim about what the job does, not a result |
| Windows | x64 | single-file executable (`pqcheck-win-x64.exe`) | yes, `executables` job on `windows-latest` | smoke test on the runner, same five steps | none: the executable is unsigned, so SmartScreen and Defender warnings are expected | run 47540945640, 2026-12-05, commit 6714aa7 |
| macOS | arm64 | single-file executable (`pqcheck-macos-arm64`); **not in v1.29.34**, where the last build is the v1.29.33 one | yes, `executables` job on `macos-latest` | smoke test on the runner, same five steps | ad-hoc signature only (`codesign --sign -`), not Developer ID, not notarized | run 47540945640, 2026-12-05, commit 6714aa7 |
| macOS | arm64, real Apple Silicon device | the same executable | - | not verified | - | TAH-012: not tested. Gatekeeper behaviour on a real Mac is not known from here |
| Kali | x64, real VM or device | the same `.deb` | - | not verified | - | TAH-011: not tested. The `.deb` was installed on an Ubuntu runner with Kali tools, which is not Kali |

## What each column means
- **built in CI** means a workflow produced the file on a hosted runner. It is not evidence that the
  artifacts of the last run were published; releases are built by the `release` job on a tag.
- The two rows marked **from the release page** are the other question: not whether this tree builds a
  file, but whether the file on the release page installs and runs, installed by the line the guide
  gives. That is what a reader does, and it is the only route that would catch a release whose attached
  `.deb` or `.exe` is not the one the tree's checksum list describes.
- **tested in CI** is the smoke set in `cli-build.yml`: `version`, `doctor`, `import` a fixture capture,
  `verify` the signed report, and a `scan` that must be refused with exit 2. It is a smoke test, not a
  functional test of every command.
- **signing**: none of these artifacts carries a signature a platform trusts. On Windows that means
  warnings; on macOS it means Gatekeeper treats the file as unsigned. A paid Apple Developer ID and a
  notarization step would change the macOS row, and that is TAH-013: the decision was no, because it
  costs money and the standing rule is zero spend.

## Reproducing a row
1. Open the run named in the row and download its artifact, or build locally with `node cli/build.js`.
2. Check the file against `SHA256SUMS.txt` where the release published one.
3. Run the five smoke steps by hand:
   `version`, `doctor`, `import <capture> --own <ip> --key key.json --out r.json`,
   `verify r.json --key key.json`, and `scan 127.0.0.1 --own example.org --ports 1` (this one must
   exit 2: the tool refuses to scan what it does not own).

## Not in this table
- Anything ARM on Linux, anything 32-bit, anything musl, and any BSD. No build or test exists for them.
- A clean physical Windows machine, which is what the brief asks for and what a hosted runner is not.
- The browser-based tool: it needs no install and runs in Chrome; its own limits are in
  `RELEASE_READINESS.md`.
