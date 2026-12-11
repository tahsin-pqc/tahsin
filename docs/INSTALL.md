# Installing and running pqcheck

`pqcheck` reads cryptography evidence you already hold — nmap XML, tshark JSON or a capture file,
sslyze JSON, testssl output, a CycloneDX CBOM, a Metasploit XML export — and writes one dated JSON
report signed with ML-DSA-65. It can also make plain TLS handshakes against hosts **you declared
you own**. It is free, MIT-licensed, and needs no server, account or telemetry.

This page takes you from nothing to a verified report. [CLI.md](CLI.md) is the complete command and
flag reference; [VERIFY.md](VERIFY.md) explains what the signature proves; and
[TROUBLESHOOTING.md](TROUBLESHOOTING.md) lists every error message these steps can produce.

## 1. Prerequisites

| Need | Why | Check |
|---|---|---|
| Node.js 18 or newer | The CLI is plain Node with no dependencies; there is nothing to `npm install`. | `node --version` |
| A directory you can write to | Reports, the signing key and the scope file are written to disk. | — |
| Optional: nmap, tshark, sslyze, testssl.sh, msfconsole | Each adds evidence. None is bundled, linked or called by Tahsin: it reads the files they write. `pqcheck doctor` lists what is missing and what each would add. | `pqcheck doctor` |
| Only for the project's own wasm parity tests: Python 3 and Zig | `npm run test:wasm` builds `classify.wasm` from `cpp/classify.cpp` and then compares it with the JavaScript parser. `npm test` needs Node alone. | `python3 -m ziglang version` |

**Node versions actually tested:** Node 22.23.5 on Linux x64 is the version this tree was built and
run on. `package.json` declares `>=18`, but the full `npm run verify` chain has not been run on Node
18 or 20, so treat those as untested rather than supported.

The single-file build also embeds the vendored `@noble/post-quantum` code (MIT), so ML-DSA-65
signing works on Node versions that do not ship it themselves.

## 2. Install

### Route A — from a checkout (no download to trust)

```
git clone https://github.com/tahsin-pqc/tahsin
cd tahsin
node cli/main.js version
```

`version` prints one line: `pqcheck <version> (engine <engine>, rules <date>) - by Osama Mohamed`.
The number must equal the one in `package.json` and `cli/VERSION`; if it does not, the checkout is
mixed and you should start again.

To build the single file the releases ship:

```
node cli/build.js          # writes dist/pqcheck.js
node dist/pqcheck.js version
```

### Route B — the single file from a release

Download `pqcheck.js` and `SHA256SUMS-cli.txt` from the same release page, then compare before you
run anything:

```
sha256sum pqcheck.js                 # macOS: shasum -a 256 pqcheck.js
grep ' pqcheck.js$' SHA256SUMS-cli.txt
node pqcheck.js selftest
```

The two hashes must match. If they do not, do not run the file: download it again, and if it still
does not match, treat the download as compromised and report it.

### Route C — package or installer

| System | Command | State |
|---|---|---|
| Kali / Debian / Ubuntu | Download `pqcheck_1.29.58_all.deb` from the release page, check it against the release's `SHA256SUMS-cli.txt`, then `sudo apt install ./pqcheck_1.29.58_all.deb` | Run by `release-install.yml` job `kali` against the release page: the published `.deb`, its hash, the install, and `pqcheck-verify-install`. Not yet installed by a person on a real Kali machine. This tree builds its own package locally: `sh packaging/build-deb.sh` writes `dist/pqcheck_1.29.59_all.deb`, which has no release page yet. |
| Any Unix with Node | `curl -fsSL https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.58/install.sh \| sh` | Installs under `~/.local` (or a prefix you choose) and checks SHA-256 before keeping the file. The same job (`release-install.yml` job `kali`) runs this line from the release page, then `--uninstall`, and requires the files to be gone. |
| Windows 10/11 | `irm https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.58/install.ps1 \| iex` | Run by `release-install.yml` job `windows` against the release page: that one line, then `version`, `selftest`, `doctor`, a signed report, and the refusal of an undeclared host. **Not run by a person on a real Windows PC**. The executable is **not code-signed**; SmartScreen will warn. |
| macOS | The Node script from the release page: download `pqcheck.js`, `install.sh` and `SHA256SUMS-cli.txt`, `shasum -a 256 -c` on both files, `node pqcheck.js selftest`, then `PQCHECK_FILE=./pqcheck.js sh install.sh` for a `pqcheck` command. The v1.29.33 `pqcheck-macos-arm64` is the last executable, on that release page. | Run by `macos-install.yml` job `macos` against the release page, on a six-hourly schedule and on demand rather than on a release (a macOS queue that hands out no machine would otherwise mark a release red): the same steps, then version, doctor, a signed report that verifies and the refusal of an undeclared host. The job is pinned to `macos-15-intel` because the Apple Silicon pool gave no machine on 2026-12-08 and again on 2026-12-10; the route is the Node script, so the runner's architecture does not enter into it. Not run by a person on a real Mac, and not on Apple Silicon. The security advisory does not affect it. |
| Termux (Android) | `pkg install nodejs`, then `PQCHECK_FILE=pqcheck.js sh install.sh` | Installer branch tested against a fake prefix; no real device. |

`cli/INSTALL.md` has the per-system detail, including what the `.deb` depends on and what happens
when an optional tool is missing.

Every install line in that table is run by a job except where the row says otherwise.
`.github/workflows/release-install.yml` installs the **published release** the way these rows say: job
`kali` for the `.deb` and the `install.sh` fallback, job `windows` for `install.ps1`, and `macos-install.yml`
job `macos` for the Node script. All three download from the release page over the public internet with no token,
which is the route a reader takes, and all three assert the program they installed is the published
file by SHA-256. Termux has no job, and its row says so instead of implying coverage.

## 3. First run

```
node cli/main.js selftest
```

`selftest` uses only your own machine: it starts a throwaway TLS server on `127.0.0.1`, probes it,
signs and verifies a throwaway report, and checks that this Node's OpenSSL can do the post-quantum
handshake test. It writes no file and contacts nothing outside the machine. It ends with
`All checks passed`. A line marked `SKIP` means this machine cannot do that part, and the line says
why; a line marked `FAIL` is a real problem — see [TROUBLESHOOTING.md](TROUBLESHOOTING.md).

```
node cli/main.js doctor
```

`doctor` lists the optional external tools, whether each is on `PATH`, and what it would add. Every
one is optional; nothing breaks when they are missing.

## 4. A first real report

### From a file you already have (no network)

```
mkdir -p ~/pqcheck-work && cd ~/pqcheck-work
node /path/to/tahsin/cli/main.js import /path/to/scan.xml --own example.org --out report.json
node /path/to/tahsin/cli/main.js verify report.json
node /path/to/tahsin/cli/main.js report report.json        # writes report.html
```

`import` reads the file, keeps only findings about hosts inside the declaration you gave with
`--own`, and signs the report. `verify` checks the signature and prints one `ok` line per field and
then `VALID`. `report` renders the signed report as one self-contained HTML page that loads nothing
from the network and re-checks the signature when it opens.

### Against a host you own (network)

```
node /path/to/tahsin/cli/main.js scope add example.org
node /path/to/tahsin/cli/main.js scope consent example.org
node /path/to/tahsin/cli/main.js host example.org --out report.json
node /path/to/tahsin/cli/main.js verify report.json
```

`scope add` records what you say you own. `scope consent` records **who** agreed, and the deep
checks (`host`, `scan`, `web`, `osint --probe`) refuse every entry that has no consent record.
That record is your statement; `pqcheck` does not verify it. `host` makes TLS handshakes only, and
only to the host you declared.

`pqcheck look example.org` is the one command that works on a domain you have not declared: it is
labelled a public view, not an assessment, and is capped at 14 network operations (13 in practice),
at most one per second.

## 5. What the first run writes

| Path | What it is | Handle it how |
|---|---|---|
| `~/.config/pqcheck/key.json` | The ML-DSA-65 key your reports are signed with. Created on first use. | Private. Anyone who has it can sign reports as you. Back it up or replace it deliberately; never commit it. |
| `./pqcheck-scope.json` | Your declaration and consent records. | It is evidence: the report records it. Keep it with the reports. |
| `./pqcheck-report-<date>.json` | The signed report. | Share it freely. It carries its own public key; the reader compares `key_id` with one you gave them out of band. |
| `./pqcheck.config.json` | Defaults set with `config set`. | Optional. A flag on the command line always wins. |

## 6. What is signed, and what is not

- **Signed:** every `pqcheck` report, with ML-DSA-65, by the key on your machine. The signature
  proves the report is the one that key produced and that it has not been edited. It does not prove
  the findings are true.
- **Not signed:** the executables and the `.deb` are not code-signed (a certificate costs money),
  and release tags are not signed. Compare any download against the release's `SHA256SUMS-cli.txt`.
- **The site's release proof** (a separate key, held by the repository) covers the published file
  set of the last signed release, not your machine and not this tree. [VERIFY.md](VERIFY.md) says
  exactly what it covers and how to check it.

## Removing an install

Each route is undone by its own tool, and neither one touches your reports, keys or scope file.

- **Debian package:** `sudo apt remove pqcheck`. That removes `/usr/bin/pqcheck`, the 23 `/usr/bin/pqcheck-*` launchers and `/usr/lib/pqcheck/`.
- **install.sh (the curl route):** run the same script with `--uninstall` and the same prefix you installed with. Without a prefix it picks the same one it installed to (root: `/usr/local`, otherwise `~/.local`); with one, pass it again:

  ```
  curl -fsSL https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.58/install.sh | sh -s -- --uninstall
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
