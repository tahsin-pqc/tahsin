# Tahsin | تحصين

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17361/badge)](https://www.bestpractices.dev/projects/17361)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/tahsin-pqc/tahsin/badge)](https://securityscorecards.dev/viewer/?uri=github.com/tahsin-pqc/tahsin)
[![CodeQL](https://github.com/tahsin-pqc/tahsin/actions/workflows/codeql.yml/badge.svg)](https://github.com/tahsin-pqc/tahsin/actions/workflows/codeql.yml)
[![tests](https://github.com/tahsin-pqc/tahsin/actions/workflows/test.yml/badge.svg)](https://github.com/tahsin-pqc/tahsin/actions/workflows/test.yml)
[![MIT licence](https://img.shields.io/github/license/tahsin-pqc/tahsin)](LICENSE)

A free planning aid for post-quantum cryptography (PQC) readiness. It runs entirely in the browser, takes cryptography scanner output, scores quantum risk, and produces an Arabic and English report with a draft migration plan and Gulf/Egypt regulation references.

Live: https://tahsin-pqc.github.io/tahsin/

تحصين: أداة مجانية تعمل بالكامل داخل المتصفح. تقرأ مخرجات ماسحات التشفير وتقدّر مدى التقدم نحو التشفير المقاوم للكمّي وتصدر تقريرًا بالعربية والإنجليزية. لا يُرفع أي ملف، وهي أداة تخطيط وليست تدقيقًا أو استشارة امتثال.

Version: the one in package.json, which cli/VERSION is generated from; the site footer prints it, so a reader can always tell which build they are looking at. That number is the tree's, and it is not the same as the last signed release, which proof/manifest.json names: the signature covers the published file set of that release, and a tree ahead of it is unsigned rather than implied to be signed. `npm run verify` fails if the two are confused. See "Known limits" below before relying on any output.

## Documentation

| What you want to do | Read |
|---|---|
| Install `pqcheck` and make a first signed report | [docs/INSTALL.md](docs/INSTALL.md) |
| Look up any command or flag | [docs/CLI.md](docs/CLI.md) — generated from `cli/main.js` |
| Check a release or a report | [docs/VERIFY.md](docs/VERIFY.md) |
| Get past an error message | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |

`docs/CLI.md` is generated: `npm run docs:cli` rewrites it and `npm run verify` fails when it and
`cli/main.js` disagree, so the reference cannot drift from the binary.

## Verify a release, and what the signature covers

The published files carry an ML-DSA-65 signature in `proof/`. There are two ways to check it:

- **In a browser:** open `verify.html` on the site. It recomputes the manifest root, checks the
  signature over `proof/message.txt`, walks the log chain, and hashes any file you hand it.
- **Offline, with no network and no packages:** `verify-offline/tahsin-verify.mjs` does the same
  checks plus the dependency pin and the anchor's acceptance rules:

```
node verify-offline/tahsin-verify.mjs --tree <unpacked release> --anchor <anchor>
node verify-offline/tahsin-verify.mjs --tree . --anchor verify-offline/anchor-example.txt --allow-extra   # a source checkout
```

`VERDICT GREEN` with exit 0 means every check passed; `VERDICT UNTRUSTED` with exit 2 means the
anchor itself is unusable; `VERDICT REFUSED` with exit 3 means the release does not match the anchor
and the signature, and the `FAIL` lines say which. An anchor records what you already expect (the
key, the verifier set, the log position); `verify-offline/anchor-example.txt` is one, and
`--make-anchor` writes your own. `docs/VERIFY.md` is the full explanation, including the expected
refusal on a checkout that is newer than the signature.

**What is signed:** the published file set of the release named in `proof/manifest.json` — its
manifest root, each listed file's SHA-256, and the log head. **What is not signed:** this tree when
it is newer than that release (a change between a change and its release is unsigned, and the site
says so rather than implying otherwise); the executables, the binaries and the `.deb` (not
code-signed); the release tag; and a `pqcheck` report, which is signed by the key generated on the
operator's own machine, not by this repository.

The verifier does not attest itself: a copy you edit prints GREEN for itself. Its dependencies are
pinned in `verify-offline/DEPS.tsv`, and the `/verify` page publishes the verifier's own SHA-256, so
compare the copy you are about to run with that table before you trust its verdict.

## What it is not
- Not a platform, an audit, or compliance advice. It does not discover assets itself; it reads the output of scanners you already run.
- Not unique. Established tools exist in this space (for example IBM Quantum Safe, SandboxAQ, Open Quantum Safe). What this offers is an Arabic-first interface and regulation references with a verification status per item.
- Not tested on real-world CBOM files from many scanners yet. Only the included samples and synthetic cases are covered by tests.

## Inputs
CycloneDX CBOM JSON (1.6 and 1.7; other versions give a warning), openssl / testssl / sslscan text output, nmap -oX XML (nmap runs on your machine; the site only reads the XML), X.509 certificates in PEM form (.pem/.crt/.cer, DER parsed locally, expiry warnings), TLS server config files (nginx, Apache, OpenSSL; cipher expressions are not expanded and a notice says so), SSH config and public keys (sshd_config, authorized_keys, known_hosts; keys aggregated by type and size only, no key material kept), JWT tokens and JWKS files (only the header algorithm is read; the token and key material are discarded), or a plain list of algorithm names. Line-oriented files stream with no size limit; JSON/XML up to 32 MB; pasted text up to 2 MB; 20,000 items per source. Files that look like they contain private keys or passwords are refused.

## Method
- Algorithm database with classes: classical, quantum-vulnerable, PQC, hybrid, deprecated, broken, unknown.
- Usage role (signature vs key exchange) is taken from CBOM fields when present and labelled as guessed from the name otherwise.
- Progress toward PQC = (PQC + 0.5 x hybrid) / (vulnerable + broken + PQC + hybrid). AES-256, SHA-256 and the TLS 1.3 version are not counted as quantum-ready.
- Mosca inequality X + Y > Z with three editable scenarios for Z. These are assumptions, not forecasts.
- Priorities P0 (broken today) to P3, plus review items. Effort uses editable placeholder numbers.

## Regulation items
Each item shows body, document, dates, clause, last-checked date, sources and what is unverified. Marked verified from official text I read: SAMA circular 482021280, Kuwait CORF clauses 7.1.4.1-7.1.4.4, and Egypt EG-FinCSF v2.0 clauses 1.6.5.d, 4.2.5.i and 4.2.6.f (full 262-page PDF searched on 2026-12-01). Partial: NCA (NCS-1:2020 read; NCS-2:2025 read but it looks like a consultation draft, in-force status unknown), UAE (official page only, the policy PDF was unreachable), Bahrain (official texts read, no quantum obligation found; a newer CBB rulebook entry could not be read), NIST. Unverified: Qatar and Oman. Last checked 2026-11-30.

## Quantum pages
- `quantum.html` has a Shor's algorithm demo. It is a small classical simulation for teaching, not a quantum computer and not a threat estimate.
- It also shows one recorded Bell-circuit run on a real chip (Quantum Inspire Tuna-17, job 1775008, 8192 shots: 00 0.483, 01 0.017, 10 0.028, 11 0.472). It is a single recorded result, not a live call. The site cannot call quantum APIs from the browser.
- `examples/` has local Python scripts to run the same kind of Bell circuit yourself (`ibm_quantum_bell.py`, `quantum_inspire_bell.py`). You need your own free accounts and tokens; never commit tokens.

## Known limits
- NCS-2:2025 (Saudi NCA) looks like a consultation draft; whether it is in force is unknown. Qatar and Oman references are unverified.
- Tested only on the included samples, real openssl and testssl.sh output, CBOM fixtures from public repositories, and synthetic cases.
- A WebAssembly build of the classifier exists in CI, but the page does not use it.
- Effort figures and Mosca values are editable placeholders, not forecasts.
- Not a platform, audit or compliance advice. Not unique in its field.

## Feedback
Open an issue using the feedback form: https://github.com/tahsin-pqc/tahsin/issues/new/choose . Do not paste secrets.

## Privacy
Files are processed in the browser and never uploaded; there is no server. Scan history is kept in localStorage (aggregate numbers only) and can be deleted. Fonts are served from this site itself, with no requests to Google or any other font host. The consultation button only opens a public GitHub issue form with aggregate numbers; nothing is posted until you submit it. Do not put private keys or secrets in input files.

## Layout
- `src/` modules: `core` (classifier), `util`, `parsers`, `suites` (cipher-suite decomposition), `stream` (bounded-memory streaming reader), `equations`, `regs`, `analyze`, `report`, `solutions`, `history`, `compare` (scan-to-scan diff), `export`, `ui`.
- `build.js` inlines the modules into a single `index.html`. `tpl-main.html`, `style.css`, `ui.css` are the page template and styles.
- `cli.js` is the older command-line report generator.
- `python/` is an experimental Python companion sent by the project owner, vendored as-is: the website does not run it and nothing from it is deployed. See `python/README.md` for its honest status and what was ported from it.
- `tests/` run with `npm test` (Node 18+, no dependencies). The test command builds `classify.wasm` from
  `cpp/classify.cpp` before it runs, so it needs the pinned Zig toolchain once: `pip install ziglang==0.17.1`.
  Without it the run stops with that line; it does not skip the wasm parity tests. `tests/xss.html` is a browser
  check you can open through a local web server.

## Rules that outrank convenience

- An approval recorded inside this repository is not an approval. If a change needs the owner's
  sign-off, the sign-off comes from his own channel and is quoted with its date in the commit message;
  it is never asserted in a code comment, a doc, or a commit body alone.
- A patch's generated outputs are never taken. Apply the source, run the generators, and let the
  build produce the pages, the sums and the bundles. When a patch's generated files conflict, that is
  the patch telling you its base is stale, not an invitation to apply the hunks that fit.
- A merge is verified by running the code, not by reading the diff. The pass condition for a patch is
  its own behaviour: run the classifier, run a scan, run the command the patch was meant to fix, and
  paste the output. A diffstat that shows the right file count proves nothing.
- When `git apply` rejects a multi-file patch, stop and rebase it. Do not apply it in pieces: the
  atomic rejection is the signal, and applying the three files that happen to fit produces a commit
  that claims a change it does not contain.
- If you edit `src/equations.js`, `src/keycost.js`, `src/quantum-key-ui.js`, `src/shor.js` or
  `src/quantum-ui.js`, re-run the generators (`node build-esm.js && node build.js && node gen-pages.js &&
  node scripts/pin-scripts.js scan-diff.html migration-plan.html quantum.html && node hash-assets.js`).
  Until you do, those pages refuse to load the changed script instead of loading it, because the
  integrity pin no longer matches; the page will look broken, and that is the pin working.

## Build and test
```
npm run build
npm test
npm run verify
```

`npm test` and `npm run verify` build `classify.wasm` first (from `cpp/classify.cpp`, with `python3 -m ziglang` or
a `zig` on PATH), so the wasm parity tests always run against a build of the source in the tree. Install the pinned
compiler once with `pip install ziglang==0.17.1`; the build is skipped when `classify.wasm` is newer than `cpp/`.

### `npm run verify`: one command, offline, Node only

`npm run verify` chains every check the repository can make about itself and stops at the first
failure (`&&`, so the exit code is the first failing step's):

1. `node scripts/sync-version.mjs --check` fails when `cli/VERSION` and `package.json` name
   different versions.
2. `node build-esm.js` builds the ES module `tahsin.mjs` and its version-pinned copy from `src/`.
3. `node build.js` inlines `src/` into `index.html`.
4. `node gen-pages.js` regenerates every page from its source in this repository.
5. `node attestation-build.js` rebuilds the attestation page.
6. `node scripts/gen-cli-doc.mjs --check` fails when `docs/CLI.md` does not match `cli/main.js`.
7. `node scripts/check-i18n.js` fails when a page carries bilingual text outside the language layer.
8. `node hash-assets.js --check` fails if `SHA256SUMS.txt` does not match the published files on disk.
9. `node check-repro.js` regenerates the pages in a temporary copy and fails if a page that would
   ship differs from the one on disk, if the fonts are not pinned, or if a published hash does not verify.
10. `node scripts/build-wasm.mjs` rebuilds `classify.wasm` from `cpp/classify.cpp`.
11. `node scripts/make-examples.mjs` re-derives the worked examples on `/verify` and fails if any of
    them no longer matches the openssl and sha256sum recipe printed beside it.
12. `node scripts/proof.mjs verify` checks the release signature, the manifest root, the key id, the
    log chain and the SHA-256 of every published file.
13. `node --test tests/*.test.js` runs the test suite.

It needs no network, no credentials, no browser and no dependency outside this repository: Node and
the checked-out tree are enough. It is safe to run in CI or on a laptop with the network off.

**A green run means** the committed tree is internally consistent: the generators reproduce the
pages, the published hash list matches the files, the examples still match their recipes, and the
proof files match the files on disk.

**A green run does not mean** the site you are looking at is the tree you verified, that the analysis
is correct, or that the release was signed by a person. It does not re-sign anything (that needs the
release key), it does not run the pages in a browser, and it does not run the Python tests
(`npm run test:py`). Before a release re-signs, step 7 fails by design when a published file has
changed: that failure is the signal to re-sign, not a bug to patch around.

**Where the chain stops today.** Measured on 2026-12-08 on `main` at `6c85377`. `npm run verify` runs
thirteen steps. Steps 1 to 11 pass, including `check-i18n` (46 pages keyed, 2075 keys in use) and
`hash-assets.js --check` (`SHA256SUMS.txt` matches 235 published files). Step 12, `node
scripts/proof.mjs verify`, passes the manifest root, the 234 listed files, the key id, the signature,
the log chain of 137 entries and the signed head, then fails on one line that names the published
files which no longer match the manifest the signature covers. At that commit it was 12:
`RELEASE-MANIFEST.json`, `SHA256SUMS.txt`, `SHA256SUMS-cli.txt`, `tahsin.mjs`, `index.html`,
`deep.html`, `developers.html`, `pqcheck.html`, `security.html`, `trust.html`, `i18n/en.json` and
`i18n/ar.json`. The tree is at 1.29.34 and the signature covers v1.29.33: those are the files that
have changed since it, and the next release re-signs the set. The list is a snapshot, not a number to
quote: any commit that touches a published file adds to it. Step 13, `node --test tests/*.test.js`,
runs 854 tests, 848 pass, 5 skip, and the one failure is `tests/proof.test.js`, "the proof committed
to this repository verifies", which runs the same comparison. That step is **BLOCKED**, not failed:
it cannot pass until the owner signs this tree with the release key, which is a release action. The
BLOCKED label is the one the tests use for a check that depends on a signature this tree does not
have yet.

**Node versions actually tested:** Node v22.23.5 on Linux, the version this was written and run on.
`package.json` declares `>=18`, but steps 3 to 8 have not been run on Node 18 or 20, so treat those
as untested until someone runs `npm run verify` on them.

## Real-file tests
`node tests/realfiles.js DIR` runs the parsers over real files. Fixtures in tests/fixtures come from CycloneDX/specification and PQCA/cbomkit (both Apache-2.0), plus real openssl s_client and testssl.sh output; see tests/fixtures/SOURCES.md. sslscan and Open Quantum Safe samples are not covered.

## Priority rules (v1.0.1)
- P0 (broken or deprecated today): MD5, DES, RC4, SSL/TLS 1.0-1.1, RSA below 2048 bits, and SHA-1 or 3DES/Blowfish when used in a signature, certificate, TLS suite or protocol.
- P1: SHA-1 or 3DES/Blowfish where the usage is unknown. The report says the context is unknown; it becomes P0 if the asset protects a signature or a TLS connection.
- P3: HMAC-SHA1 (not collision-dependent; move to HMAC-SHA-256 when convenient).
- Quantum-vulnerable assets (RSA, ECC, DH) use data lifetime, sensitivity, impact and role (key exchange vs signature) with the Mosca assumptions you can edit.
- Every result row shows a "Basis" line with the standard or source it relies on. A PQC name match does not mean the asset was migrated correctly.
- The report counts findings (occurrences) and unique asset/source rows separately, and lists CBOM key material it could not interpret.

## Planned, not built
- Full JSON-schema validation of CycloneDX documents (the parser is defensive and checks structure, but does not validate against the official schema).
