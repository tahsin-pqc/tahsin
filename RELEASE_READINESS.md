# Tahsin release readiness

Version: the one in package.json (cli/VERSION carries the same string). This document is dated, and the headings below that say v1.0.x are historical change notes from the first release series, kept because they record what changed and when; they are not the current version.

Date: 2026-12-01. Every number below comes from a run on this repository, not from an estimate.

## Build and deploy
- CI (`.github/workflows/test.yml`, actions pinned to commit SHAs): green on the release commit (test #171). It rebuilds all 8 pages from source and fails if they differ from the committed pages (`check-repro.js`), builds the WASM with ziglang 0.17.1, then runs the tests.
- GitHub Pages deploy: live at https://tahsin-pqc.github.io/tahsin/.

## Tests
- JavaScript: 611 tests, 611 pass, 0 fail, 0 skipped across 74 files (`npm test`), which builds `classify.wasm` from
  `cpp/classify.cpp` first. Includes C++/WASM parity: 6 result codes, whitespace edge cases and a 20,000-case seeded
  comparison against the JS classifier, all equal.
- Python scanner: 25 unit tests, all pass (9 under `scanner/`, 16 under `python/`).
- Security tests: XSS payloads in names, malicious and huge JSON, depth bombs, CSV formula injection, secret refusal (private keys, JWT, AWS/GitHub/Slack tokens, password assignments). Secret detection is best effort and is not a guarantee.
- Real-file runs (`tests/realfiles.js`, sources in `tests/fixtures/SOURCES.md`): 10 CycloneDX CBOM files (7 from the CycloneDX specification repository, versions 1.6 and 1.7, and 3 CBOMkit examples), 3 OpenSSL 3.0.2 `s_client` outputs, testssl.sh 3.3dev JSON and text (one partial run against example.com). No unparsed-input crashes.

## Not tested
- sslscan output, Open Quantum Safe samples, CBOM output from scanners other than CBOMkit, other testssl.sh versions.
- Printing in browsers other than Chrome (print CSS needs `:has()`).
- LinkedIn link preview (its scraper cannot be run from here).
- Real phones. Layout was checked at 390 px and 1280 px in a cloud Chrome, both languages, all 8 pages: no horizontal overflow.
- ASan or any memory-safety tooling on the C++ code. No speed claim is made.

## Features: used on the site vs not integrated
- Used: JS classifier and report (AR/EN), CBOM / openssl / testssl / plain-list parsers, readiness indicator, Mosca risk estimate (editable assumptions), migration plan, regulation mapping, CSV/JSON export, print report, scan history (aggregate numbers only, in localStorage; no file contents), Shor toy simulator, recorded Quantum Inspire Bell run (Tuna-17, job 1775008, 8192 shots; Bell is not Shor).
- Not integrated: the C++/WASM classifier is a standalone experiment with parity tests only; the Python scanner is a separate command-line tool that lists what it finds and does not classify; `src/engine.js` is legacy and unused.
- Planned, not built: crypto dependency graph, scan-to-scan comparison view (history stores only aggregates).

## Known issues
- Regulation items: Saudi Arabia (SAMA), Kuwait (CBK) and Egypt (CBE EG-FinCSF v2.0) verified against the official documents; UAE, Bahrain and Saudi NCA are partial (NCA NCS-2:2025 is a consultation draft, in-force status unknown); Qatar and Oman are unverified.
- The risk engine separates broken, deprecated and quantum-vulnerable classes and pre-standard PQC names, but SHA-1/3DES usage-context priority and "findings vs unique assets" counts are only partly separated in reports. Some low-signal algorithms (SHA-224, bare AES-CBC, Camellia, BLAKE2) still land in "review".
- The readiness percentage is an internal indicator, not a standard. Mosca values are assumptions, not forecasts. NIST IR 8547 dates are NIST/US-federal dates.
- Falcon/FN-DSA and HQC are labelled "not final FIPS" because NIST had not published FIPS 206/207 as final when last checked.
- The testssl.sh fixture run was cut off by a timeout, so it is partial.
- Mobile header on sub-pages wraps to three rows.

## v1.0.1 changes (after the v1.0 tag)
- SHA-1/3DES/Blowfish priority now depends on usage context (P0 in signatures, certificates, TLS; P1 when unknown; HMAC-SHA1 P3). MD5, DES, RC4, SSL/TLS 1.0-1.1 and RSA below 2048 stay P0.
- Report: "Findings" card shows unique asset/source rows next to the total, each result shows a Basis (standard or source), and a "Not interpreted by the tool" section lists CBOM key material with no named algorithm and counts ignored non-crypto components.
- Upload note says the secret check is best effort, not a guarantee.
- 85 JavaScript tests pass (new: context priority, unparsed listing, findings vs rows, localStorage holds no file contents).
- Planned, not built: CycloneDX JSON-schema validation, dependency graph, scan comparison view.

## v1.0.2 changes (after v1.0.1)
- Quantum page: a "Recorded runs log" table read from data/quantum-runs.json at build time. It is a static file edited by hand after each run on our free Quantum Inspire account. There is no scheduled job, no token and no call from the page. Quantum Inspire's current platform only supports interactive `qi login`, with no documented static API token for automation, so a scheduled job was not built. Bell is not Shor.
- nmap XML import (client-side): reads `nmap -oX` files. nmap runs on the user's machine; the site does not run nmap or scan anything. Reads ssl-enum-ciphers (TLS versions, cipher suites) and ssl-cert (signature algorithm, key size) from open ports. DOCTYPE/ENTITY/CDATA are refused (XXE defence); only the bare `<!DOCTYPE nmaprun>` line nmap writes is accepted.
- nmap tests: real nmap 7.95 output with ssl-enum-ciphers and ssl-cert (one scan of a local OpenSSL 3.5 test server, made in the v2 crash-test sandbox; 23 assets read), a real nmap file without TLS scripts (0 assets, warning), a SYNTHETIC hand-written ssl-enum-ciphers file, and synthetic XXE, malformed, closed-port and injection cases. No production servers scanned.
- Tests: 99 pass (was 85). The docs claim about nmap testing was corrected in v1.0.3 once the real nmap 7.95 fixture was added.

## v1.0.3 changes (after v1.0.2)
- Docs now say nmap parsing was tested on real nmap 7.95 output (one local scan), after the fixture was added. No parser change.
- The recorded-runs table uses the stacked card layout on narrow screens so the Outcomes column is not cut off.

## v1.1 (2026-12-01, release candidate)

### New in this round
- TLS config analyzer (`src/confscan.js`): nginx (`ssl_protocols`, `ssl_ciphers`, `ssl_ecdh_curve`), Apache (`SSLProtocol`, `SSLCipherSuite`), OpenSSL config (`MinProtocol`, `CipherString`, `CipherSuites`). Cipher expressions such as `HIGH:!aNULL` are not expanded; the report says so explicitly. Missing TLSv1.3 is a notice, not a finding.
- SSH audit (same module): list directives in `sshd_config` and public keys in `authorized_keys`/`known_hosts`, aggregated by type and size only. The real RSA bit length is read from the key blob; no key material, comment or username is kept. Relative lists (`+`, `-`, `^`) are not resolved and produce a warning.
- X.509 analyzer (`src/x509.js`): dependency-free bounded DER walker (depth 12, 4000-node cap). Signature algorithm, key type/size/curve, CN, SANs (cap 16), CA flag, validity dates; expiry warnings at expired and <=30 days. OID map includes ML-DSA-44/65/87.
- JWT/JWKS audit: only the JWT header `alg` is read, then the token is discarded; algorithms are counted. `alg: none` is a weak finding. JWKS public keys are read by kty/crv/size only; key material and `kid` are never kept.
- Cipher-suite decomposition (`src/suites.js`): suites split into key exchange / signature / cipher / hash components, shown in the report. Scoring unchanged (display-only).
- Scan-to-scan compare (`src/compare.js`): diff two exported JSON reports; added/resolved/changed assets and new P0/P1 alerts.
- Crypto-agility self-assessment (`src/agility.js`): 8 bilingual questions, 0-100 score, grade bands, per-gap recommendations. In-memory only.
- Executive one-pager (`M.report.exec`): standalone printable HTML, AR/EN/both, no external resources, labeled "planning aid, not an audit or a compliance certification".
- CycloneDX 1.6 CBOM export (`M.exporter.toCBOM`): one cryptographic-asset component per finding, description plainly marked as a planning aid.
- Explain-why: weak/vulnerable findings carry a collapsible block with the Shor/Grover/Mosca formulas, inputs and citations, labeled an internal planning indicator.

### Tests and fixtures
- JavaScript: 107 tests, 107 pass, 0 fail (`npm test`), including WASM parity after adding the `jwtnone`, `sshrsa` and `sshdss` rules to `cpp/classify.cpp`.
- X.509 tested on real certificates generated with OpenSSL 3.0.2 (`tests/fixtures/certs/`): RSA-2048, ECDSA P-256, a real SHA-1 RSA-1024 certificate, a CA certificate, Ed25519. Private keys were discarded.
- Suite decomposition checked against the vendored Python reference (`python/tahsin`): 19 of 20 expansions identical. The one difference is a bug in the Python reference (it labels Poly1305 as a hash); we did not reproduce it.
- tahsin-pro vendored in `python/` (FastAPI service + scanner + Dockerfile): its 11 Python tests pass. The service has never been run and the site does not call it. Its `regulations.json` was filled from this site's regulation data with the same verification statuses.

### Planned, not built (listed on docs.html, status "planned")
- SSO/accounts, cloud KMS/HSM connectors, PKCS#12/JKS key-store parsing, database/VPN/gateway scanning, AST source-code analysis, dashboard/sharing/scheduled scanning server, ServiceNow/Jira/Slack/SIEM/CI integrations, an OpenAPI-documented HTTP API, Kubernetes/Helm deployment, ISO 27001/SOC 2/DPA/penetration test/pilot customer. Each needs a server, money or a third party; none is claimed.

### Release state
- CI: the `test` workflow (build, reproducible pages check, wasm build, 107 JS tests, Python tests) passed on commit 92d9ae2 on 2026-12-01. The release commit only adds this file, so CI runs again on it.
- Live checks on https://tahsin-pqc.github.io/tahsin/ (2026-12-01): English desktop 1280 px and mobile 390 px screenshots, Arabic desktop (RTL, with the Agility, Exec summary and CBOM controls), no horizontal overflow, no Riemann page or link (riemann.html returns 404), docs.html shows the planned section. Arabic at mobile width was checked with the local overflow harness only, not on the live site.

## Scope statements (v1.24.38): code scanning and CycloneDX validation

Two audit findings (9 and 10) were about claims rather than behaviour. The claims are corrected here and on the site; the scope is written down so it does not drift back.

**Code scanning is pattern matching, and every hit is a candidate.**
- What it is: per-line regular expressions over source files. The browser scan reads JavaScript and TypeScript (WebCrypto, Node crypto, JWT, node-forge, bcrypt, libsodium calls); the agent-side Python scanner (`python/tahsin/discovery.py`) reads any of the source extensions it lists. Both record the file, the line and the algorithm named on that line.
- What it is not: a parser. No AST, no semantic analysis, no import or alias resolution, no data-flow tracking. A hit may be a comment, dead code, a test example or a string.
- How results are described: as candidates for review, with their location. No result is described as confirmed use of an algorithm anywhere: not on the page, not in the report, not in the CSV or JSON export, not in the CycloneDX output, not in the evidence bundle. The Python scanner's own evidence text says "regex match, verify manually".
- Not built: language-specific AST analysis, confidence scores per hit, data-flow analysis. If added, source locations and confidence must be preserved and the labels kept.

**CycloneDX output is written to 1.6 and read defensively; it is not validated against the official schema.**
- What it is: an exporter that writes a CycloneDX 1.6 document (one cryptographic-asset component per finding), and a reader that parses CBOM documents without throwing, warning on a missing `specVersion` (`no-spec-version`), an unsupported one (`spec-version:<v>`), or a document with no components.
- What it is not: JSON-schema validation. No copy of the official CycloneDX schema is bundled and no validator runs, so a document can be well-formed for us and still fail an external schema check. The site said otherwise until v1.24.38; that sentence is removed.
- Fixtures: 10 real CBOM files (7 from the CycloneDX specification repository, versions 1.6 and 1.7, and 3 CBOMkit examples) plus hostile and malformed inputs. Passing fixtures is not schema validation.
- If you need schema validation: run it in the tool that consumes the file. Not built here, and not claimed.

## Response headers on GitHub Pages (live scan, 2026-12-04)

A second live scan reported that five response headers are missing from every page: Content-Security-Policy,
X-Frame-Options, X-Content-Type-Options, Referrer-Policy and Permissions-Policy. Verified here against the live
site: the only security header on the response is `strict-transport-security: max-age=31556952`, which the host
sets. The pages do ship a CSP meta tag with hash-pinned inline scripts and a referrer meta tag, and that is not
the same thing: a meta CSP cannot set `frame-ancestors`, and it does not cover responses that are not HTML.

This cannot be fixed from inside the repository while the site is hosted on GitHub Pages: Pages does not let a
repository set response headers. The honest state is therefore:

- **In place**: HSTS (host), CSP meta tag with hash-pinned scripts on every page, referrer meta tag.
- **Missing, and not fixable here**: CSP as a response header, X-Frame-Options / frame-ancestors,
  X-Content-Type-Options, Referrer-Policy, Permissions-Policy.
- **What would close it**: hosting the same static files on a host that sets response headers (Cloudflare Pages,
  Netlify, a proxy in front). Not done, and not claimed. The Cloudflare worker in this repository is not deployed.

Anything on the site that says "security headers" refers to the meta tags above, not to response headers.

## The test command builds what it tests (v1.24.41)

A code audit reported that `npm test` did not build `classify.wasm`, the compiled copy of `cpp/classify.cpp` that
the wasm parity tests load. Verified here on a clean checkout with no `classify.wasm`: the four parity tests failed
on a missing file, and the same command passed on a machine that happened to have a build lying around. The test
command's result depended on an artifact nobody was told to build, so "the tests pass" meant different things on
two machines.

What changed: `npm test` now runs `scripts/build-wasm.mjs` through the `pretest` hook, and `npm run verify` calls
it before the suite. The script builds from `cpp/classify.cpp` with `python3 -m ziglang` or a `zig` on PATH, skips
the build when `classify.wasm` is newer than everything under `cpp/`, and, when no toolchain is present, stops with
the pinned install line (`pip install ziglang==0.17.1`) instead of leaving four downstream assertions to explain
it. `npm run build:wasm` goes through the same script, so there is one definition of the build flags.

Proved by running it, not by reading the diff: `rm classify.wasm && npm test` builds the wasm (48,119 bytes) and
reports 611 tests, 611 pass, 0 fail, 0 skipped. With the toolchain hidden from PATH the same step exits 1 and prints
the install line, writing no `classify.wasm`. `tests/build-wasm.test.js` holds both halves in place: the `pretest`
hook exists and points at a script that exists, and the missing-toolchain path refuses with the install line.

This is a test-harness fix. It changes nothing a visitor sees.
