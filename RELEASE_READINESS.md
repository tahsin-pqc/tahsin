# Tahsin v1.0 release readiness

Date: 2026-12-01. Every number below comes from a run on this repository, not from an estimate.

## Build and deploy
- CI (`.github/workflows/test.yml`, actions pinned to commit SHAs): green on the release commit (test #171). It rebuilds all 8 pages from source and fails if they differ from the committed pages (`check-repro.js`), builds the WASM with ziglang 0.17.1, then runs the tests.
- GitHub Pages deploy: live at https://tahsin-pqc.github.io/tahsin/.

## Tests
- JavaScript: 75 tests, 75 pass, 0 fail (`npm test`). Includes C++/WASM parity: 6 result codes, whitespace edge cases and a 20,000-case seeded comparison against the JS classifier, all equal.
- Python scanner: 6 unit tests, all pass.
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
- Regulation items: Saudi Arabia (SAMA) and Kuwait (CBK) verified against the official documents; UAE, Bahrain, Egypt and Saudi NCA are partial (NCA NCS-2:2025 is a consultation draft, in-force status unknown); Qatar and Oman are unverified.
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
