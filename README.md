# Tahsin | تحصين

A free planning aid for post-quantum cryptography (PQC) readiness. It runs entirely in the browser, takes cryptography scanner output, scores quantum risk, and produces an Arabic and English report with a draft migration plan and Gulf/Egypt regulation references.

Live: https://zoneapp-ar.github.io/tahsin/

## What it is not
- Not a platform, an audit, or compliance advice. It does not discover assets itself; it reads the output of scanners you already run.
- Not unique. Established tools exist in this space (for example IBM Quantum Safe, SandboxAQ, Open Quantum Safe). What this offers is an Arabic-first interface and regulation references with a verification status per item.
- Not tested on real-world CBOM files from many scanners yet. Only the included samples and synthetic cases are covered by tests.

## Inputs
CycloneDX CBOM JSON (1.6 and 1.7; other versions give a warning), openssl / testssl / sslscan text output, or a plain list of algorithm names. Limits: 2 MB per file, 20,000 items, text/JSON extensions only. Files that look like they contain private keys or passwords are refused.

## Method
- Algorithm database with classes: classical, quantum-vulnerable, PQC, hybrid, deprecated, broken, unknown.
- Usage role (signature vs key exchange) is taken from CBOM fields when present and labelled as guessed from the name otherwise.
- Progress toward PQC = (PQC + 0.5 x hybrid) / (vulnerable + broken + PQC + hybrid). AES-256, SHA-256 and the TLS 1.3 version are not counted as quantum-ready.
- Mosca inequality X + Y > Z with three editable scenarios for Z. These are assumptions, not forecasts.
- Priorities P0 (broken today) to P3, plus review items. Effort uses editable placeholder numbers.

## Regulation items
Each item shows body, document, dates, clause, last-checked date, sources and what is unverified. Marked verified from official text I read: SAMA circular 482021280 and Kuwait CORF clauses 7.1.4.1-7.1.4.4. Partial: NCA (NCS-1:2020 read; NCS-2:2025 read but it looks like a consultation draft, in-force status unknown), UAE (official page only, the policy PDF was unreachable), Bahrain and Egypt (official text read in part, no quantum requirement found in what was read), NIST. Unverified: Qatar and Oman. Last checked 2026-11-30.

## Privacy
Files are processed in the browser and never uploaded; there is no server. Scan history is kept in localStorage (aggregate numbers only) and can be deleted. Google Fonts are loaded from Google. The consultation button only opens your email app; nothing is sent until you press send. Do not put private keys or secrets in input files.

## Layout
- `src/` modules: `core` (classifier), `util`, `parsers`, `regs`, `analyze`, `report`, `solutions`, `history`, `export`, `ui`.
- `build.js` inlines the modules into a single `index.html`. `tpl-main.html`, `style.css`, `ui.css` are the page template and styles.
- `cli.js` is the older command-line report generator.
- `tests/` run with `npm test` (Node 18+, no dependencies). `tests/xss.html` is a browser check you can open through a local web server.

## Build and test
```
npm run build
npm test
```

## Real-file tests
`node tests/realfiles.js DIR` runs the parsers over real files. Fixtures in tests/fixtures come from CycloneDX/specification and PQCA/cbomkit (both Apache-2.0), plus real openssl s_client and testssl.sh output; see tests/fixtures/SOURCES.md. sslscan and Open Quantum Safe samples are not covered.
