# pqcheck

Post-quantum cryptography readiness from evidence you already hold, as one dated, signed report you can verify offline.
Part of [Tahsin](https://tahsin-pqc.github.io/tahsin/). MIT licence. Free. No server, no account, no telemetry.

The complete command and flag reference is [../docs/CLI.md](../docs/CLI.md), generated from
`cli/main.js`; installation from nothing to a verified report is [../docs/INSTALL.md](../docs/INSTALL.md).

```
pqcheck scope add example.org                  # declare a domain
pqcheck scope consent example.org              # record who agreed (name and email; date is automatic)
pqcheck look example.org                       # public view of any domain, no declaration needed (labelled, not authorised)
pqcheck host www.example.org                   # TLS handshakes against a declared host, then a signed report
pqcheck import nmap.xml sslyze.json testssl.json capture.pcap --host www.example.org
pqcheck verify pqcheck-report-2026-12-04.json  # anyone can run this, offline (the sample report shipped beside this file)
```

## What it does

- Reads what nmap (`-oX`), tshark (`-T json`) or a capture file (pcap and pcapng, parsed by Tahsin itself), sslyze (`--json_out`), testssl.sh (`--jsonfile`, text is read loosely), Metasploit (`db_export -f xml`) and CycloneDX CBOMs already produced. It reads files. It does not link to, bundle or copy any of those programs.
- `pqcheck host|scan|osint` make plain TLS handshakes to hosts you declared (and, for `osint`, query a public Certificate Transparency search for your own domain).
- Classifies every algorithm with the same engine as the website, and writes one JSON report signed with ML-DSA-65 (FIPS 204).
- `pqcheck export --to msf REPORT` writes findings as a Metasploit resource script or XML, as data.

## What it does not do

- It does not exploit, fuzz, brute-force, send payloads or do anything after access. There is no such code in it.
- It does not scan, probe or report on anything outside your declaration. A CIDR target must sit wholly inside a declared CIDR. Findings in an imported file about hosts you did not declare are dropped and counted. A file that names no host is not attributed to any host unless you pass `--host`.
- Metasploit never chooses a target. There is no Metasploit module that drives Tahsin. Metasploit supplies data it already gathered, or receives data. That is what keeps every finding tied to a declared host.
- It does not prove you own the scope. The declaration is yours; the report records it.
- The signature proves which key produced the file and that nothing was edited. It does not prove the findings are true or that the organisation is secure. The key is self-issued: compare `key_id` with one you received from the operator by another route.
- Hybrid post-quantum key exchange is only tested when the Node.js running it has OpenSSL 3.5 or newer (Node 24+). On older Node the report says so instead of guessing.
- It is not an audit and not legal or compliance advice.

## Install

Per-system steps, what has and has not been run on a real machine, and the `pqcheck selftest` command to paste output from: see `cli/INSTALL.md`.

Kali / Debian (package built in CI in a Kali container):
```
sudo apt install ./pqcheck_1.29.50_all.deb     # the package the published release carries; needs nodejs >= 18; recommends nmap tshark sslyze testssl.sh
pqcheck-verify-install                        # runs every command once; every command is also pqcheck-NAME
```
That package is the published release's. This tree builds its own with `sh packaging/build-deb.sh` as `dist/pqcheck_1.29.51_all.deb`, and its `pqcheck version` reports 1.29.51; that one has no release page yet.

Any Unix with Node 18+ (no root needed, installs to ~/.local; verifies a SHA-256 before installing):
```
curl -fsSL https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.50/install.sh | sh
```
Windows (PowerShell): a standalone executable from the Releases page, built by GitHub Actions on a free runner. macOS: not in v1.29.37. The current macOS build is the v1.29.33 arm64 executable, built and smoke-tested on a GitHub Apple Silicon runner and not run on a real Mac; the Node route above is the same program.
```
irm https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.50/install.ps1 | iex
```
**The Windows executable is not code-signed.** Code-signing certificates cost money and this project is free. Windows SmartScreen may warn. The installer scripts check the file against the release checksum list before keeping it. The Windows executable passed its smoke test on a GitHub runner only; we have not run it on a real Windows PC. v1.29.37 carries no macOS executable. The last macOS build is the v1.29.33 one: smoke-tested on an Apple Silicon runner only, never run on a real Mac, neither code-signed nor notarised, so Gatekeeper will warn, and the security advisory does not affect it.

## External tools and their licences

Tahsin runs them as separate programs the operator installs, or reads their output files. None is bundled, linked or copied. Every one is optional: `pqcheck doctor` lists what is missing and what each would add, and the report has an `evidence_missing` section.

| Tool | Licence (verify at the project) | What it means for Tahsin |
|---|---|---|
| nmap | Nmap Public Source License (GPLv2-based, with extra terms) | Reading its XML output is fine. Bundling or redistributing nmap has extra conditions; Tahsin does neither. |
| Wireshark / tshark | GPL-2.0 | Run as a separate program by the operator. Tahsin reads its JSON. |
| sslyze | AGPL-3.0 | Never linked or bundled. Running it as a separate program and reading the JSON file it writes does not make Tahsin a derivative work. Bundling or importing its code would. |
| testssl.sh | GPL-2.0 | Same: separate program, output file read. |
| Metasploit Framework | BSD-3-Clause | Data exchange only (XML in, resource script out). |

This table is a plain summary, not legal advice. Check each project's own licence file before you rely on it.
One third-party library is bundled, and only one: `@noble/post-quantum` (MIT, Paul Miller) for ML-DSA-65 signing, with its `@noble/hashes` and `@noble/curves` dependencies, vendored in this repository under `vendor/noble/` with their licences. MIT is compatible with Tahsin's MIT licence. Why it is bundled: Node.js 22 has no ML-DSA, and requiring Node 24 or newer only to avoid one small MIT library would gain nothing. It is the same code the website uses to sign and verify, so a report signed here verifies there.

## Exit codes

0 ok. 1 the report contains P0 findings. 2 usage or scope error. 3 verification failed.

## Exposure window and the limit of the post-quantum test

`pqcheck host` prints, per host, the Mosca inequality X + Y > Z (Mosca 2015, ePrint 2015/1075). X is `--secrecy-years`, Y is `--migration-years`; if you give neither they print as assumptions. Z is shown only as three labelled scenarios (10, 15, 25 years), never a forecast. Resource rows come from Roetteler et al. 2017, Table 2.

The post-quantum handshake test sends three raw TLS 1.3 ClientHellos: a classical control, X25519MLKEM768 only, and X25519MLKEM768 with X25519. It proves what the server chooses when it is offered a group. It proves nothing about the key exchange completing: the ML-KEM key in the probe is well formed but Tahsin does not hold its private half, so no handshake is ever finished. If the test cannot run, the output says it was not performed and why.

## pqcheck repo

`pqcheck repo PATH --list` counts lines that look like RSA, ECDSA, ECDH or DH use, plus certificates and crypto dependencies. Each match is filed as code, test, docs (documentation files and comment lines) or data (string or table-entry lines). Only code counts as a call site and only code feeds the effort estimate; the other three are shown beside it. Vendored and generated directories are skipped unless `--include-vendored`. `--list` and the `--out` JSON give file, line and category for every match. Sorting is by path and line shape, not parsing: a regex literal or string inside real code still counts as code. Effort is "cost unknown" unless you pass `--hours-per-site N`, which is then labelled as your assumption.

## Report, chain, diff, config, updates, scheduled scans

- `pqcheck report FILE` writes one self-contained HTML page from a signed report (no scripts, nothing loaded from the network). It re-checks the signature when it renders and says so on the page; a failed check is printed in red and the exit code is 3.
- Chain: `pqcheck host ... --previous OLD.json` records `supersedes`, the SHA-256 of the previous report's canonical body, the same fingerprint scheme as the evidence pack on the site. `pqcheck chain A.json B.json C.json` (any order) verifies each signature and each link, and reports a break, a fork, a missing report or a key change. It cannot show that a report was dropped from before the first one you hold. `pqcheck diff OLD NEW` lists findings added, removed or changed, keyed by asset and type.
- Config: `pqcheck config` shows effective defaults; `pqcheck config set KEY VALUE [--user]` writes `./pqcheck.config.json` or `~/.config/pqcheck/config.json`. A flag always wins. Scope is deliberately not a setting: `own` in a config file is refused.
- Updates: `pqcheck update-check` makes one HTTPS request to the public GitHub releases API when you run it, and only tells you. It never downloads or installs, and nothing runs it for you.
- Scheduled scans (Linux, systemd): the .deb ships `pqcheck-scan.service` and `pqcheck-scan.timer` disabled. Put declared hosts one per line in `/etc/pqcheck/targets`, declare scope with `pqcheck scope add` inside `/etc/pqcheck`, then `systemctl enable --now pqcheck-scan.timer`. Each run writes a signed report to `/var/lib/pqcheck/reports/` chained to the previous one. The units have not been run under a real systemd here; the script itself has.

## Dashboard

`pqcheck dash REPORT [MORE_REPORTS...]` opens a terminal dashboard (plain Node, ANSI escapes, no curses, no dependencies): a summary panel, then one panel each for nmap, tshark and captures, sslyze, testssl.sh, the Metasploit workspace, pqcheck's own probe, liboqs and the attestation chain. A panel shows a number only if it came from that tool's own output in the report being shown. Where nothing was read, it says so, and it says whether the program is on PATH right now and what it would add. The liboqs panel reports presence only; Tahsin does not call liboqs. Give two or more reports to fill the chain panel. Keys: `r` re-read the files, `q` quit. The layout is one column below 80 columns and two columns from 80 up, with a 40 column minimum. `--once` prints one frame and exits (also the behaviour when output is not a terminal); `--ascii` uses plain box characters; `NO_COLOR` is honoured.

## Termux (Android)

1. `pkg install nodejs` (Termux packages Node, so there is no apt and the .deb is not used).
2. Install: `PQCHECK_FILE=pqcheck.js sh install.sh` for a file you already hold, or the curl line at the top of `install.sh`. Termux has no `/usr/bin/env`, so the installer writes a small wrapper that runs `node` directly instead of linking the script. It installs under `$PREFIX` and needs no root.
3. Check: `pqcheck doctor`. Tools missing on Termux (nmap is in `pkg`, sslyze via `pip`) show as missing and the dashboard shows their panels as empty; nothing breaks.
4. Use `pqcheck dash report.json` in a narrow terminal; the 40 column layout is the Termux portrait case.

What was tested: the installer's Termux branch and the wrapper, run in a Linux sandbox with a fake `com.termux` prefix and an environment with no `/usr/bin` in `PATH`; the dashboard at 40 and 80 columns with tools missing. What was not tested: a real Android device, Termux's own Node build, the keyboard on a phone. `systemd` timers do not apply on Termux; use `cron` (`pkg install cronie`) with `pqcheck scan ... --previous`.

## Configuration checks on a declared host

`pqcheck host NAME` also runs checks that a handshake or one plain `GET /` proves, each printed with its evidence and also stored in the signed report (`risk_checks`): TLS 1.0 and 1.1 still on, TLS 1.3 not offered, certificate expired / not yet valid / expiring (NotBefore and NotAfter cited; the alert window is an editable default of 7 days, `--expiry-warn-days`, not a standard, because certificates from automated issuers such as Let's Encrypt renew themselves and a short remaining time is only a problem if renewal has stopped), certificate not covering the name, chain not validating against Node's built-in trust store, chain longer than `--max-chain` (default 4, a default, not a standard), TLS_FALLBACK_SCSV not enforced (RFC 7507) and the TLS 1.3 downgrade marker (RFC 8446 4.1.3), and no Strict-Transport-Security header. A check that cannot be made says "not assessed" and why. "TLS 1.0 is off" is only claimed after this client completed a TLS 1.0 handshake against a throwaway loopback server, so a refusal is the server's. Same scope rule as everything else: declared hosts only.
## pqcheck web: passive checks on a declared site

Also runs, on the declared host: DNS email-authentication checks read once each from the resolver (MX, SPF, DMARC with its policy, MTA-STS, TLS-RPT, CAA, and DKIM tried at a short list of common selectors - presence can be shown, absence cannot; no DNSSEC), JavaScript libraries named in script URLs matched against a short own table of known-vulnerable versions (`cli/lib/jslibs.js`; every advisory in it was verified by fetching the advisory page, dated in the finding), and with `--check-ports` one TCP connect each to 26 well-known ports, with remote-admin and database ports flagged when reachable.

`pqcheck web DOMAIN` crawls pages on a host you declared and reports what the responses themselves show. Declared hosts only, the same scope rule as everything else.

- Same-origin crawl only: it follows links and the sitemap on the host you named, never another origin. GET requests only; no form is ever submitted, no JavaScript is run, nothing is logged in. Default cap 50 pages (`--max-pages`) with a 500 ms delay between requests (`--delay-ms`).
- robots.txt is fetched first and obeyed (RFC 9309 longest-match). `--ignore-robots` overrides it; because the command already runs on hosts you declared only, that choice is yours and is recorded in the report.
- Per page it reports: missing or weak security headers (Content-Security-Policy, X-Content-Type-Options, X-Frame-Options / frame-ancestors, Referrer-Policy, Permissions-Policy), cookies without Secure / HttpOnly / SameSite, active and passive mixed content, external scripts and styles without Subresource Integrity, inline event handlers, and forms that post to HTTP or lack CSRF tokens.
- A short list of sensitive paths (`.git/HEAD`, `.env`, and 15 more) is fetched once each and flagged only when the body matches the expected content signature, so a soft-404 page that answers 200 to everything is not flagged. `--no-paths` skips this list.
- Findings are grouped, each with a severity (pqcheck's own rating, not CVSS), a reference (the RFC, W3C note or OWASP page it comes from), and the first instances as evidence. What the run did not check is printed under `not covered` in the report: these checks see what plain GET responses show and say nothing about what needs a logged-in session, a submitted form or an executed script.
- Output goes into the signed report (`web` field) and renders to the HTML page and to Markdown (`pqcheck report FILE --md`).

## pqcheck look: public view of any domain (tier 1)

`pqcheck look DOMAIN` is the one command that works on a domain you have not declared. It is a labelled mode of its own, **not an authorised assessment**, and you are responsible for what you look up.

- One name per run. At most 14 network operations (13 in practice: 7 DNS queries, 4 TLS handshakes, 1 hybrid ClientHello, 1 HTTPS GET), at most one per second. Nothing in the command line, config or environment raises that.
- DNS (A/AAAA, MX, NS, CAA, TXT for SPF, `_dmarc`, `_mta-sts`; no DKIM guessing), a default handshake plus one each pinned to TLS 1.2, 1.1 and 1.0, one TLS 1.3 hello offering X25519MLKEM768 and X25519 (the group offer Chrome makes; not a byte-for-byte browser hello), and one `GET /` over HTTPS read for headers and cookies, no redirect followed. Certificate dates, hostname match, chain trust, chain length, legacy TLS (with a loopback control) and HSTS are derived from those.
- Refused in code: crawling, robots.txt or sitemaps, sensitive paths, ports other than 443, TLS_FALLBACK_SCSV, a post-quantum-only hello, cipher or group enumeration, POST, a second page, IP addresses, and any name that resolves to a loopback, private, link-local or otherwise non-public address (nothing is sent to it). Every connection goes to the one resolved public address with the name as SNI, so a name cannot change address between checks.
- The signed report carries `assessment: "public-view"`, `authorised: false` and the statement "Public view, not an authorised assessment. N requests were made to a host the operator has not declared. Findings describe only what a public visitor can see." It never carries the sentence that the operator owns the scope. `report`, `dash`, `chain` and `diff` show the tier label; a chain that mixes tiers shows the tier on each link. Nothing is uploaded or published.
- A public-view lookup does not declare the domain. `host`, `scan`, `web` and `osint` still refuse it until it is in your scope.
- The checks that need more than this (crawl, exposed files, other ports, SCSV, cipher lists) are in `pqcheck web` and `pqcheck host`, on hosts you declared.

## Consent record for deep checks

`host`, `scan`, `web` and `osint --probe` contact a host in ways a public visitor would not (crawling, extra handshakes, fallback tests). They refuse any target that has no recorded consent:

```
pqcheck scope add example.org
pqcheck scope consent example.org              # prompts for the consenting person's name and email
pqcheck scope consent example.org --person "Jo Smith" --email jo@example.org --note "agreed by email, 2026-12-01"
```

The date is stamped by pqcheck. The note is optional. The record is stored in the scope file and printed in the signed report: "Scope declared by operator, consent recorded as: NAME <EMAIL>, for ENTRY, recorded DATE. This records the operator's statement. Tahsin does not verify that the person agreed, that they are who they say, or that they may consent for the organisation."

**This records what the operator says. It does not verify consent.** pqcheck sends nothing to the person, does not check the email address exists or belongs to the company, and cannot tell whether that person may consent for the organisation. If you run it against your own system, record yourself. A consent record covers its entry and subdomains, replaces an earlier one for the same entry, and `--own` on the command line carries none, so it cannot start deep checks. `pqcheck look` and `import` need no record: `look` is the labelled public view, and `import` reads files and contacts nothing.
