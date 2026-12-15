# Security policy

## Supported versions

Only the latest tagged release on `main` is supported. There are no long-term support branches, and no backports to older releases.

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub private vulnerability reporting:

https://github.com/tahsin-pqc/tahsin/security/advisories/new

That form is private between you and the maintainer until an advisory is published.

Please include:

- the page or module affected (for example `src/parsers.js`, the file upload step, or a generated report);
- the version or commit you tested;
- steps to reproduce, ideally with a minimal sample input;
- what an attacker could do with it.

Do not send real private keys, passwords, customer CBOM files or other secrets. A synthetic sample is always enough.

## What is in scope here

This project is unusual in that it has no server and uploads nothing, so the interesting failures are not the usual ones. In scope:

- **Parser input handling.** A crafted CBOM, XML, certificate, config file or JWT that makes a parser throw, hang, exhaust memory, execute something, or silently return a wrong result that a report then presents as fact.
- **Rendered output.** Cross-site scripting or HTML injection through any value that reaches a page or a generated report, including file names, asset names and algorithm names taken from an input file.
- **Integrity of the release chain.** Anything that lets a served file differ from the signed set without the site saying so, or that makes `verify-offline/tahsin-verify.mjs`, `scripts/proof.mjs` or `verify.html` report GREEN for a tree that is not the signed one.
- **Secret handling.** Any path where a file that looks like it contains a private key, password or token is stored, kept in history, or included in a report or an export.
- **The command-line tool.** `pqcheck` reading a hostile file, or writing a report that misrepresents what it verified.

## Safe harbour

If you report in good faith under this policy, the project will not pursue a complaint against you for that research, and will say so in the advisory if asked. Stay inside the scope above: do not test against systems you do not own, do not access, modify or exfiltrate anyone's data, and do not run denial-of-service tests against the hosted site. Test locally on the checked-out tree.

## What to expect

- Acknowledgement within 7 days. This is a single-maintainer project with no service-level agreement.
- Triage, and a fix or a documented mitigation where the report warrants one.
- A GitHub security advisory when a fix ships, with credit to the reporter unless you prefer to stay anonymous.
- No monetary reward: this project has no bug bounty and no funding.

## Disclosure

The project aims to publish an advisory when a fix is available, and to credit the reporter by name or handle unless they ask not to. If a fix will take longer than 90 days, the maintainer will say so in the report thread and agree a date with you rather than let the report sit.

## Out of scope

- The hosting platform (GitHub Pages) and anything controlled by it. The site inherits GitHub's TLS and HSTS settings and cannot set its own HTTP response headers; missing security headers are a known, documented limitation, not a vulnerability to report.
- Third-party services the pages link to.
- Findings that require a user to paste their own secrets into the tool. The tool refuses input that looks like it contains private keys or passwords.
- Denial of service through deliberately oversized input beyond the documented limits (2 MB per file, 20,000 items), unless it defeats those limits.
- A wrong classification, a stale regulation reference, or an inaccurate priority. Those are correctness bugs, not vulnerabilities: open a normal issue with the input and the expected result, or take one of the review tasks.

## Known limits

- The tool is a planning aid, not an audit or compliance product. It runs entirely in the browser and has no server.
- It has not been tested against real customer CBOM files, only samples, public fixtures and synthetic cases.
- The full list of what was never tested, and why, is in `docs/readiness-limits.md`. It is kept current by the project, and correcting a stale line in it is a welcome contribution.

## For contributors

Security-relevant tests are never weakened to make a pull request pass. If a change makes a security test fail, the change is the suspect, not the test. Signing-dependent checks that cannot run on an unsigned tree report BLOCKED and are never relabelled as passed. Both rules are in [CONTRIBUTING.md](CONTRIBUTING.md).
