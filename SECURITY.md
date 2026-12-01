# Security policy

## Supported versions

Only the latest tagged release on `main` is supported. There are no long-term support branches.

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

## What to expect

- Acknowledgement within 7 days. This is a single-maintainer project with no service-level agreement.
- Triage, and a fix or a documented mitigation where the report warrants one.
- A GitHub security advisory when a fix ships, with credit to the reporter unless you prefer to stay anonymous.
- No monetary reward: this project has no bug bounty and no funding.

## Scope

In scope: the code in this repository and the static site it publishes (the parsers, classifier, report generator, CLI, Python package and scanner).

Out of scope:

- The hosting platform (GitHub Pages) and anything controlled by it. The site inherits GitHub's TLS and HSTS settings and cannot set its own HTTP response headers; missing security headers are a known, documented limitation, not a vulnerability to report.
- Third-party services the pages link to.
- Findings that require a user to paste their own secrets into the tool. The tool refuses input that looks like it contains private keys or passwords.
- Denial of service through deliberately oversized input beyond the documented limits (2 MB per file, 20,000 items), unless it defeats those limits.

## Known limits

- The tool is a planning aid, not an audit or compliance product. It runs entirely in the browser and has no server.
- It has not been tested against real customer CBOM files, only samples, public fixtures and synthetic cases.

## Disclosure

Once a fix is available, an advisory is published on the repository's Security tab. Reporters are credited there by name or handle unless they ask not to be.
