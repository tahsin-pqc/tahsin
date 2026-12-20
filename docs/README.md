# Tahsin documentation

Tahsin is two things that share one analysis engine:

- **The website** (`https://tahsin-pqc.github.io/tahsin/`) runs entirely in the browser. It reads
  scanner output you drop on the page, scores it, and writes a report. Nothing is uploaded.
- **`pqcheck`**, the command-line tool in `cli/`, does the same work on your machine and writes one
  signed JSON report that anyone can verify offline.

Both are free, MIT-licensed, and have no server, account or telemetry.

## Where to start

| What you want to do | Read |
|---|---|
| Install `pqcheck` and run it for the first time | [INSTALL.md](INSTALL.md) |
| Look up a command or a flag | [CLI.md](CLI.md) — generated from `cli/main.js`, complete |
| Check that a release or a report is genuine | [VERIFY.md](VERIFY.md) |
| Get past an error message | [TROUBLESHOOTING.md](TROUBLESHOOTING.md) |
| Work on the code, build the site, run the tests | [../README.md](../README.md) and [../CONTRIBUTING.md](../CONTRIBUTING.md) |
| See what each platform has actually been tested on | [SUPPORT_MATRIX.md](SUPPORT_MATRIX.md) |
| Check a formula, a priority rule or a confidence level against its source | [math-derivations.md](math-derivations.md) |

The other files in this directory are working documents: `WEB-SECURITY-HEADERS.md`,
`accessibility-open-items.md`, `readiness-limits.md`, `history-size.md`, `DAEMON-REVIEW-v1.md`,
`math-derivations.md` and
`schema/`.

## Two version numbers, and why they differ

Tahsin has one product version and one signed release, and they are not the same number:

| Number | Where it lives | What it means |
|---|---|---|
| The tree version | `package.json` (and `cli/VERSION`, generated from it) | The build you are holding. It names the developer module `tahsin-<version>.mjs`, the `pqcheck` build and the footer of every page. |
| The signed release | `proof/manifest.json`, field `release` | The last release the repository signed. It names the files a visitor can download, because those are the files that exist at that tag. |

The tree version moves when the code changes; the signed release moves only when the owner signs a
new release. A tree that is ahead of the signature is normal between a change and its release, and
it is stated as unsigned rather than implied to be signed. `/verify` and [VERIFY.md](VERIFY.md)
show both numbers side by side.

Nothing in these documents is typed by hand where a generator can produce it: `docs/CLI.md` is
written from `cli/main.js`, `cli/VERSION` from `package.json`, the page version strings from those
two files and the manifest. `npm run verify` fails when any of them drifts.
