# Contributing and reporting problems

Tahsin is published so that people can read the code and use the hosted tool. It is **not** an open-source project: the licence (see [LICENSE](LICENSE)) is all rights reserved, with a narrow permission to use the hosted tool and to import the published module into your own pages.

## What that means for code

The project cannot accept code contributions. Pull requests that add or change code will be closed, because the licence grants no right to redistribute modified versions and the copyright holder would otherwise have to review the provenance of every line. Do not send patches expecting them to be merged.

## What is welcome

- **Bug reports.** Something wrong, a page that breaks, a report that renders badly. Use the feedback form: https://github.com/tahsin-pqc/tahsin/issues/new/choose
- **Wrong regulation references.** If a Gulf or Egyptian regulation item is out of date, misquoted, or marked with the wrong verification status, say so and, where you can, link the official text. Only the official text counts.
- **Scanner output samples that are safe to publish.** Real CBOM files from tools other than the ones already covered are the most useful input right now. Remove secrets, hostnames and customer names first. Do not send private keys, passwords, tokens or real customer data.
- **Security reports.** Follow [SECURITY.md](SECURITY.md) and report privately. Do not open a public issue for a vulnerability.

## How reports are handled

- Issues are read by the maintainer, usually within a few days.
- A confirmed bug is fixed in the maintainer's own commits and listed in the release notes of the next tagged release.
- Reports may be closed with a short explanation if they are out of scope, duplicate, or about a third-party service.

## Licence note

Releases up to and including v1.2.4 were published under the MIT licence. Anyone who obtained those versions keeps the terms they came with. Later versions are under the current all-rights-reserved licence.
