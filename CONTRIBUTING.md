# Contributing

Tahsin is free and open source under the MIT licence (see [LICENSE](LICENSE)). Code contributions are welcome.

There is one maintainer. Reviews, answers and releases happen when he has time, so response times are not guaranteed and nothing here is a service-level agreement.

## Before you write code

Open an issue first and say what you want to change, especially for anything larger than a small fix. That avoids two people doing the same work, or a pull request that cannot be merged because it conflicts with a change already in flight.

## What is welcome

- **Bug reports.** Something wrong, a page that breaks, a report that renders badly. Use the feedback form: https://github.com/tahsin-pqc/tahsin/issues/new/choose
- **Wrong regulation references.** If a Gulf or Egyptian regulation item is out of date, misquoted, or marked with the wrong verification status, say so and, where you can, link the official text. Only the official text counts.
- **Scanner output samples that are safe to publish.** Real CBOM files from tools other than the ones already covered are the most useful input right now. Remove secrets, hostnames and customer names first. Do not send private keys, passwords, tokens or real customer data.
- **Code and documentation.** Fixes, new parsers, translations, clearer wording.
- **Security reports.** Follow [SECURITY.md](SECURITY.md) and report privately. Do not open a public issue for a vulnerability.

## What is not committed

The repository is served directly as the site, so a file committed here is a file the site publishes and the
signed manifest hashes. That makes every committed build output expensive twice: it costs every clone, and it
can only be removed with a release decision.

The rule for anything generated:

- **Engine copies.** `tahsin.mjs` is the current engine and `tahsin-<version>.mjs` is the copy pinned for a
  release. Keep the current one and the last released one; a new release adds one copy, not a new convention.
- **Never commit** what a script in this repository can rebuild from tracked source: `dist/`, `out/`,
  `.zig-cache/`, `__pycache__/`, `.venv/`, `.deb` packages, CPU profiles. They are in `.gitignore`.
- **`classify.wasm`** is the one exception: it is committed and published, and `npm run test:wasm` rebuilds it.
  If it is ever wired into a page it stops being a lab artifact and its build has to run in the release.
- **`verify-bundle.json`** is a snapshot of the published set that a reader can download beside a release. It is
  built by `node scripts/make-bundle.mjs` into `dist/` and attached to the release; it is not in the tree. At
  70 MB on one line it was 70 of the 144 MB a clone paid for, and it is not signed, so nothing is lost by
  keeping it out of the repository.

One cleanup still follows from this rule and is not done, because it changes what the site publishes: every
release adds an engine copy (`tahsin-<version>.mjs`, about 350 KB each; `ls tahsin-*.mjs | wc -l` counts them,
roughly 40 MB together) against the "current and last released" rule. They are signed files, and an older
anchor resolves against them, so pruning them is a statement about how long the project stands behind old
releases rather than a tidy-up. Keeping only the current copy and the last released one would cut about 40 MB
from the tree and from the release bundle, and would break every older pinned import and every older anchor at
once. That is the owner's decision, so nothing is pruned here.

## Requirements for a pull request

1. Run the tests and the build:
   ```
   npm test
   npm run build
   ```
   `npm test` needs Node and nothing else. The wasm parity check is opt-in, because it needs a Zig
   toolchain: `npm run test:wasm` builds `classify.wasm` from `cpp/classify.cpp` and then runs the
   files under `tests/lab/`. Install the pinned compiler once with `pip install ziglang==0.17.1`;
   `tests/lab/README.md` says what is in there and why it is not in `npm test`.
2. Add or update a test for any behaviour change. The suite runs on Node 18+ with no dependencies.
3. Keep the diff focused: one concern per pull request.
4. Describe what changed and why, and link the issue it addresses.
5. Do not commit secrets, tokens, private keys or real customer data. Input that looks like it contains secrets is refused by the tool and will fail the tests.
6. Keep Arabic and English strings in sync.

## Code layout

- `src/` modules: `core` (classifier), `util`, `parsers`, `regs`, `analyze`, `report`, `solutions`, `history`, `export`, `ui`.
- `build.js` inlines the modules into `index.html`. Do not edit `index.html` by hand; run `npm run build`.
- `cli.js` is the command-line report generator. `scanner/` is the inventory scanner and `cpp/` the WebAssembly classifier.
- `tests/` holds the Node tests. `tests/fixtures/SOURCES.md` records where test fixtures came from.

## Style

- Plain modern JavaScript modules, no bundler and no new runtime dependencies unless there is no reasonable alternative.
- ESLint runs in CI (`.github/workflows/lint.yml`). Run `npx eslint@9 .` before pushing.

## Licence

By contributing you agree that your contribution is licensed under the MIT licence, the same as the rest of the repository.

## Releases up to v1.2.4

Those releases were MIT as well. Nothing about the current licence takes rights away from anyone who already had the code under MIT.
