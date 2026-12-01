# Contributing

Thanks for taking a look. This is a small project maintained by one person, so reviews may take a while.

## Ways to contribute

- Open an issue for a bug, a wrong regulation reference, or a scanner output the parser does not handle. Use the feedback form: https://github.com/tahsin-pqc/tahsin/issues/new/choose
- Send a pull request for a fix, a parser, a translation or a documentation improvement.
- Send sample scanner output that is safe to publish (no secrets, no customer data). Real CBOM files from tools other than the ones already covered are the most useful contribution right now.

## Before you open a pull request

1. Run the test suite and the build:
   ```
   npm test
   npm run build
   ```
2. Add or update a test for any behaviour change. The suite runs on Node 18+ with no dependencies.
3. Keep the diff focused. One concern per pull request.
4. Describe what changed and why, and link the issue it addresses.

## Code layout

- `src/` modules: `core` (classifier), `util`, `parsers`, `regs`, `analyze`, `report`, `solutions`, `history`, `export`, `ui`.
- `build.js` inlines the modules into `index.html`. Do not edit `index.html` by hand; run `npm run build`.
- `cli.js` is the command-line report generator. `python/` is the Python package, `scanner/` the inventory scanner, `cpp/` the WebAssembly classifier.
- `tests/` holds the Node tests. `tests/fixtures/SOURCES.md` records where test fixtures came from.

## Style

- Plain modern JavaScript modules, no bundler and no new runtime dependencies unless there is no reasonable alternative.
- Arabic and English strings live side by side; keep both in sync.
- Do not commit secrets, tokens, private keys or real customer data. Input that looks like it contains secrets is refused by the tool and will fail the tests.

## Security issues

Do not open a public issue for a vulnerability. Follow [SECURITY.md](SECURITY.md).

## Licence

By contributing you agree that your contribution is licensed under the MIT Licence, the same as the rest of the repository.
