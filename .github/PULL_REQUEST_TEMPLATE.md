<!-- Keep this short. A reviewer reads the evidence, not the adjectives. -->

## What this changes

<!-- One paragraph. What was wrong or missing, and what the code does now. -->

## Why

Closes #

## Evidence

Paste the command you ran and its real output. Do not write "tests pass".

```
$ npm test
...
```

- [ ] `npm test` run, output above
- [ ] `npm run build` run
- [ ] `npx eslint@9 .` run
- [ ] `npm run verify` run, or the reason it could not be (a BLOCKED step is fine; paste the BLOCKED line as it printed)

## Tests

- [ ] A test was added or updated for the behaviour change, and it fails without the change
- [ ] No assertion was deleted, no tolerance loosened, no `skip` added, and no expected count changed without the reason stated below

Reason for any change to an existing test expectation:

## Both languages

- [ ] Every user-visible string I added or changed exists in Arabic and English
- [ ] `scripts/check-i18n.js` passes as part of `npm run verify`

## Scope

- [ ] One concern in this pull request
- [ ] No generated file committed (`index.html`, `tahsin.mjs`, `dist/`, `out/`, `.deb`, bundles)
- [ ] Nothing touched under `proof/`, `SHA256SUMS.txt`, `SHA256SUMS-cli.txt`, `RELEASE-MANIFEST.json`, an anchor file, or a tag
- [ ] No secret, token, private key, real hostname or customer data in the diff, the tests, the fixtures or this description
- [ ] Commits carry a `Signed-off-by` trailer (`git commit -s`)

## Claims

- [ ] Nothing in this change makes the project claim an audit, a certification, or a NIST/ISO/FIPS compliance guarantee
- [ ] Any new factual claim in a page or a document names its source, and the source was read rather than recalled
