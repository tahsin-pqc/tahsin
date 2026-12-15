parsers: validate CycloneDX documents against the official schema

**Labels:** `good first issue`, `parsers`

## Why this exists

The README says, under "Planned, not built":

> Full JSON-schema validation of CycloneDX documents (the parser is defensive and checks structure, but does not validate against the official schema).

A defensive parser is not the same as a validated document. Today a CBOM with a misspelled property, a wrong version, or a component that violates the schema can be read as if it were well formed, and the report then presents whatever came out as fact. The tool's own promise is that a wrong result should be visible rather than plausible.

## What to do

1. Vendor the official CycloneDX JSON schema for the versions this tool claims to read (1.6 and 1.7), at a pinned commit, under `vendor/cyclonedx-schema/`, with the upstream URL, the commit and the licence (Apache-2.0) recorded beside it. Do not fetch it at runtime; the site must keep working offline.
2. Add a validation step that runs before parsing a CBOM, and reports what it found: the schema version detected, the first N violations with their JSON pointer and message, and whether the document was read anyway.
3. Decide the behaviour with the maintainer in the issue before you implement it: a document that fails validation should still be readable, with the violations shown next to the results, because refusing a real scanner's file outright is worse than reading it with a warning. A document that is not CycloneDX at all should keep its current refusal path.
4. Add fixtures: one valid 1.6, one valid 1.7, and three broken documents (missing required field, wrong type, unknown version) in `tests/fixtures/`, each with a `SOURCES.md` entry. The broken ones must be written here, and marked SYNTHETIC.
5. Keep the existing corpus honest: `tests/corpus/cbom/corpus.json` counts must not move. If they do, that is a finding, not a side effect, and it needs its own paragraph in the pull request.

## Files involved

- `src/parsers.js` (the CBOM path)
- `vendor/cyclonedx-schema/` (new, pinned)
- `tests/fixtures/` and `tests/fixtures/SOURCES.md`
- `tests/cbom-corpus.test.js` (must stay green)
- `README.md` ("Planned, not built" line) and `docs/readiness-limits.md`

## Acceptance criteria

- [ ] Schema files vendored at a pinned commit, with URL, commit and licence recorded
- [ ] Violations reported with a JSON pointer and a message, in Arabic and English
- [ ] No network request at runtime; the page still works with the network off
- [ ] Five fixtures with provenance; the three broken ones marked SYNTHETIC
- [ ] Corpus counts unchanged, or the change explained
- [ ] Page weight: say how many KB the schema adds to the built page, and keep it out of the initial download if it is large
- [ ] `npm test` and `npm run build` pass, output pasted in the pull request

## What this is not

Not a licence to reject files that real scanners produce. Validation is there to make a bad document visible, not to make the tool refuse work.
