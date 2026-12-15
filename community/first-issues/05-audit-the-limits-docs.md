docs: re-check the "not tested" and "planned" claims against the code

**Labels:** `good first issue`, `documentation`

## Why this exists

This project's credibility rests on its documentation being true about itself. `docs/readiness-limits.md`, the README's "Known limits" and "Planned, not built" sections, and `tests/fixtures/SOURCES.md` all make claims about what is not tested, not built or not parsed. Some of those claims are now stale, and a stale limitation is as misleading as a stale claim of a feature.

Two are already confirmed, and they are the worked examples for this issue:

- `docs/readiness-limits.md` says "Planned, not built: ... a scan-to-scan comparison view (history stores only aggregates)". But `src/compare.js` diffs two exported JSON reports, `scan-diff.html` is the page, and `tests/compare.test.js` covers it. The claim is stale.
- `tests/fixtures/SOURCES.md` says "HAProxy ssl directives (ssl-min-ver, bind ... ssl) are NOT parsed yet". But `src/confscan.js` rewrites `ssl-min-ver`, `ssl-max-ver`, `ssl-default-bind-ciphers`, `ssl-default-bind-curves` and the `bind ... ssl-min-ver` token form before parsing them, and `tests/confscan.test.js` mentions haproxy. The claim is at least partly stale, and whether it is fully stale is exactly what this issue asks you to establish.

## What to do

1. Go through every claim in `docs/readiness-limits.md`, in the README's "Known limits" and "Planned, not built", and in `tests/fixtures/SOURCES.md`.
2. For each one, establish the truth by running the code, not by reading it: run the command, feed the input, look at the output. Record the command and its output.
3. Classify each claim: **true**, **stale** (the code now does it), **narrower** (the code does part of it), or **unverifiable here** (it needs a device, a service or a network this repository does not have).
4. Correct the stale ones, narrow the partial ones, and leave the true ones alone. Every corrected line says what was verified and how. Do not soften a limitation without evidence, and do not remove one because it is inconvenient.
5. In the pull request, list every claim you checked with its verdict. That list is the deliverable as much as the diff is.

## Files involved

- `docs/readiness-limits.md`
- `README.md` ("Known limits", "Planned, not built")
- `tests/fixtures/SOURCES.md`
- whatever the verification actually touches: `src/compare.js`, `src/confscan.js`, `scanner/`, the install guides

## Acceptance criteria

- [ ] Every claim in the three files carries a verdict from step 3
- [ ] Each corrected line names what was verified and how
- [ ] The pull request contains the list of claims checked, with the command and output for each
- [ ] No limitation is removed, softened or reworded into vagueness without evidence
- [ ] `npm test` passes; output pasted in the pull request

## What this is not

Not a marketing pass. The point is to make the documentation more accurate, which will sometimes mean adding a limitation the docs did not have.
