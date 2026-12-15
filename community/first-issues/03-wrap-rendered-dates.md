build: wrap every rendered date once, in the build

**Labels:** `good first issue`, `build`, `testing`

## Why this exists

`docs/dated-claims-open-items.md` records the defect and the fix that is still open. An ISO date breaks at its hyphens on a phone: "2026-" ends one line and "12-10)" starts the next, and in Arabic the parenthesis then lands on the wrong side. Claim stamps were fixed one by one. Prose dates in tables, logs and sentences were not, and `verify.html` alone carries 171 of the 263 unwrapped occurrences today, most of them in script data a reader never sees.

The note already defines the scope and the exclusions. This issue is the follow-up it asks for.

## What to do

1. Wrap each `YYYY-MM-DD` in text a reader can see in a single pass at build time, in one helper used by the generator, so a new date cannot arrive unwrapped and no page needs hand-editing. The existing `nb(d)` helper in `gen-pages.js` and the stamp writer in `scripts/claims.js` are the pattern to extend, not to duplicate.
2. Respect the exclusions in the note exactly: nothing inside `<script>` bodies, JSON blobs, log strings or `data-*` attributes. Wrapping those is noise at best and a behaviour change at worst.
3. Extend the render test in `tests/dated-claims.test.js` from claim stamps to every visible date, and keep the existing source invariants.
4. Check the build is still reproducible: `node check-repro.js` regenerates the pages in a temporary copy and must not report a difference.

## Files involved

- `gen-pages.js` (the `nb(d)` helper and the page generation pass)
- `scripts/claims.js` (claim stamps)
- `build.js` and `build-esm.js` if the pass belongs there instead; say which you chose and why in the issue
- `tests/dated-claims.test.js`
- `docs/dated-claims-open-items.md` (close the open item, or narrow it to what remains)

## Acceptance criteria

- [ ] Every visible date on every generated page is inside a single non-breaking token, in both languages
- [ ] No `<script>` body, JSON blob, log string or `data-*` attribute is modified
- [ ] `tests/dated-claims.test.js` fails when a page carries an unwrapped visible date
- [ ] `node check-repro.js` reports no difference
- [ ] `npm test` passes; output pasted in the pull request
- [ ] A phone-width screenshot of one affected page, in Arabic and English, in the pull request

## What this is not

Not a reason to reformat dates, change their format, or drop any. The date text stays exactly what it is; only its wrapping changes.
