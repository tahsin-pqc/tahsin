a11y: make stacked table labels follow the language switch

**Labels:** `good first issue`, `accessibility`

## Why this exists

`docs/accessibility-open-items.md`, item 1, records it. On a phone every `table.rt` row stacks and each cell shows its label from the `data-l` attribute. Those labels are written as one fixed string holding both languages (`data-l="Asset / الأصل"`), so the label does not follow the language switch the rest of the page uses. The engine-driven tables built in `src/ui.js` and `src/report.js` already take their label from `T()`; the static pages do not.

The note also gives the fix shape, so this is a small, well-bounded change.

## What to do

1. Emit `data-l-ar` and `data-l-en` instead of `data-l` in the listed sources.
2. Add the two CSS rules to `design.css`:
   `body[data-lang=en] table.rt td:before{content:attr(data-l-en)}` and the Arabic counterpart.
3. Drop the bilingual `data-l` from the sources listed in the note: `dashboard-page.js` (`#assets`, `#tables`), the sample rows in `evidence-pack.html`, the recorded-runs table in `quantum.html`, and the `table.rt` rows in `commitment.html`, `disclosure.html`, `scan-diff.html` and `migration-plan.html` (rendered by `commit-build.js` and the page sources).
4. Rebuild the pages and check a stacked table at phone width in both languages. A screenshot of one before-and-after pair is the evidence.

## Files involved

- `design.css`
- `dashboard-page.js`
- `commit-build.js`
- the page sources for `evidence-pack`, `quantum`, `commitment`, `disclosure`, `scan-diff`, `migration-plan`

## Acceptance criteria

- [ ] No `data-l="X / Y"` bilingual label remains in the listed sources
- [ ] Switching the language changes the stacked labels, in both directions
- [ ] A test asserts that a generated page carries no bilingual `data-l` value (a plain source check is enough; the existing page tests are a good place)
- [ ] `npm test` and `npm run build` pass; output pasted in the pull request
- [ ] Screenshots at phone width, Arabic and English, before and after

## What this is not

Not a redesign of the tables, and not a change to the labels' wording. Same words, in the right language, at the right time.
