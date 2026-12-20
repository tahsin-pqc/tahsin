# Accessibility open items

Found while fixing the fold, contrast, focus, skip-link, Arabic-tracking and narrow-table defects
(2026-12-03). These are recorded rather than fixed; each names the page, the exact element and why it
was left alone.

## 1. Stacked table rows label every cell bilingually — FIXED 2026-12-19

Fixed on 2026-12-19 (issue #37). Each cell of the two tables that hold both languages now carries
`data-l-ar` and `data-l-en`, and `design.css`, `style.css` and `ui.css` pick the page's own language:
`body[data-lang=en] table.rt td[data-l-en]:before{content:attr(data-l-en)}` and its Arabic counterpart,
with the plain `data-l` rule kept for the cells that already carry one language (the engine-built tables
in `src/ui.js`, `src/report.js`, `readiness-map.js`, `scan-diff.js` and `src/quantum-key-ui.js`, which
write the label in the language the page is in when they render).

Checked by rendering the rank table at 390 px in both directions: before, the English page showed
"Asset / الأصل"; after, it shows "Asset" and the Arabic page shows "الأصل". `tests/a11y-stacked-labels.test.js`
holds it: no generated page carries a bilingual `data-l`, and the three stylesheets keep both rules.

Two corrections to the note below, found while fixing it: `sql.html`, `evidence-pack.html`,
`commitment.html`, `disclosure.html`, `scan-diff.html` and `migration-plan.html` no longer carried a
bilingual label when the fix was made; the only two that did were `dashboard.html` (the rank table,
emitted by `dashboard-page.js`, which is where the 2,338 cells came from) and `quantum.html` (the
recorded-runs table, five cells, held as a fixed string in `gen-pages.js`).

History, as written on 2026-12-03:


On a phone every `table.rt` row stacks and each cell shows its label from the `data-l` attribute. Those
labels are written as one fixed string holding both languages, so the label does not follow the language
switch the rest of the page uses.

Rows that carry a bilingual label today:

- `dashboard.html` and `sql.html`: the rank tables in `#assets` and `#tables` (`data-l="Asset / الأصل"`,
  `"Priority / الأولوية"`, `"Status / الحالة"`, `"Family / العائلة"`, `"Source / المصدر"`,
  `"Exposure year / سنة التعرّض"`, `"Seen / تكرار"`), emitted by `dashboard-page.js`.
- `evidence-pack.html`: the sample rows in `table.rank.rt` (asset, algorithm, priority, exposure year,
  status).
- `quantum.html`: the recorded-runs table (`"Date / التاريخ"`, `"Backend / الجهاز"`,
  `"Job ID / رقم المهمة"`, `"Shots / التشغيلات"`, `"Outcomes / النتائج"`).
- `commitment.html`, `disclosure.html`, `scan-diff.html`, `migration-plan.html`: their `table.rt` rows,
  rendered by `commit-build.js` and the page sources.

The engine-driven tables built in `src/ui.js` and `src/report.js` already take the label from `T()`, so
they are language-specific; the static pages are the ones that are not.

Fix shape: emit `data-l-ar` and `data-l-en` instead of `data-l`, and add
`body[data-lang=en] table.rt td:before{content:attr(data-l-en)}` plus the Arabic counterpart in
`design.css`, then drop the bilingual `data-l` from the sources above. That is five sources and a
rebuild, which is why it is a note and not a patch.

## 2. The SQL console's Run button reads 1.23:1 in Arabic

`sql.html`, the Run button (`button.btn#run`), 1280px, Arabic: the label `نفّذ` measures 1.23:1 against
its own background when the button is in its inactive state, while the English label on the same button
passes. The button takes its inactive look from `design.css` (`.btn.off`, `.btn[disabled]`). Worth one
look at how the page sets that state in Arabic; disabled controls are exempt from WCAG 1.4.3, so this is
legibility, not conformance.
