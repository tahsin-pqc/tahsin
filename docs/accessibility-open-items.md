# Accessibility open items

Found while fixing the fold, contrast, focus, skip-link, Arabic-tracking and narrow-table defects
(2026-12-03). These are recorded rather than fixed; each names the page, the exact element and why it
was left alone.

## 1. Stacked table rows label every cell bilingually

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
