# Release readiness: what was not tested, and what is not integrated

This file is written by hand and appended to the generated `RELEASE_READINESS.md`. The generated part
holds numbers that come from CI and from the repository. This part holds the limits, which no script
can derive: they are things nobody ran, on machines this project does not have, or in browsers it
cannot drive from here.

## Not tested
- sslscan output, and Open Quantum Safe samples. The text-scan path matches sslscan output by its line shape
  (`src/parsers.js`), but no sslscan fixture exists in `tests/fixtures/` and no test asserts what it produces.
- testssl.sh versions other than 3.3dev: the only testssl fixture was produced by 3.3dev (`tests/fixtures/SOURCES.md`).
- CBOM documents from any scanner that is not in `tests/corpus/cbom/corpus.json`. That corpus holds 14 files from
  eight sources (cbomkit, cbomkit-theia, cdxgen, DynamicCBOM, the CycloneDX examples, qtonic's examples, and two
  written here for the IBM 1.0 shape), so the gap is narrower than it was: it is now the scanners missing from that
  list, not "everything except CBOMkit".
- Printing in browsers other than Chrome (the print CSS uses `:has()`).
- The LinkedIn link preview: its scraper cannot be run from here.
- Real phones. Layout was checked at 390 px and 1280 px in a cloud Chrome, both languages, every page listed in `sitemap.xml` (39 URLs at the time of writing): no horizontal overflow. A cloud Chrome at a phone's width is not a phone.
- ASan or any memory-safety tooling on the C++ code. No speed claim is made.
- macOS on Apple Silicon, Windows on a clean device, and Kali installed on a real VM or device. The CLI build workflow produces archives for those platforms, which shows a path exists; it is not evidence that the last run succeeded or that the artifacts were published.
- Ad-hoc signing is not Developer ID and not notarization. A build that runs after an ad-hoc signature is not a build a Mac trusts.
- HTTP response headers. GitHub Pages does not let this repository set them; see `docs/WEB-SECURITY-HEADERS.md`. TAH-014 is a documented limitation, not applied headers.
- A host-network cut. The island test loads the ruleset inside a throwaway network namespace on a GitHub-hosted runner. That is a real kernel and a real nft, but it is not the host's own network stack, not a real device, and not a Kali VM.
- Independent review of the daemon. `docs/DAEMON-REVIEW-v1.md` is a structural comparison written by the same agent that made the merge it reviews.

## Features: used on the site vs not integrated
- Used: the JS classifier and report (AR/EN), the CBOM / openssl / testssl / plain-list parsers, the readiness indicator, the Mosca risk estimate (assumptions editable), the migration plan, the regulation mapping, CSV/JSON export, the print report, scan history (aggregate numbers only, in localStorage; no file contents), the Shor toy simulator, and the recorded Quantum Inspire Bell run (Tuna-17, job 1775008, 8192 shots; Bell is not Shor).
- Not integrated: the C++/WASM classifier is a standalone experiment with parity tests only; the Python scanner is a separate command-line tool that lists what it finds and does not classify; `src/engine.js` is not used by the product, but it is not unused in the repository either: no page loads it, it is not in the site bundle (`build.js`, the `MODS` list) and the Node entry `src/index.js` does not require it, while `tests/registries.test.js` requires it and compares its `REG` array against `src/regs.js` and the copy inside `evidence-pack.html`, which makes it a third copy of the regulation registry that a test keeps in step. The earlier wording here said "legacy and unused"; the second half of that was wrong. Verified 2026-12-19: `grep -n "engine\.js" *.html build.js src/index.js` returns nothing, and `node --test tests/registries.test.js` passes 4 of 4.
- Built, and stated here because this file said otherwise until 15 December 2026: a scan-to-scan comparison. `scan-diff.html`
  with `src/compare.js` diffs two exported JSON reports and lists the assets that were added, resolved or changed, and
  `tests/compare.test.js` covers it. What is still true from the old sentence: the stored scan history keeps aggregates
  only, so a comparison needs the two exported reports; the page cannot compare two past scans it did not keep.
- Planned, not built: a crypto dependency graph.

## Claims this project does not make
- It does not claim FIPS conformance. Passing standard vectors and round-trip tests is functional compatibility evidence, not a conformance claim, and the scope of any such claim would have to be defined and tested separately.
- It does not claim that a pattern match in a scanned file is confirmed usage of an algorithm.
- It does not claim that any regulation status was verified unless the official source was read and cited; where it was not, the page says the official text was not read.
