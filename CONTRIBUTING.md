# Contributing to Tahsin

Tahsin is MIT-licensed and open to contributions from anyone: code, tests, scanner fixtures, translations, corrections to a regulation reference, or a careful review of the analysis logic. You do not need permission to open an issue, and you do not need to be a cryptographer to be useful here.

Read [GOVERNANCE.md](GOVERNANCE.md) before you send code. It says who decides what, and it says plainly what a contribution does and does not get you.

There is one maintainer. Reviews, answers and releases happen when he has time. Nothing in this file is a service-level agreement.

## How you join

1. **Find the work.** Open issues labelled `good first issue` are written to be done without prior context. Five of them are described in [community/first-issues](community/first-issues/README.md).
2. **Say you are taking it.** Comment on the issue. That is the whole claim; it stops two people doing the same work.
3. **Fork and branch.** Branch from `main`, keep the branch about one thing.
4. **Sign off every commit** (see DCO below).
5. **Open a pull request** against `main` and fill in the template.
6. **Expect one round of questions.** A reviewer will ask for the command you ran and its output, not just the diff.

If you want to change something larger than a fix, open the issue first and describe the shape you have in mind. A design discussion in an issue costs an hour; a rejected 800-line pull request costs a week.

## The DCO, not a CLA

Every commit needs a `Signed-off-by` trailer. You add it with:

```
git commit -s -m "parsers: read sslscan's accepted-cipher block"
```

which appends, with the name and address you configured in git:

```
Signed-off-by: Your Name <you@example.com>
```

That trailer is your statement of the [Developer Certificate of Origin 1.1](DCO), the same text used across the Linux kernel and most of the projects Tahsin reads from. In short, you certify that you wrote the contribution or have the right to submit it, and that it may be distributed under this project's MIT licence.

There is no CLA, and no copyright assignment. You keep your copyright; the project gets the MIT licence to your work, the same licence everyone else gets. If you cannot sign off on a piece of code, for example because an employer owns it, say so in the issue before you send it.

## What a good pull request looks like here

- **One concern.** A parser fix and a CSS fix in one branch cannot be reviewed, reverted or released separately.
- **Based on `main`**, not on another open pull request.
- **Run before you send:**

  ```
  npm test
  npm run build
  npx eslint@9 .
  ```

  `npm run verify` is the fuller check and needs a Zig toolchain for one step; if you can run it, run it, and paste the tail of the output. If a step is BLOCKED rather than failing, say so and see the rule below.
- **A test for the behaviour you changed.** The suite runs on Node 18+ with no dependencies. A behaviour change without a test will be sent back.
- **Both languages.** Any user-visible string needs Arabic and English. `npm run verify` runs `scripts/check-i18n.js`, which fails when a page carries text outside the language layer.
- **No generated files.** Do not commit `index.html`, `tahsin.mjs`, `dist/`, `out/`, `.deb` packages or anything else a script in this repository rebuilds. Apply the source change and run the generator. A pull request whose diff contains generated output will be closed with a request to rebase.
- **Nothing from the signed set.** Do not edit `proof/`, `SHA256SUMS.txt`, `SHA256SUMS-cli.txt`, `RELEASE-MANIFEST.json`, the anchor files, or any tag. Those belong to the release process, which only the project lead runs. If your change touches a published file, that is expected and fine; the tree becomes unsigned until the next release, and the release notes say so.
- **The evidence, not the summary.** In the description, put the command you ran and its real output. "Tests pass" is not evidence; the tail of `npm test` is. A diffstat that shows the right files changed proves nothing about behaviour.
- **No secrets and no customer data.** No private keys, tokens, passwords, real hostnames, or customer CBOM files, in the code, the tests, the fixtures or the pull request body. A synthetic sample is always enough.

## Tests are never weakened

This is the one rule with no exceptions.

You may not delete an assertion, loosen a tolerance, add a `skip` or an early `return` to hide a failure, change an expected count to match new behaviour without saying why, or replace a behavioural check with a check on a mock, in order to make a red test green. A pull request that does any of these is rejected, even if everything else in it is good.

If a test fails, one of two things is true, and you have to say which:

1. **The code is wrong.** Fix the code. This is the usual case.
2. **The test's expectation is wrong.** Then the test itself is the subject of the pull request: quote the standard or the source that shows the old expectation was wrong, show the new output, and let the maintainer decide. Do not bundle it with an unrelated fix.

The corpus counts in `tests/corpus/cbom/corpus.json` move only through `node scripts/corpus-cbom.js`, and the commit message has to say why the numbers moved. That script exists so a parser change that silently drops findings cannot pass as a tidy-up.

The same rule covers the integrity checks. `hash-assets.js --check`, `check-repro.js`, `scripts/proof.mjs verify` and the tests under `tests/` that compare a served tree with a signed set are the project's evidence that the site serves what it says it serves. Making one of them agree with a change by editing the expectation is not a fix; it is the defect.

## BLOCKED is not passed

Some checks depend on a signature this tree does not have yet. They do not fail and they do not pass. They report BLOCKED with the reason, in the shape the tests use:

```
BLOCKED on a signing action, not skipped by choice: the tree is not signed for this release yet
(manifest says v1.29.61, the signature covers ...)
```

Rules for contributors:

- **Paste the BLOCKED line as it printed.** Do not paraphrase it as "passes".
- **Never relabel a BLOCKED check as passed** in a pull request description, a commit message, a document, or a release note. A check that did not run has not passed, whatever the reason.
- **Do not try to make it green.** You cannot sign, and you should not want to: the key belongs to the maintainer and the release. A tree that is ahead of its signature is the normal state between a merge and a release.
- **Say what would unblock it.** Usually that is "the next signed release", and that is a complete answer.

## What not to send

- Reformats, renames, or dependency bumps with no behavioural reason.
- A patch produced by a tool that you did not run. If the code has not been executed, it is a suggestion, not a contribution; open an issue with the suggestion instead.
- New runtime dependencies. The project ships with none, on purpose, and a dependency needs a reason that survives review.
- Changes that make a claim stronger than the evidence. Every result row has to keep its Basis line, and no page may imply an audit, a certification or a compliance guarantee.
- Anything that needs a paid service, a paid domain or a card. The project has no budget, and a contribution that only works with one cannot be merged.

## Review, merge, and after

- One reviewer is usually enough for a small fix; changes to the analysis logic, the parsers, or anything a report shows get a second read when someone with the right background is available.
- Reviews are best effort. If a pull request sits unanswered for two weeks, comment on it; that is not rude here, it is the only queue.
- The maintainer may push to your branch to finish a small thing rather than describe it in a comment. If you would rather he did not, say so in the pull request.
- Merged code ships in the next signed release. Merging is not releasing: a merge changes the tree, and the tree is unsigned until the lead signs a release. The site says which of the two it is serving.
- Security problems do not go in a pull request or a public issue. Follow [SECURITY.md](SECURITY.md).

## Licence and provenance

Inbound is MIT, outbound is MIT. By signing off you agree your contribution is licensed under the MIT licence in [LICENSE](LICENSE), the same as the rest of the repository. Earlier releases were MIT as well; nothing here takes rights away from anyone who already had the code.

Third-party code stays under its own licence, listed where it lives (`vendor/`, `tests/fixtures/SOURCES.md`, `tests/corpus/cbom/corpus.json`). A new fixture needs its source URL, its commit or date, its licence, and a sentence saying what it proves. Fixtures whose licence cannot be redistributed from this repository cannot be merged; write a synthetic one and label it SYNTHETIC, as the existing nmap fixture does.

## المساهمة في تحصين (ملخص بالعربية)

- المشروع مفتوح برخصة MIT، وأي شخص يستطيع فتح مشكلة أو إرسال تعديل. اقرأ [GOVERNANCE.md](GOVERNANCE.md) أولًا: هو يوضح من يقرر ماذا، وأن المساهمة لا تمنح أسهمًا ولا ملكية ولا وعدًا براتب.
- ابدأ من مشكلة موسومة `good first issue`، واكتب تعليقًا أنك تعمل عليها قبل أن تبدأ.
- كل commit يحتاج توقيع DCO: استخدم `git commit -s` ليُضاف سطر `Signed-off-by`. لا يوجد CLA ولا تنازل عن حقوق النشر؛ تبقى حقوقك لك، ويأخذ المشروع رخصة MIT مثل أي شخص آخر.
- قبل الإرسال شغّل: `npm test` و`npm run build` و`npx eslint@9 .`. وأضف اختبارًا لكل تغيير في السلوك، وأرسل مخرجات الأوامر كما هي، لا وصفًا لها.
- لا تُضعف اختبارًا أبدًا: لا حذف تحقّق، ولا تخفيف حد، ولا `skip` لإخفاء فشل، ولا تعديل رقم متوقّع بلا سبب مكتوب. إن كان توقّع الاختبار نفسه خاطئًا، فاجعل تصحيحه هو موضوع التعديل، مع الدليل، وقرار المشرف.
- نتيجة **BLOCKED** ليست نجاحًا: بعض الفحوص تعتمد على توقيع لا تملكه الشجرة بعد، فتُبلّغ BLOCKED مع السبب. انقل السطر كما ظهر، ولا تعِد وسمه بأنه ناجح، ولا تحاول جعله أخضر بتعديل ملفات التوقيع.
- لا أسرار ولا بيانات عملاء: لا مفاتيح خاصة ولا كلمات مرور ولا رموز ولا أسماء خوادم حقيقية، في الكود أو الاختبارات أو وصف التعديل. عيّنة مُصنَّعة تكفي دائمًا.
- لا تُرسل ملفات مولّدة، ولا تلمس `proof/` أو `SHA256SUMS.txt` أو الوسوم؛ الإصدار والتوقيع عمل المشرف وحده.
- ثغرات الأمان تُبلَّغ سرًّا عبر [SECURITY.md](SECURITY.md)، لا في مشكلة عامة.
