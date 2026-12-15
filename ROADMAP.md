# Roadmap

Six months, from December 2026 to June 2027. The order is deliberate: each phase produces the evidence the next one needs, and nothing here assumes money the project does not have.

These are goals, not promises. Dates slip, and a phase that cannot be finished honestly will be reported as unfinished rather than declared done.

## Where the project starts

- A signed release, v1.29.61, with a published manifest, an ML-DSA-65 signature, a chained hash log and an offline verifier a reader can run without this repository.
- A site of 49 pages in Arabic and English, serving only the signed set.
- A test suite that runs on Node alone, plus a WebAssembly parity check that needs a Zig toolchain.
- OpenSSF Best Practices at Passing (project 17361) and Scorecard checks running in CI.
- One maintainer, no independent reviewers, no design partners, no revenue, and no customer files: the dashboard shows sample data and says so.

The gap that matters is not features. It is evidence that the analysis is right, and people outside the project who have checked it.

## Phase 1: the repository is fit for contributors (weeks 1-2)

**Goal:** someone who has never seen this project can make a correct contribution without asking a question first.

- `CONTRIBUTING.md` with the DCO sign-off, the pull request expectations, the rule that tests are never weakened, and the BLOCKED rule for signing-dependent checks.
- `GOVERNANCE.md` with the roles, the decision process, and what a contribution does and does not get you.
- `ROADMAP.md`, this file.
- `README.md` restated around the four capabilities, with what each one does and does not do today.
- `SECURITY.md`, `CODE_OF_CONDUCT.md`, `DCO`, and a pull request template.
- Five scoped issues a first-time contributor can finish, listed in [community/first-issues](community/first-issues/README.md).
- One scoped review task offered to a security and GRC professional who asked about the project: [community/grc-review-task.md](community/grc-review-task.md).

**Done when:** the files are merged, the five issues are open and labelled, and one person outside the project has claimed one of them.

## Phase 2: prove the analysis (weeks 3-6)

**Goal:** show, with named cases, where the tool is right and where it is wrong.

- A documented fixture for every input format the tool claims to read. `docs/readiness-limits.md` lists the formats nobody has tested yet, starting with sslscan output and the Open Quantum Safe samples.
- An external review of the risk-scoring logic against five documented cryptographic test cases, published in this repository with every inaccurate classification named and sourced.
- Fixes for what that review finds, each with a regression test.
- A published accuracy note: what was compared, against which sources, and what remains unverified.

**Measured by:** 10 documented scanner or CBOM fixtures, 5 reviewable reports, 15 closed issues.

**Not done until it is written down:** no accuracy claim may be made on the site before the note behind it exists.

## Phase 3: design partners (weeks 7-12)

**Goal:** find out whether anyone outside the project wants this, before building anything bigger.

- 10 interviews with people who own this problem: security consultants, MSSPs, GRC teams, fintech infrastructure teams.
- 3 scoped trials on test or sanitized data, free, with the limits of the output stated up front.
- Each trial written up as feedback in this repository, including the parts that did not work.

**Measured by:** 3 trials, 10 interviews, and notes a stranger could read.

**Explicitly not:** a compliance certificate, an attestation, or anything a partner could show a regulator as proof of conformity. A trial is a test of the tool, not an audit of the partner.

## Phase 4: the first paid work (weeks 13-20)

**Goal:** one customer willing to pay for an assessment, which is the only real evidence of demand.

- A scoped assessment package: what is examined, what is delivered, what is explicitly out of scope, what it costs.
- A professional report template built on the existing output, not a new product.
- Price set after the interviews, not before.
- One paid engagement, or a written reason why none of the ten interviews converted.

**Measured by:** 1 customer ready to pay. Revenue, if any, is the lead's decision and does not change the licence or the community's access to the code.

## Phase 5: a project with more than one person (weeks 21-26)

**Goal:** the project survives a week without its lead.

- 3 active contributors, measured by merged work over the quarter, not by sign-ups.
- Documentation and translations that a contributor can maintain without the lead rewriting them.
- Issue triage on a stated rhythm, and a first maintainer if someone has earned it through reviewed work.
- A written succession note for the signing key and the repository.

**Measured by:** 3 active contributors and a second person who can review a parser change competently.

## What is not on this roadmap

- **A hosted service.** No server, no uploads, no accounts. The browser-only design is a security property, not a limitation to grow out of.
- **Anything that needs a paid service, a paid domain or a card.** The project has no budget.
- **An enterprise tier.** Team management, SSO, SIEM and GRC integrations are real needs and are not being built before someone pays for them.
- **Employees.** Hiring follows revenue, not the other way round.
- **A compliance claim.** Nothing in any phase lets the project say it guarantees NIST, ISO or any regulator's requirement is met.
- **Vanity metrics.** Stars, visits and follower counts are not on this list, and are not how progress is reported.

## How progress is reported

A short note in this repository at the end of each phase: what shipped, what slipped, which metric moved, and what is next. Issues are the working record; the note is the summary.

## خريطة الطريق (ملخص بالعربية)

ستة أشهر، من ديسمبر 2026 إلى يونيو 2027، والترتيب مقصود: كل مرحلة تُنتج الدليل الذي تحتاجه المرحلة التالية، ولا شيء هنا يفترض مالًا لا يملكه المشروع.

1. **أسابيع 1-2: مستودع صالح للمساهمة.** ملفات CONTRIBUTING وGOVERNANCE وROADMAP وREADME وSECURITY وCODE_OF_CONDUCT وDCO وقالب تعديل، وخمس مشكلات محددة النطاق لمبتدئ، ومهمة مراجعة واحدة لخبير أمن وحوكمة. تُعد المرحلة منجزة عندما يتبنّى شخص من خارج المشروع إحدى المشكلات.
2. **أسابيع 3-6: إثبات دقة التحليل.** عيّنة موثّقة لكل صيغة إدخال يدّعي المشروع قراءتها، ومراجعة خارجية لمنطق تقييم المخاطر على خمس حالات موثّقة، ونشر ملاحظة دقة تسمّي ما لم يُتحقَّق منه. لا ادعاء دقة على الموقع قبل وجود هذه الملاحظة.
3. **أسابيع 7-12: شركاء تصميم.** عشر مقابلات، وثلاث تجارب مجانية على بيانات اختبارية أو منزوعة الحساسية، وملاحظات مكتوبة يستطيع غريب قراءتها. وليس ضمنها أي شهادة امتثال أو إثبات مطابقة.
4. **أسابيع 13-20: أول عمل مدفوع.** باقة تقييم محددة النطاق، وقالب تقرير مهني، وسعر يُحدد بعد المقابلات، وعميل واحد مستعد للدفع أو سبب مكتوب لعدم تحوّل أي مقابلة.
5. **أسابيع 21-26: مشروع بأكثر من شخص.** ثلاثة مساهمين نشطين بالعمل المدموج، وتوثيق يمكن لمساهم صيانته، وإيقاع معلن لفرز المشكلات، وأول مشرف إن استحق أحد ذلك، وملاحظة خلافة مكتوبة لمفتاح التوقيع.

**ليس على الخريطة:** خدمة مستضافة، أو حسابات، أو رفع ملفات؛ ولا أي شيء يحتاج خدمة مدفوعة أو نطاقًا مدفوعًا أو بطاقة؛ ولا باقة مؤسسية قبل أن يدفع أحد مقابلها؛ ولا توظيف قبل الإيراد؛ ولا أي ادعاء امتثال؛ ولا مقاييس شهرة مثل النجوم والزيارات.
