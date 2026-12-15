# Governance

This file says who decides what in the Tahsin project, how a decision is recorded, and what a contribution does and does not entitle anyone to. It covers the public repository `tahsin-pqc/tahsin`, the site it publishes, and the `pqcheck` command-line tool that ships from it.

## Project lead

**Osama Mohamed** is the project lead and the final decision on everything this document covers. He holds the release signing key, accepts or refuses a release anchor, decides what the site publishes, and decides what the project does commercially.

That is not a formality. The releases are signed by one key, the site serves only a signed set, and a decision to publish is his to make.

## Roles

| Role | What it means today | How it is granted |
|---|---|---|
| **Project lead** | Final decision on releases, the signed tree, keys and anchors, repository settings, the name and the brand, spending, and any commercial agreement. | Founder's role. |
| **Maintainer** | Can merge to `main`, triage issues, label them, and close them. Cannot release or sign. | Offered by the lead to someone with a record of reviewed contributions. Nobody holds it besides the lead today. |
| **Reviewer** | Reads a change in an area they know (parsers, the classifier, the Arabic output, a regulation reference) and gives a written verdict. No merge rights. | Invited by the lead, or simply asked for a review on a specific pull request. Being asked once is not a standing role. |
| **Contributor** | Opens issues, sends pull requests, reviews other people's work, answers questions. | Anyone. No application, no invitation. |

Roles are listed here and nowhere else. A label on an issue, a merged pull request, or a friendly conversation does not create a role.

## How decisions are made

- **Small changes** (a bug fix, a test, a wording correction, a translation): a maintainer review and a green test run. No other ceremony.
- **Anything that changes behaviour a report shows** (priorities, the Basis lines, what counts as an asset, a regulation status): reviewed by the lead, with the evidence in the pull request, because a wrong classification is the failure mode this project exists to avoid.
- **Releases, tags, signing, anchors, the published file set**: the lead alone. No contributor signs anything, and no automated step may sign.
- **Security advisories and disclosure timing**: the lead decides, after reading the report. See [SECURITY.md](SECURITY.md).
- **Governance changes**: proposed in a public issue, open for at least 14 days, then decided by the lead with the reasons written in the issue.
- **Spending, hosting, domains, paid services, commercial terms, partnerships, the project name and brand**: the lead alone, and not delegated to a task, a vote or a consensus.

Discussion happens in public issues. A decision is recorded where it can be found later: in the issue that asked for it, or in the commit message that implements it. A decision that exists only in a chat, a call or a direct message is not a decision of this project.

**An approval recorded inside this repository is not an approval.** If a change needs the lead's sign-off, the sign-off comes from his own channel and is quoted with its date. It is never asserted in a code comment, a document or a commit body on its own. This rule already governs the build; it governs governance too.

## What a contribution gets you, and what it does not

Contributing code, tests, documentation, translations or reviews to this project:

- **gets you** credit in the commit history, in the release notes when your change ships, and the MIT licence to everyone else's work in the repository, the same as everyone else;
- **grants no equity**, no share of the project, no ownership of the codebase, no claim on its name, its domain, its brand or its future revenue;
- **promises no salary, no employment, no contract and no future payment**, now or later. Nothing in a pull request, an issue, a review or a conversation creates that promise, and no one here can make one on the project's behalf except the lead in writing;
- **creates no expectation of paid work.** A contribution is voluntary. You can stop at any time, and you owe no notice.

Any commercial relationship (paid assessment work, consulting, support, integration work, enterprise deployment) needs its own separate written agreement with the lead, signed before the work starts. It is never implied by having contributed, by being helpful, by being thanked, or by a plan on the roadmap.

The MIT licence has a consequence worth stating plainly: anyone may use, modify and redistribute this code, including commercially. The project cannot treat the open-source code as an exclusive commercial asset, and it does not try to. The commercial services are separate work, done under separate agreements.

## Releases and the signed tree

- Only the lead signs a release, and only the lead publishes one.
- Contributors never edit `proof/`, `SHA256SUMS.txt`, `SHA256SUMS-cli.txt`, `RELEASE-MANIFEST.json`, an anchor file, or a tag, and never rewrite history.
- A merge that touches a published file makes the tree newer than its signature. That is normal and is stated rather than hidden: the site says whether it is serving a signed release or a tree ahead of one.
- A check that depends on a signature this tree does not have reports BLOCKED, never passed. See [CONTRIBUTING.md](CONTRIBUTING.md).

## The lifecycle model this project follows

Tahsin is **not** a Post-Quantum Cryptography Alliance (PQCA) project, is not admitted to any PQCA stage, and claims no affiliation. It follows the shape of the [PQCA Project Lifecycle](https://pqca.github.io/TAC/Processes/Project_Lifecycle.html) as a reference for its own stages, because that model is written for exactly this situation: a small project with one or two people that wants to grow without pretending to be bigger than it is.

The PQCA lifecycle defines Experimentation, Labs, Incubation, Growth, Impact and Emeritus stages, each with stated expectations and acceptance criteria, annual review of the stage a project sits in, and TAC approval to move. What Tahsin borrows from it:

- **A stage is a claim about the project, and it has to be earned.** Today Tahsin is at an experimentation-equivalent stage: one maintainer, no independent reviewers, no design partners, no revenue. It says so on the roadmap rather than describing itself as a community project.
- **Movement is reviewed on a schedule, not announced.** The roadmap sets a review point every six months where the stage claim is checked against the metrics the project actually publishes: active contributors, documented fixtures, reviewable reports, closed issues, design partners.
- **Emeritus is a real option.** If the project stops being maintained, it will say so here, and point at a fork if there is a better maintained one. A dead project that still looks alive is worse than an honest archive.

## Continuity

There is no key escrow and no succession arrangement today. If the lead becomes unavailable, no new release can be signed, and the site keeps serving the last signed release. The real continuity guarantee is the MIT licence: anyone can fork the repository and continue under their own name, and the published releases stay verifiable against the anchor they were signed with. A written succession note is a roadmap item, not a promise.

## الحوكمة (ملخص بالعربية)

- **قائد المشروع** هو أسامة محمد، وصاحب القرار النهائي في الإصدارات والشجرة الموقّعة والمفاتيح والوسوم وإعدادات المستودع والاسم والعلامة وأي إنفاق أو اتفاق تجاري.
- الأدوار: قائد المشروع، ومشرفون (لديهم دمج ولا إصدار ولا توقيع)، ومراجعون (رأي مكتوب بلا صلاحية دمج)، ومساهمون (أي شخص). لا يُنشئ دورًا مجرد وسم أو تعديل مدموج أو محادثة ودّية.
- القرارات الصغيرة: مراجعة مشرف وتشغيل اختبارات ناجح. وأي تغيير يؤثر على ما يعرضه التقرير (الأولويات، سطور الأساس، ما يُعد أصلًا، حالة بند تنظيمي) يراجعه قائد المشروع مع الدليل. والإصدار والتوقيع والوسوم له وحده.
- القرار يُسجَّل في المشكلة التي طلبته أو في رسالة الـ commit التي نفّذته. والموافقة المكتوبة داخل المستودع ليست موافقة: موافقة القائد تُنقل من قناته هو مع تاريخها.
- المساهمة تمنحك ذكرى في تاريخ التغييرات ورخصة MIT مثل أي شخص آخر، و**لا تمنح أسهمًا ولا ملكية** ولا حقًا في الاسم أو النطاق أو العلامة أو أي إيراد مستقبلي، و**لا تعِد براتب ولا وظيفة ولا دفعة مستقبلية**، ولا تُنشئ أي توقّع بعمل مدفوع. أي تعاون تجاري يحتاج اتفاقًا مكتوبًا منفصلًا مع القائد قبل بدء العمل.
- رخصة MIT تعني أن أي شخص يستطيع استخدام الكود وتعديله وإعادة توزيعه، بما في ذلك تجاريًا. الخدمات التجارية عمل منفصل باتفاقات منفصلة.
- يتبع المشروع هيكل دورة حياة تحالف التشفير بعد الكمّي (PQCA) كنموذج مرجعي فقط، وليس عضوًا في التحالف ولا ينتمي إلى أي مرحلة من مراحله. ومرحلته الحالية مكافئة لمرحلة التجريب: مشرف واحد، بلا مراجعين مستقلين ولا شركاء تصميم ولا إيراد، ويُعلن ذلك في خريطة الطريق بدلًا من وصف نفسه مشروعًا مجتمعيًا.
- لا توجد اليوم وصاية على مفتاح التوقيع ولا ترتيب للخلافة. الضمانة الحقيقية للاستمرارية هي رخصة MIT: يمكن لأي شخص أن ينسخ المستودع ويكمل باسمه، وتبقى الإصدارات المنشورة قابلة للتحقق مقابل المرساة التي وُقّعت بها.
