# Tahsin | تحصين

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/17361/badge)](https://www.bestpractices.dev/projects/17361)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/tahsin-pqc/tahsin/badge)](https://securityscorecards.dev/viewer/?uri=github.com/tahsin-pqc/tahsin)
[![CodeQL](https://github.com/tahsin-pqc/tahsin/actions/workflows/codeql.yml/badge.svg)](https://github.com/tahsin-pqc/tahsin/actions/workflows/codeql.yml)
[![tests](https://github.com/tahsin-pqc/tahsin/actions/workflows/test.yml/badge.svg)](https://github.com/tahsin-pqc/tahsin/actions/workflows/test.yml)
[![MIT licence](https://img.shields.io/github/license/tahsin-pqc/tahsin)](LICENSE)

Cryptographic risk and migration intelligence for post-quantum readiness. Free, MIT, and it runs in your browser with no server: you bring the cryptography records you already have, and Tahsin says what they show, what they do not show, and what to change first.

Live: https://tahsin-pqc.github.io/tahsin/

Tahsin is not a scanner and not an audit. You run the scanner, or export a CBOM; Tahsin reads the result, names what it could not read, scores the exposure it can evidence, and turns that into an order of work and a draft migration plan. Every result row carries the reason it exists. Nothing you load is uploaded anywhere.

## Version

Version: the one in package.json, which `cli/VERSION` is generated from; the site footer prints it, so a reader can always tell which build they are looking at. That number is the tree's, and it is not the same as the last signed release, which `proof/manifest.json` names: the signature covers the published file set of that release, and a tree ahead of it is unsigned rather than implied to be signed. `npm run verify` fails if the two are confused.

## Four capabilities, and what each one does today

| Capability | What it does today | What it does not do |
|---|---|---|
| **Cryptographic visibility** | Reads CycloneDX CBOM 1.6 and 1.7, the IBM CBOM 1.0 dialect, openssl and testssl text, `nmap -oX` XML, X.509 certificates in PEM, nginx, Apache, OpenSSL, HAProxy and Postfix TLS configuration, `sshd_config` and public keys, JWT headers and JWKS, and plain algorithm lists. Reports the material it could not interpret instead of dropping it. | It does not discover assets on a network by itself. A name match inside a file is a lead, not proof that the algorithm is in use. |
| **Evidence-based risk assessment** | P0 to P3 priorities plus review items. Every row prints a Basis line naming the standard or source it rests on. The usage role (signature or key exchange) is taken from the CBOM where present, and labelled as guessed from the name where it is not. Each regulation item carries its own status: read from the official text, partial, or unverified. | It does not invent a confidence number, and it does not call a priority a finding of non-compliance. |
| **Migration intelligence** | A draft migration plan ordered by priority, a blast-radius graph built only from edges present in your own scan data, a rehearsal that runs six checks (algorithm support, trust chain, connected parties, affected services, rollback, performance) against your numbers with a hash-chained log, and ready-made nginx, Apache and OpenSSL settings. | The rehearsal simulates on your data; it does not test live services. The plan is a draft for a person to approve, not an approved change. |
| **Continuous readiness** | Compares two exported JSON reports and lists what was added, resolved or changed; keeps aggregate scan history in the browser's local storage; draws a readiness map and a badge. | There is no server, no monitoring and no alerting. Continuous here means you compare reports over time, not that something watches your estate. |

## What it is not

- Not an audit and not a compliance certificate. Nothing here certifies that NIST, ISO, FIPS or any regulator's requirement is met.
- Not a scanner: it reads what a scanner wrote.
- Not unique. IBM Quantum Safe, SandboxAQ, Open Quantum Safe and others work in this space. What this project claims is narrower: Arabic-first output, a verification status on every regulation item, and a release chain a reader can check offline.

## تحصين: أربع قدرات، وما تفعله كل واحدة اليوم

تحصين أداة مجانية برخصة MIT تعمل بالكامل داخل المتصفح، بلا خادم. أنت تُشغّل الماسح أو تُصدّر ملف CBOM، وتحصين يقرأ الناتج، ويسمّي ما لم يستطع قراءته، ويقدّر التعرّض الذي يملك عليه دليلًا، ويحوّله إلى ترتيب عمل وخطة ترحيل أولية. كل صف في التقرير يحمل سبب وجوده، ولا يُرفع أي ملف إلى أي مكان.

| القدرة | ما تفعله اليوم | ما لا تفعله |
|---|---|---|
| **رؤية تشفيرية** | تقرأ CycloneDX CBOM إصدار 1.6 و1.7، وصيغة IBM CBOM 1.0، ومخرجات openssl وtestssl النصية، و`nmap -oX`، وشهادات X.509 بصيغة PEM، وإعدادات TLS في nginx وApache وOpenSSL وHAProxy وPostfix، و`sshd_config` والمفاتيح العامة، وترويسة JWT وJWKS، وقوائم أسماء الخوارزميات. وتذكر ما لم تفهمه بدلًا من إسقاطه. | لا تكتشف الأصول على الشبكة بنفسها. ومطابقة الاسم داخل ملف احتمال لا دليل على أن الخوارزمية مستخدمة فعلًا. |
| **تقييم مخاطر قائم على الدليل** | أولويات من P0 إلى P3 مع عناصر للمراجعة، ولكل صف سطر «الأساس» يسمّي المعيار أو المصدر الذي يستند إليه. ويُؤخذ دور الاستخدام (توقيع أو تبادل مفاتيح) من ملف CBOM إن وُجد، ويُوسم بأنه مُستنتج من الاسم إن لم يوجد. ولكل بند تنظيمي حالته: مقروء من النص الرسمي، أو جزئي، أو غير متحقَّق. | لا تخترع رقم ثقة، ولا تصف الأولوية بأنها إثبات عدم امتثال. |
| **ذكاء الترحيل** | خطة ترحيل أولية مرتبة بالأولوية، وخريطة أثر مبنية على العلاقات الموجودة في بيانات فحصك وحدها، وبروفة ترحيل تنفّذ ستة فحوص (دعم الخوارزمية، سلسلة الثقة، الأطراف المتصلة، الخدمات المتأثرة، التراجع، الأداء) على أرقامك مع سجل مربوط بالتجزئة، وإعدادات جاهزة لـ nginx وApache وOpenSSL. | البروفة محاكاة على بياناتك ولا تختبر خدمات حقيقية. والخطة مسودة يعتمدها إنسان، وليست تغييرًا معتمدًا. |
| **جاهزية مستمرة** | تقارن تقريرين مُصدَّرين بصيغة JSON وتُظهر ما أُضيف وما عولج وما تغيّر، وتحتفظ بتاريخ فحوصات مجمّع في تخزين المتصفح المحلي، وترسم خريطة جاهزية وشارة. | لا خادم ولا مراقبة ولا تنبيهات. «المستمرة» هنا تعني مقارنة التقارير بمرور الوقت، لا أن شيئًا يراقب شبكتك. |

ما ليست هذه الأداة: ليست تدقيقًا ولا شهادة امتثال، ولا تُثبت استيفاء أي متطلب لـ NIST أو ISO أو FIPS أو أي جهة تنظيمية. وليست ماسحًا، بل تقرأ ما كتبه الماسح. وليست فريدة: هناك IBM Quantum Safe وSandboxAQ وOpen Quantum Safe وغيرها، والفرق الذي تدّعيه هذه الأداة أضيق: واجهة عربية أولًا، وحالة تحقّق لكل بند تنظيمي، وسلسلة إصدار يمكن للقارئ فحصها دون اتصال.

Contributing, governance and the plan are in [CONTRIBUTING.md](CONTRIBUTING.md), [GOVERNANCE.md](GOVERNANCE.md) and [ROADMAP.md](ROADMAP.md). المساهمة والحوكمة والخطة في الملفات الثلاثة نفسها.

## Documentation

| What you want to do | Read |
|---|---|
| Install `pqcheck` and make a first signed report | [docs/INSTALL.md](docs/INSTALL.md) |
| Look up any command or flag | [docs/CLI.md](docs/CLI.md) — generated from `cli/main.js` |
| Check a release or a report | [docs/VERIFY.md](docs/VERIFY.md) |
| Get past an error message | [docs/TROUBLESHOOTING.md](docs/TROUBLESHOOTING.md) |

`docs/CLI.md` is generated: `npm run docs:cli` rewrites it and `npm run verify` fails when it and
`cli/main.js` disagree, so the reference cannot drift from the binary.

## Verify a release, and what the signature covers

The published files carry an ML-DSA-65 signature in `proof/`. There are two ways to check it:

- **In a browser:** open `verify.html` on the site. It recomputes the manifest root, checks the
  signature over `proof/message.txt`, walks the log chain, and hashes any file you hand it.
- **Offline, with no network and no packages:** `verify-offline/tahsin-verify.mjs` does the same
  checks plus the dependency pin and the anchor's acceptance rules:

```
node verify-offline/tahsin-verify.mjs --tree <unpacked release> --anchor <anchor>
node verify-offline/tahsin-verify.mjs --tree . --anchor verify-offline/anchor-example.txt --allow-extra   # a source checkout
```

`VERDICT GREEN` with exit 0 means every check passed; `VERDICT UNTRUSTED` with exit 2 means the
anchor itself is unusable; `VERDICT REFUSED` with exit 3 means the release does not match the anchor
and the signature, and the `FAIL` lines say which. An anchor records what you already expect (the
key, the verifier set, the log position); `verify-offline/anchor-example.txt` is one, and
`--make-anchor` writes your own. `docs/VERIFY.md` is the full explanation, including the expected
refusal on a checkout that is newer than the signature.

**What is signed:** the published file set of the release named in `proof/manifest.json` — its
manifest root, each listed file's SHA-256, and the log head. **What is not signed:** this tree when
it is newer than that release (a change between a change and its release is unsigned, and the site
says so rather than implying otherwise); the executables, the binaries and the `.deb` (not
code-signed); the release tag; and a `pqcheck` report, which is signed by the key generated on the
operator's own machine, not by this repository.

The verifier does not attest itself: a copy you edit prints GREEN for itself. Its dependencies are
pinned in `verify-offline/DEPS.tsv`, and the `/verify` page publishes the verifier's own SHA-256, so
compare the copy you are about to run with that table before you trust its verdict.

## What it is not
- Not a platform, an audit, or compliance advice. It does not discover assets itself; it reads the output of scanners you already run.
- Not unique. Established tools exist in this space (for example IBM Quantum Safe, SandboxAQ, Open Quantum Safe). What this offers is an Arabic-first interface and regulation references with a verification status per item.

## Inputs
CycloneDX CBOM JSON (1.6 and 1.7, plus the IBM CBOM 1.0 dialect that the open-source cryptobom-forge generator from Santander Security Research writes; other versions give a warning), openssl / testssl / sslscan text output, nmap -oX XML (nmap runs on your machine; the site only reads the XML), X.509 certificates in PEM form (.pem/.crt/.cer, DER parsed locally, expiry warnings), TLS server config files (nginx, Apache, OpenSSL; cipher expressions are not expanded and a notice says so), SSH config and public keys (sshd_config, authorized_keys, known_hosts; keys aggregated by type and size only, no key material kept), JWT tokens and JWKS files (only the header algorithm is read; the token and key material are discarded), or a plain list of algorithm names. Line-oriented files stream with no size limit; JSON/XML up to 32 MB; pasted text up to 2 MB; 20,000 items per source. Files that look like they contain private keys or passwords are refused.

## Method
- Algorithm database with classes: classical, quantum-vulnerable, PQC, hybrid, deprecated, broken, unknown.
- Usage role (signature vs key exchange) is taken from CBOM fields when present and labelled as guessed from the name otherwise.
- Progress toward PQC = (PQC + 0.5 x hybrid) / (vulnerable + broken + PQC + hybrid). AES-256, SHA-256 and the TLS 1.3 version are not counted as quantum-ready.
- Mosca inequality X + Y > Z with three editable scenarios for Z. These are assumptions, not forecasts.
- Priorities P0 (broken today) to P3, plus review items. Effort uses editable placeholder numbers.

## Regulation items
Each item shows body, document, dates, clause, last-checked date, sources and what is unverified. Marked verified from official text I read: SAMA circular 482021280, Kuwait CORF clauses 7.1.4.1-7.1.4.4, and Egypt EG-FinCSF v2.0 clauses 1.6.5.d, 4.2.5.i and 4.2.6.f (full 262-page PDF searched on 2026-12-01). Partial: NCA (NCS-1:2020 read; NCS-2:2025 read but it looks like a consultation draft, in-force status unknown), UAE (official page only, the policy PDF was unreachable), Bahrain (official texts read, no quantum obligation found; a newer CBB rulebook entry could not be read), NIST. Unverified: Qatar and Oman. Last checked 2026-11-30.

## Quantum pages
- `quantum.html` has a Shor's algorithm demo. It is a small classical simulation for teaching, not a quantum computer and not a threat estimate.
- It also shows one recorded Bell-circuit run on a real chip (Quantum Inspire Tuna-17, job 1775008, 8192 shots: 00 0.483, 01 0.017, 10 0.028, 11 0.472). It is a single recorded result, not a live call. The site cannot call quantum APIs from the browser.
- `examples/` has local Python scripts to run the same kind of Bell circuit yourself (`ibm_quantum_bell.py`, `quantum_inspire_bell.py`). You need your own free accounts and tokens; never commit tokens.

## Known limits
- NCS-2:2025 (Saudi NCA) looks like a consultation draft; whether it is in force is unknown. Qatar and Oman references are unverified.
- Tested only on the included samples, real openssl and testssl.sh output, CBOM fixtures from public repositories, and synthetic cases.
- A WebAssembly build of the classifier exists in CI, but the page does not use it.
- Effort figures and Mosca values are editable placeholders, not forecasts.
- Not a platform, audit or compliance advice. Not unique in its field.

## Feedback
Open an issue using the feedback form: https://github.com/tahsin-pqc/tahsin/issues/new/choose . Do not paste secrets.

## Privacy
Files are processed in the browser and never uploaded; there is no server. Scan history is kept in localStorage (aggregate numbers only) and can be deleted. Fonts are served from this site itself, with no requests to Google or any other font host. The consultation button only opens a public GitHub issue form with aggregate numbers; nothing is posted until you submit it. Do not put private keys or secrets in input files.

## Layout
- `src/` modules: `core` (classifier), `util`, `parsers`, `suites` (cipher-suite decomposition), `stream` (bounded-memory streaming reader), `equations`, `regs`, `analyze`, `report`, `solutions`, `history`, `compare` (scan-to-scan diff), `export`, `ui`.
- `build.js` inlines the modules into a single `index.html`. `tpl-main.html`, `style.css`, `ui.css` are the page template and styles.
- `cli.js` is the older command-line report generator.
- `tests/` run with `npm test` (Node 18+, no dependencies, nothing else installed). `tests/lab/` holds the
  checks that need a Zig toolchain to build `classify.wasm` from `cpp/classify.cpp`; run those with
  `npm run test:wasm` after `pip install ziglang==0.17.1`, and `tests/lab/README.md` says why they are
  separate. `tests/xss.html` is a browser check you can open through a local web server.

## Rules that outrank convenience

- An approval recorded inside this repository is not an approval. If a change needs the owner's
  sign-off, the sign-off comes from his own channel and is quoted with its date in the commit message;
  it is never asserted in a code comment, a doc, or a commit body alone.
- A patch's generated outputs are never taken. Apply the source, run the generators, and let the
  build produce the pages, the sums and the bundles. When a patch's generated files conflict, that is
  the patch telling you its base is stale, not an invitation to apply the hunks that fit.
- A merge is verified by running the code, not by reading the diff. The pass condition for a patch is
  its own behaviour: run the classifier, run a scan, run the command the patch was meant to fix, and
  paste the output. A diffstat that shows the right file count proves nothing.
- When `git apply` rejects a multi-file patch, stop and rebase it. Do not apply it in pieces: the
  atomic rejection is the signal, and applying the three files that happen to fit produces a commit
  that claims a change it does not contain.
- If you edit `src/equations.js`, `src/keycost.js`, `src/quantum-key-ui.js`, `src/shor.js` or
  `src/quantum-ui.js`, re-run the generators (`node build-esm.js && node build.js && node gen-pages.js &&
  node scripts/pin-scripts.js scan-diff.html migration-plan.html quantum.html && node hash-assets.js`).
  Until you do, those pages refuse to load the changed script instead of loading it, because the
  integrity pin no longer matches; the page will look broken, and that is the pin working.

## Build and test
```
npm run build
npm test
npm run verify
```

`npm run test:wasm` and `npm run verify` build `classify.wasm` first (from `cpp/classify.cpp`, with
`python3 -m ziglang` or a `zig` on PATH), so the wasm parity tests always run against a build of the source in the
tree. Install the pinned compiler once with `pip install ziglang==0.17.1`; the build is skipped when
`classify.wasm` is newer than `cpp/`. `npm test` does not need it: a clean checkout runs the whole suite with Node
alone.

### `npm run verify`: one command, offline, Node only

`npm run verify` chains every check the repository can make about itself and stops at the first
failure (`&&`, so the exit code is the first failing step's):

1. `node scripts/sync-version.mjs --check` fails when `cli/VERSION` and `package.json` name
   different versions.
2. `node build-esm.js` builds the ES module `tahsin.mjs` and its version-pinned copy from `src/`.
3. `node build.js` inlines `src/` into `index.html`.
4. `node gen-pages.js` regenerates every page from its source in this repository.
5. `node attestation-build.js` rebuilds the attestation page.
6. `node scripts/gen-cli-doc.mjs --check` fails when `docs/CLI.md` does not match `cli/main.js`.
7. `node scripts/check-i18n.js` fails when a page carries bilingual text outside the language layer.
8. `node hash-assets.js --check` fails if `SHA256SUMS.txt` does not match the published files on disk.
9. `node check-repro.js` regenerates the pages in a temporary copy and fails if a page that would
   ship differs from the one on disk, if the fonts are not pinned, or if a published hash does not verify.
10. `npm run test:wasm` rebuilds `classify.wasm` from `cpp/classify.cpp` and runs the parity checks in
    `tests/lab/`; `node scripts/build-wasm.mjs` does the rebuild alone.
11. `node scripts/make-examples.mjs` re-derives the worked examples on `/verify` and fails if any of
    them no longer matches the openssl and sha256sum recipe printed beside it.
12. `node scripts/proof.mjs verify` checks the release signature, the manifest root, the key id, the
    log chain and the SHA-256 of every published file.
13. `node --test tests/*.test.js` runs the test suite.

It needs no network, no credentials, no browser and no dependency outside this repository: Node and
the checked-out tree are enough. It is safe to run in CI or on a laptop with the network off.

**A green run means** the committed tree is internally consistent: the generators reproduce the
pages, the published hash list matches the files, the examples still match their recipes, and the
proof files match the files on disk.

**A green run does not mean** the site you are looking at is the tree you verified, that the analysis
is correct, or that the release was signed by a person. It does not re-sign anything (that needs the
release key), it does not run the pages in a browser, and it does not run the Python tests
(`npm run test:py`). Before a release re-signs, step 12 fails by design when a published file has
changed: that failure is the signal to re-sign, not a bug to patch around.

**Where the chain stands.** On the signed commit of a release the signature covers the tree and the
four checks below pass together. The counts they print move with every release, so this paragraph
gives the shape and not the numbers: `node scripts/proof.mjs verify` reports the files it verified
against the manifest, the log chain and how many entries it links, and the signature over the head it
extends; `hash-assets.js --check` matches `SHA256SUMS.txt` to every published file; `check-i18n`
reports the pages keyed and the keys in use; and `node --test tests/*.test.js` runs the suite and
prints its own totals. Run them for the numbers on the commit you have: a count written here was
stale in the release it shipped in, which is the defect this paragraph used to have. Any commit that
touches a published file moves the tree
ahead of the signature: step 12 then fails on one line naming the files that no longer match the
manifest the signature covers, and that failure is the signal to re-sign, not a bug to patch around.
The BLOCKED label is the one the tests use for a check that depends on a signature this tree does not
have yet.

**Node versions actually tested:** Node v22.23.5 on Linux, the version this was written and run on.
`package.json` declares `>=18`, but steps 3 to 8 have not been run on Node 18 or 20, so treat those
as untested until someone runs `npm run verify` on them.

## Real-file tests
`node tests/realfiles.js DIR` runs the parsers over real files. Fixtures in tests/fixtures come from CycloneDX/specification and PQCA/cbomkit (both Apache-2.0), plus real openssl s_client and testssl.sh output; see tests/fixtures/SOURCES.md. sslscan and Open Quantum Safe samples are not covered.

## Priority rules (v1.0.1)
- P0 (broken or deprecated today): MD5, DES, RC4, SSL/TLS 1.0-1.1, RSA below 2048 bits, and SHA-1 or 3DES/Blowfish when used in a signature, certificate, TLS suite or protocol.
- P1: SHA-1 or 3DES/Blowfish where the usage is unknown. The report says the context is unknown; it becomes P0 if the asset protects a signature or a TLS connection.
- P3: HMAC-SHA1 (not collision-dependent; move to HMAC-SHA-256 when convenient).
- Quantum-vulnerable assets (RSA, ECC, DH) use data lifetime, sensitivity, impact and role (key exchange vs signature) with the Mosca assumptions you can edit.
- Every result row shows a "Basis" line with the standard or source it relies on. A PQC name match does not mean the asset was migrated correctly.
- The report counts findings (occurrences) and unique asset/source rows separately, and lists CBOM key material it could not interpret.

## Planned, not built
- Full JSON-schema validation of CycloneDX documents (the parser is defensive and checks structure, but does not validate against the official schema).
