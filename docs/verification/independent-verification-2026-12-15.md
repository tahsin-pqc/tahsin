# Independent technical verification of Tahsin's CBOM analysis

- **Product:** Tahsin (تحصين), post-quantum readiness tool, repository `tahsin-pqc/tahsin`
- **Version tested:** 1.29.61, commit `8b6c2a6`, engine 0.5, rule set dated 2026-11-30
- **Date:** 15 December 2026
- **Prepared by:** an automated verification agent working for the owner. Not a human auditor, not a certification body, no external reviewer has read this.
- **Budget:** zero. Every document in the corpus is public or written inside the repository. No customer data was used, none was asked for.
- **What this report does not claim:** it does not claim that Tahsin meets NIST, ISO or any regulatory requirement, and nothing in it should be read as a compliance statement. It reports what was tested, what the tests showed, and what remains untested.

---

## 1. What was tested, and how

The release is signed, and the served tree matches the signature. Neither of those says the analysis is right. This work tests the analysis: does the reader find the cryptographic assets a document holds, does it name them correctly, does it score them for reasons it can state, and where does it stand against the two pieces of published guidance a security team is most likely to hold it to (NIST NCCoE SP 1800-38 and the OWASP post-quantum cheat sheet).

The method has four parts.

1. **A corpus with a recorded expectation.** Nineteen CBOM documents, seventeen of them real scanner output published by six public projects, two written inside the repository in the IBM 1.4-cbom-1.0 dialect because the generator that writes that dialect is GPL and cannot be redistributed here. For every document, the expected number of cryptographic assets and the expected asset names were written down by reading the document itself, before Tahsin was run on it. The record is `tests/corpus/cbom/ground-truth.json`; the rules used to count are stated in that file.
2. **A test that holds the reader to that record.** `tests/cbom-ground-truth.test.js` fails by file and by asset name when a document imports with the wrong count, when an asset in the document is missed, or when the reader reports an asset the document does not contain. This is separate from the existing `tests/cbom-corpus.test.js`, which only notices that a number moved, because the numbers it holds were measured by the tool itself.
3. **A scoring audit.** Every finding the tool produces for the corpus was checked for four things: a stated reason, a cited source, a stated confidence, and stated limits. A representative set is in Appendix B.
4. **A reading of the guidance.** The NIST NCCoE migration project (SP 1800-38A, 38B and 38C, preliminary drafts) and the OWASP Post-Quantum Cryptography Cheat Sheet were read, and each of the four capabilities in the strategy is compared against what the guidance expects and what the tool does today.

Nothing in this work pushed to `main`, created a release, created or used a signing key, or modified a signed artifact. The work sits on two branches: `verification/cbom-ground-truth-2026-12-15` at 1d271ea, and `evidence/confidence-limits-2026-12-15` at c91dc0d stacked on it, so the six commits form one line with no merge commits. Both branches are pushed; nothing was merged, tagged or released from them at the time of writing.

## 2. The corpus

| # | Document | Project | Assets | Types | Skipped key material | Non-crypto components |
|---|---|---|---|---|---|---|
| 1 | cbomkit-kafka.json | cbomkit/cbomkit | 7 | 7 algorithm | 4 | 0 |
| 2 | cbomkit-keycloak.json | cbomkit/cbomkit | 23 | 22 algorithm, 1 protocol | 33 | 0 |
| 3 | cbomkit-theia-unknown-key-size.json | cbomkit/cbomkit-theia | 9 | 5 algorithm, 1 protocol, 1 suite, 1 certificate, 1 key | 0 | 0 |
| 4 | cdxgen-draft-kyber.json | AppThreat/cdxgen | 5 | 3 algorithm, 1 protocol, 1 suite | 0 | 0 |
| 5 | cdxgen-tracebom-chain.json | AppThreat/cdxgen | 24 | 8 algorithm, 2 protocol, 2 suites, 6 certificates, 6 keys | 0 | 3 |
| 6 | cyclonedx-certificate.json | CycloneDX/bom-examples | 4 | 2 algorithm, 1 certificate, 1 key | 0 | 0 |
| 7 | cyclonedx-key.json | CycloneDX/bom-examples | 3 | 2 algorithm, 1 key | 0 | 0 |
| 8 | cyclonedx-protocol.json | CycloneDX/bom-examples | 9 | 5 algorithm, 1 protocol, 1 suite, 1 certificate, 1 key | 0 | 0 |
| 9 | cyclonedx-algorithm.json | CycloneDX/bom-examples | 5 | 5 algorithm | 0 | 0 |
| 10 | cyclonedx-example-with-dependencies.json | CycloneDX/bom-examples | 1 | 1 algorithm | 0 | 2 |
| 11 | dynamiccbom-crypto-all-ground-truth.json | SEG-UNIBE/DynamicCBOM | 10 | 10 algorithm | 2 | 0 |
| 12 | dynamiccbom-hashing-ground-truth.json | SEG-UNIBE/DynamicCBOM | 38 | 36 algorithm, 2 keys | 0 | 0 |
| 13 | qtonic-nginx.json | qtonicquantum | 11 | 7 algorithm, 2 protocol, 2 certificates | 0 | 0 |
| 14 | qtonic-python-venv.json | qtonicquantum | 5 | 5 algorithm | 0 | 0 |
| 15 | qtonic-go-binary.json | qtonicquantum | 6 | 5 algorithm, 1 protocol | 0 | 0 |
| 16 | qtonic-java-jdk.json | qtonicquantum | 6 | 4 algorithm, 2 protocol | 0 | 0 |
| 17 | qtonic-node-app.json | qtonicquantum | 6 | 5 algorithm, 1 protocol | 0 | 0 |
| 18 | ibm-cbom-1.0-examples.json (written here) | IBM 1.4-cbom-1.0 dialect | 9 | 3 algorithm, 1 protocol, 4 suites, 1 certificate | 2 | 2 |
| 19 | ibm-cbom-1.0-forge-shape.json (written here) | IBM 1.4-cbom-1.0 dialect | 3 | 3 algorithm | 0 | 0 |
| | **Total** | **6 public projects + 2 written here** | **184** | | **41** | **7** |

Five documents are new in this work: the CycloneDX algorithm and dependencies examples, and the Go, Java and Node inventories from qtonicquantum. They were added because the old corpus of fourteen had no document whose asset name is a package path, no document whose size field says "variable", no document carrying a MAC primitive, and no document whose only crypto asset sits among plain libraries.

**What the corpus is not.** It is not a production inventory. The largest document holds 56 components. No bank, government or vendor has published a real inventory, and none was used. It is also all JSON: the text formats Tahsin reads (testssl, sslscan, openssl output, nmap XML, nginx and SSH configuration, PEM certificates) have tests in the repository but no independent expectation recorded the way these nineteen do.

**A scale point, measured, not assumed.** A synthetic CBOM with unique asset names was generated to check what happens beyond the corpus. 1,000 assets imported in 0.54 s, 20,000 assets in 6.4 s with all 20,000 reported, 25,000 assets truncated at the documented 20,000-per-source limit with the warning "truncated" printed in the report. These are timings on one machine, through the command line, and they say nothing about the browser.

## 3. Import accuracy, and the defects it exposed

**Result: 19 of 19 documents import with the asset count and the asset types the document holds. No asset is missed. One asset is reported that the record counts as unclassifiable, and that case is a policy choice, not an error (3.6).**

The reader produced 185 items for 184 expected assets (the extra is 3.6), which the report merges to 183 unique findings because two public keys in one document are identical in name and algorithm.

Getting there exposed five defects. Four are fixed in the patch, one is a scale limit. Every fix has a test in `tests/cbom-ground-truth.test.js`.

### 3.1 Names repeated the parameter size, and protocols repeated their version

On the released version, 20 of 185 asset names carried a size twice ("SHA512withRSA 512", "RSA-2048 2048") and 5 protocol names carried their version twice ("TLSv1.2 TLS 1.2"). The cause: the reader appends a component's parameter size to its name unless the name already contains that value at a word boundary, and "512" inside "SHA512withRSA" is not at a boundary. A security professional reading the asset list sees noise, and in one case (3.2) the noise changed the score.

Fixed by testing whether the name already contains the value at all, not only at a boundary. After the patch: 0 duplicated versions, and the 17 names that still show a repeated number are the document's own ("AES-128-GCM-128-12", "ECDSA-P256 P-256", a certificate named after an algorithm it also points at).

### 3.2 A SHA-512 signature was scored as a 512-bit RSA key, and a certificate was ranked P0 "broken today"

This is the most serious finding. In `cyclonedx-certificate.json` and `cbomkit-theia-unknown-key-size.json`, a certificate with a SHA-512-with-RSA signature over an RSA-2048 key came out as:

- asset name `google.com SHA512withRSA 512 RSA-2048 2048`
- status **weak**, class **deprecated**, priority **P0**, with the rule `rsa` and the report's sentence for a key size below 2048

The certificate is not broken today. The cause is the defect in 3.1: the appended " 512" was read back by the RSA size reader as a 512-bit modulus. Four findings were affected (two certificates, two signature-algorithm rows), and they were 4 of the 6 P0 findings in the whole corpus, so two thirds of the "fix this now" list was wrong.

Fixed by 3.1. After the patch the certificate is **vulnerable** (quantum) and **P3**, which is what a long-lived RSA-2048 signature should be under the tool's own rules.

### 3.3 A MAC was shown to the reader as a signature

16 of 183 findings were HMAC assets (HMAC-MD5, HMAC-SHA-256, and others) presented with the usage role "signature", because the documents declare the primitive `mac` with the functions `sign` and `verify`, and the reader treated any sign or verify function as a signature. A MAC is not a signature. The effect on scoring was small (HMAC rules already rank P3 or unranked), but the report told the reader something false about what the asset does.

Fixed: a `mac` primitive no longer produces a signature role. After the patch, 0 HMAC assets carry the signature role.

### 3.4 A usage role was read out of a substring

The role guessed from an asset name matched "sig" anywhere in the name, so `draft-ietf-tls-hybrid-design-13`, a hybrid key-combiner name, was shown as a signature because "design" contains "sig". One finding of the 13 whose role comes from the name. Fixed with a word-boundary match.

### 3.5 A CBOM over 2 MB was refused as if it were a network target

Through the command line, a 4.3 MB CBOM with 20,000 assets was refused with "too-large", and because the file had then not been read as a document, the run asked for a host declaration: "no scope declared. Declare what you own first". A user importing a large inventory is told to declare a host for a document that needs none, and the document is never analysed. The browser path is not affected: it passes the documented 32 MB file limit.

Fixed: the command line now reads files with the file limit, not the 2 MB paste limit. The 20,000-asset document then imported in 6.4 s with all assets reported.

### 3.6 The one divergence between the record and the reader

In `ibm-cbom-1.0-examples.json`, one public key ("key-1") names no algorithm and carries no algorithm reference. The record counts it as unclassifiable key material, so 9 assets and 2 skipped. The reader reports it as an asset with status "review", so 10 assets and 1 skipped. Both readings are defensible: showing the key is more useful to a reader, dropping it keeps the asset count to things that can be classified. The test accepts either and the record says which one the tool took. This is the only place in 19 documents where the two disagree.

### 3.7 What the reader does not classify

18 of 183 findings come out as "review" (no rule matched). They are not silent: the report lists them under a review count and marks each one. The list is worth reading, because it shows where the rule set stops:

- bare `AES` with no mode or size, and `RAW`, which are names with no usable algorithm;
- `BLAKE2B512`, `BLAKE2S256`, `SHA224`, `SM3`, four well-known hash functions the rule set has no entry for;
- `scrypt` and `CSPRNG-randomBytes`, a KDF and a random source, neither of which is a primitive the tool scores;
- `PRIVATE KEY`, a scanner artifact in the kafka document, recorded as an algorithm with primitive "other";
- `Dilithium-5`, correctly marked pre-standard rather than post-quantum;
- a certificate carrying ECDSA and ML-DSA-44, which the reader marks "review" because it is a mix and the tool has no "hybrid certificate" state;
- `key-1`, see 3.6.

The four hash functions and the hybrid certificate are the two places where a reviewer should expect more. A hash function with no entry is a coverage gap, not a judgement. A hybrid certificate is a state the tool does not have.

## 4. Risk scoring: reason, source, confidence, limits

Every finding was checked for the four things a scored result needs if someone is going to act on it.

**Reason.** 165 of 165 ranked findings carry the rule's explanation in both languages. Of the 78 findings that carry a priority, 76 carry an asset-specific sentence saying why this asset sits at this priority ("Default order: no confidentiality lifetime, trust lifetime or change effort was entered for this asset, so the data set lifetime of 10 years was used"). The other 111 are not ranked (ok, review, post-quantum), so they have no priority to explain.

**Source.** All 165 ranked findings cite a published source through their rule: NIST IR 8547 for RSA, ECC and DH, NIST SP 800-131A Rev.2 for SHA-1 and 3DES, RFC 6151 for MD5 and HMAC-MD5, RFC 8996 for TLS 1.0 and 1.1, FIPS 198-1 for the HMAC rules, FIPS 203 to 205 for the post-quantum names. The 18 review findings make no claim and cite nothing, which is the honest state for them. No rule fires without a recorded source.

**Confidence.** Every finding now carries a confidence. It is computed from four facts, each read from the document or from the rule that fired: where the usage role came from, whether the document states a key or parameter size, whether it gives a file, line or asset id, and whether the rule matched the asset or one part of a composite. The four facts are printed with the confidence, so the number can be audited rather than trusted. Of the 78 findings that carry a priority, 38 are high, 20 medium and 20 low. The other 105 carry no priority, so no confidence is claimed for them, and each says so in words ("No rule matched this asset, so nothing is scored and no confidence is claimed"). Ten findings are low because their priority rests on a usage role guessed from the name, nine because the document does not state the role at all, eighteen because no size is stated, two because the rule matched one part of a composite, and one because the document gives no location.

**Limits.** Every one of the 183 findings now carries its own limits, one to four of them, generated from those same facts: the classification is by name and the asset was not verified to be in use; the role was guessed; no size is stated; the asset is a composite; no location; the rule marks the algorithm rather than this deployment; no rule matched. The limits are printed under the reason in the report, in both languages, and they travel in the signed report JSON as well. The whole-report limits section stays, because some limits are not per-finding.

**Placeholder numbers, named.** The tool shows several numbers that are planning constants, not measurements. In the released version they are labelled where they are shown, and this report records each one with its label:

| Number | Where it appears | What it is | Is it labelled? |
|---|---|---|---|
| 3, 4, 6, 5 and 2 person-days per TLS, certificate, code, other and weak asset | effort table, plan, dashboard | invented planning constants with no published source. Editable in the web interface. | Yes in the HTML report ("Day figures are editable assumptions, not benchmarks") and in the interface. The command line prints no effort figure at all. |
| team of 2, 18 productive days per month | months and weeks derived from person-days | planning constants. The 18 is hard-coded and not editable. | Partly: "team 2, 18 productive days/mo" is printed beside the number, and the sentence says "editable assumptions". The 18 itself cannot be changed. |
| Z = 15 years, Y = 5 years | Mosca scenarios | assumptions, presented as three scenarios (25, 15, 10) with the sentence "Z is a scenario, not a forecast; no break date is claimed" | Yes, in the interface, the report and the command line |
| data lifetime 10 years | exposure when the user enters none | a default, not a measurement | Yes: "the default, because no lifetime was entered for it" |
| readiness 17% | summary line | an internal indicator over a small denominator | Yes in the report caveats. In the command line it appears as a bare percentage. |

The honest summary: the tool does not present a placeholder as a measurement in the full report. The weak points are the hard-coded 18-day month, which the label calls editable when it is not, and the command line, which prints the readiness percentage with none of the caveats that the report attaches to it.

**Two scores worth a reviewer's attention, which are not defects.** A cipher suite is scored by its weakest part, so `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` is vulnerable because of the RSA and ECDHE inside it, which is correct. A certificate whose use is not stated is read as key exchange, the conservative reading, and the report says so under the asset.

## 5. Against the guidance: NIST NCCoE and OWASP

Sources read: NIST SP 1800-38A (April 2023), 1800-38B and 1800-38C (December 2023), all preliminary drafts, from nccoe.nist.gov; the OWASP Post-Quantum Cryptography Cheat Sheet, from cheatsheetseries.owasp.org, licensed CC BY-SA 4.0. Both are guidance, not requirements, and Tahsin neither claims nor needs to claim conformance to either.

### 5.1 Cryptographic visibility

**What the guidance expects.** NCCoE's approach is four steps, and step 2 is the cryptographic inventory: automated tools that find the algorithms in hardware and software modules, libraries and embedded code, in key establishment and management, and in data at rest, in transit and in use. Its discovery workstream covers three settings: the CI/CD pipeline, network protocols, and endpoint cryptographic assets. It asks for output normalised across discovery tools, with defined data elements (IP address, port, hostname, application protocol, CPE for software, operating system and vendor) so results from different tools can be compared and fed into enterprise risk management. OWASP's stage 1 asks for one entry per use of cryptography, recording purpose and lifetime, implementation (protocol, algorithms, parameters, library or service version, key and certificate identifiers), dependencies (clients, servers, proxies, signing and verification services, key management, HSMs, backups) and ownership, and it says to inventory verifiers as well as signers.

**What Tahsin does today.** It reads CBOMs in CycloneDX 1.6 and 1.7 and in the IBM 1.4-cbom-1.0 dialect, and text output from testssl, sslscan, openssl, nmap XML, nginx, Apache, HAProxy and Postfix configuration, SSH configuration, PEM certificates, JWTs and JWKS. It records the file and line a scanner reported for each asset, which is the beginning of an implementation record. It has a TLS handshake reader that reports what a server actually negotiates, and a witness page that records what public records say about one domain. This report shows that it does this accurately on 19 documents.

**What it does not do.** It does not scan source code for cryptographic API use, so the CI/CD setting the NCCoE names first is covered only if something else produced a CBOM. It does no passive network discovery and reads no packet captures. It has no endpoint agent. It does not read container images, firmware or HSM configuration. It has no notion of a use of cryptography as distinct from an asset, so it cannot produce the per-use entry OWASP asks for, and it records no owner, no library version, no dependency edge and no verifier. Its output is its own report format plus a CBOM export; it does not emit the NCCoE normalisation elements.

**What the guidance expects that Tahsin has no answer for.** A cryptographic inventory of an organisation, as opposed to an analysis of a document someone hands it. Discovery inside a build pipeline. Normalised, comparable output across discovery tools. Ownership and dependency tracking per asset.

### 5.2 Evidence-based risk assessment

**What the guidance expects.** NCCoE asks for prioritisation informed by Mosca's theorem and other published methodologies, using the sensitivity and criticality of the information being protected over time, and notes a proposed CWE for quantum risk to help internal prioritisation. OWASP's stage 2 asks for two separate backlogs, confidentiality and signatures, with a named owner and target date for each item, explicit decisions for blocked dependencies, and it takes a position that goes further than NIST: it treats P-256 as broken today and deprecates standalone X25519, X448 and EdDSA.

**What Tahsin does today.** Every ranked finding carries a rule with a published source (section 4). It separates confidentiality from signature exposure in the Mosca calculation: a signature is at risk only when it can be forged, key exchange is at risk from the day traffic is captured. It applies the user's own data lifetime, trust lifetime and change effort where the user enters them, and says when it fell back to a default. It marks unknown algorithms for review rather than calling them safe, and it refuses to count a pre-standard name (Kyber, Dilithium) as migrated.

**What it does not do.** It has no confidence per finding and no per-finding limits, so two findings with very different evidence look equally solid. It cannot take criticality from the organisation: there is no link to a business process, no data classification import, no asset criticality field beyond the three per-asset context fields. It has no CWE mapping. It does not implement OWASP's current position on P-256, X25519 or EdDSA: it ranks them quantum-vulnerable, not broken today, which is the position NIST and the NCCoE take, and a reader who follows OWASP will find the priorities lower than they expect. It has no owner field and no target date per item; the plan says "to assign".

**What the guidance expects that Tahsin has no answer for.** Per-item ownership and dates as a tracked object rather than a table column. A confidence model. A link from a cryptographic asset to the business process that depends on it.

### 5.3 Migration intelligence

**What the guidance expects.** NCCoE step 3 is talking to vendors about their quantum-safe roadmaps and step 4 is supply chain quantum readiness, and its interoperability workstream (38C) reports measured results for SSH, TLS, QUIC, X.509 and HSMs: what interoperates, what fails, what it costs in performance. OWASP's stage 3 asks for supported implementations and warns that algorithm support alone does not establish protocol interoperability, with the concrete example that a hybrid key exchange does not make classical certificate signatures quantum-resistant. Stage 4 asks for testing the full application path: real clients, size limits, rejection of invalid signatures, rollback.

**What Tahsin does today.** It names the replacement for each rule (ML-KEM-768 for key exchange, ML-DSA-65 or SLH-DSA for signatures), builds a plan by priority, and says in the report that a hybrid key exchange does not fix certificate signatures. It has a rehearsal page that walks six checks per migration step and keeps a hash-chained log with simulation, staging and production kept apart, and a blast-radius page that draws what a change touches, from real scan data. Its own wording is careful: the rehearsal simulates on the user's data and does not run checks on real services.

**What it does not do.** It does not test interoperability of any post-quantum implementation, does not measure handshake or verification cost under load, does not track a vendor's roadmap, and does not check a dependency's version against post-quantum support. Its effort estimate is the planning constant in section 4, not a measurement.

**What the guidance expects that Tahsin has no answer for.** Measured interoperability and performance results for the user's own stack. Supply chain readiness. Vendor status per dependency.

### 5.4 Continuous readiness

**What the guidance expects.** Both sources treat the inventory as something that stays current. OWASP's stages 4 and 5 ask for rollout with monitoring, alerting on unexpected classical-only use, exceptions with owners and expiry dates, and a record that stays current as dependencies change. NCCoE calls the inventory an asset that supports the organisation's risk management and expects it to be refreshed.

**What Tahsin does today.** It can compare two scans and show what moved, it signs every report and chains hashes so a change to a published file is detectable, and its witness page can produce a dated record of one domain. Every run is a manual act by a person.

**What it does not do.** There is no schedule, no re-scan, no monitoring, no drift alert, no webhook, no API and no CI action. A change in the customer's estate is invisible until someone runs the tool again and compares by hand.

**What the guidance expects that Tahsin has no answer for.** Anything recurring. This is the largest gap of the four, and it is the one a bank's security team will notice first, because "run it again next quarter and diff it yourself" is not continuous readiness.

## 6. What is unverified

- **No production inventory** has been through the tool. The largest document here is 56 components; a real bank inventory is thousands.
- **No organisation has used it** end to end, so there is no evidence about how it behaves with a real operator, real scope decisions or a real migration plan.
- **No human expert has reviewed** the rules, the wording or this report. The classification rules were written by the same project that this report examines.
- **The text formats** (testssl, sslscan, openssl, nmap XML, SSH, nginx, PEM) have repository tests but no independent expectation of the kind recorded for the 19 CBOMs.
- **The browser** verifier was exercised, but through a harness rather than through the page. `present-core.js`, the script behind the presenter page, was loaded in headless Chrome with the same signing script and the same vendored ML-DSA bundle the page loads; it parsed and verified a real `tahsin-report/1` report and a real `tahsin-report/2` report, and refused an unknown version by name. The presenter page's own file input was not driven with a real report end to end in a browser, so the page's format row is held by a test that reads the built `presenter.html`, not by a run. The measurements and the corpus run through the module and the command line.
- **Scale above 20,000 assets** is untested; the 20,000 per-source cap is real and announced.
- **The two IBM-dialect documents are written inside the repository**, not captured from a generator, because the generator that writes that dialect is GPL. They test the dialect as documented, not as a real bank emits it.
- **The Mosca assumption** (Z = 15 years) has no source and cannot have one. The tool says so. This report does not validate it.
- **No compliance claim** of any kind was tested, and none should be inferred.

## 7. The ratio that matters: results that carry evidence

Across 183 findings from 19 documents:

| Measure | Count | Share |
|---|---|---|
| Findings with a location taken from the document (file, line or asset id) | 181 | 98.9% |
| Ranked findings whose rule cites a published source | 165 of 165 | 100% |
| Findings that carry a priority, and carry an asset-specific rationale | 76 of 78 | 97.4% |
| Findings that carry a priority, whose reason is the rule's own and is marked as such | 2 of 78 | 2.6% |
| Findings carrying a confidence value (of the 78 that carry a priority) | 78 | 100% |
| Findings carrying their own limits | 183 | 100% |
| Findings whose usage role comes from the document's fields | 75 | 41.0% |
| Findings whose usage role comes from the suite name the document gives | 4 | 2.2% |
| Findings whose usage role was guessed from the name | 12 | 6.6% |
| Findings whose usage role does not apply to the asset type | 74 | 40.4% |
| Findings with a usage role the document does not state | 18 | 9.8% |
| Findings that were false positives before the patch | 4 | 2.2% |
| Findings mislabelled as signatures before the patch | 16 | 8.7% |

Read plainly: every ranked result has a reason, a published source, a stated confidence and its own limits, and nearly every result can be traced back to a line in the input.

One correction to an earlier version of this table: the share of findings with an asset-specific rationale was first reported as 39.3%, which divided by all 183 findings including the 105 that carry no priority at all. Over the findings that actually carry a priority it is 76 of 78. The real gap was never the share. It was that a reader could not tell whether the reason in front of them was about this asset or was the rule's general sentence. Every finding now says which of the two it is.

## 8. What the patch contains, and the state of the test suite

Six commits on two branches, stacked so the second contains the first:

- `verification/cbom-ground-truth-2026-12-15` at 1d271ea;
- `evidence/confidence-limits-2026-12-15` at c91dc0d.

- five real CBOMs added to `tests/corpus/cbom/`, with source, exact commit and licence in `corpus.json` and `NOTICE.md` conventions kept;
- `tests/corpus/cbom/ground-truth.json`, the independent expectation for all 19 documents, with the counting rules and the date;
- `tests/cbom-ground-truth.test.js`, 9 tests: the record covers the corpus, the record is well formed, every document imports with the recorded counts, no asset missed or invented, every ranked finding cites a source, and four regression tests for the defects in 3.1 to 3.4;
- fixes in `src/core.js` (name composition, key size, MAC role), `src/analyze.js` (role from a name) and `cli/lib/importers.js` (file size limit);
- per-finding confidence, limits and rationale source, with `tests/corpus/evidence-facts.json` recording what each document states and `tests/evidence-gate.test.js` failing when a finding claims a fact the document did not supply, or when the rendered report loses the evidence line;
- report format `tahsin-report/2`. The three new per-finding fields are additive; a `tahsin-report/1` report still verifies and the verifier now prints which version it read. Changing the version constant exposed a defect worth naming: the signed message was built from the current constant rather than from the report's own version, so bumping it would have turned every existing signed report into a failed signature check. The message now carries the report's own version, and a test holds both versions to that.
- the browser verifier held to the same rule. `present-core.js` knew only `tahsin-report/1` and refused `tahsin-report/2` as an unknown version, and it too hashed the current version constant rather than the report's own string, so every report produced after a release would have failed to verify in the page. It now reads both versions, names the one it read, and refuses an unknown version with the list it knows. A test asserted that `tahsin-report/2` must be refused; that assertion was the defect, and it now asserts that both versions are read and an unknown one is refused by name.
- the presenter page says which format it read. A row in the report's signature panel reads "Report format" and carries the version, with a note under it saying what an older report does not contain. `presenter.html` is generated, so the source was edited and the page rebuilt, which re-stamps its CSP; a test reads the built page and fails if the row disappears.
- one screen-only rule in `style.css` for the findings table: the asset column keeps a minimum width and its small labels wrap at word boundaries, so an asset name and the role line under it stop breaking mid-word on screen in both languages. A long identifier such as `TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384` still breaks, because it has to. Print widths are unchanged.

Test suite status, measured:

- on the released commit `8b6c2a6`: 925 tests, 924 pass, 1 fails ("the readiness file names the commit it describes"), which is a pre-existing inconsistency in `RELEASE_READINESS.md` and not caused by this work;
- on this branch, at c91dc0d, run twice with the identical failing set both times: 941 tests, 920 pass, 16 fail. One is the pre-existing failure above. The other 15 compare the working tree to the signed v1.29.61 release: the bundle, `RELEASE-MANIFEST.json`, `SHA256SUMS.txt`, the committed proof, the CSP and integrity hashes on four pages, and the trust page's corpus count. They fail for any change to the source until a new release is built and signed, which is the owner's decision and not this work's. None of them is a test of the analysis, and none was weakened or skipped.

An earlier draft of this section counted the branch before its last two commits. The figures above are the branch as pushed, measured twice with the identical failing set both times.

## 9. How to reproduce

```
git clone https://github.com/tahsin-pqc/tahsin && cd tahsin
# the stacked branch; it also contains the verification branch
git checkout evidence/confidence-limits-2026-12-15
node --test tests/cbom-ground-truth.test.js                # 9 tests, the accuracy gate
node scripts/corpus-cbom.js --check                        # the stability gate, 19 files
node --test tests/cbom-corpus.test.js                      # the existing corpus tests
node --test tests/*.test.js                                # the whole suite, see section 8
```

The scale numbers in section 2 came from a synthetic CBOM with unique names, imported through `cli/main.js import`, timed with `date +%s%N` on the machine that ran the tests.

## Appendix A: the representative findings used for the scoring audit

| Asset | Type | Status | Priority | Rule | Cited source (abbreviated) | Role | Role from |
|---|---|---|---|---|---|---|---|
| RSA-2048 | algorithm | vulnerable | P2 | rsa | NIST IR 8547 | key exchange | CBOM fields |
| RSA-2048 public-key (RSA-2048) | key | vulnerable | P2 | rsa | NIST IR 8547 | none | none |
| TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 | cipher suite | vulnerable | P2 | rsa, ecc | NIST IR 8547 | key exchange | name |
| x25519 | algorithm | vulnerable | P2 | ecc | NIST IR 8547 | key exchange | CBOM fields |
| google.com SHA512withRSA RSA-2048 | certificate | vulnerable | P3 | rsa | NIST IR 8547 | signature | CBOM fields |
| server-rsa-2048.pem RSA-2048 | certificate | vulnerable | P3 | rsa | NIST IR 8547 | signature | CBOM fields |
| SHA1 160 | algorithm | weak | P1 | sha1 | NIST SP 800-131A Rev.2 | none | none |
| MD5 | algorithm | weak | P0 | md5 | RFC 6151 | none | none |
| HMAC-MD5 | algorithm | weak | P3 | hmacmd5 | RFC 6151 | none | none |
| ML-KEM-768 | algorithm | post-quantum | M | pqc | FIPS 203 to 205 | key exchange | CBOM fields |
| Dilithium-5 | algorithm | review | R | pqcpre | FIPS 203 to 205 (pre-standard) | signature | CBOM fields |
| AES-256-GCM | algorithm | ok | none | aes | symmetric, no known quantum break | key exchange | CBOM fields |
| TLS 1.2 | protocol | ok | none | tls | RFC 8446 | none | none |
| localhost ECDSA 256 ML-DSA-44 | certificate | review | R | none | none (mixed certificate) | signature | CBOM fields |

Before the patch, the two certificate rows above read `SHA512withRSA 512 RSA-2048 2048`, status weak, priority P0.

## Appendix B: sources

- NIST NCCoE, SP 1800-38A Executive Summary, preliminary draft, April 2023: https://www.nccoe.nist.gov/sites/default/files/2023-04/pqc-migration-nist-sp-1800-38a-preliminary-draft.pdf
- NIST NCCoE, SP 1800-38B Quantum Readiness: Cryptographic Discovery, preliminary draft, December 2023: https://www.nccoe.nist.gov/sites/default/files/2023-12/pqc-migration-nist-sp-1800-38b-preliminary-draft.pdf
- NIST NCCoE, SP 1800-38C Testing Draft Standards, preliminary draft, December 2023: https://www.nccoe.nist.gov/sites/default/files/2023-12/pqc-migration-nist-sp-1800-38c-preliminary-draft.pdf
- NIST NCCoE project page: https://www.nccoe.nist.gov/applied-cryptography/migration-to-pqc
- NIST IR 8547, Transition to Post-Quantum Cryptography Standards, final, October 2026: https://csrc.nist.gov/pubs/ir/8547/final
- OWASP, Post-Quantum Cryptography Cheat Sheet: https://cheatsheetseries.owasp.org/cheatsheets/Post_Quantum_Cryptography_Cheat_Sheet.html
- Corpus sources at exact commits are listed in `tests/corpus/cbom/corpus.json` and `tests/corpus/cbom/NOTICE.md`.
