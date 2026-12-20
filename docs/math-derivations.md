# The mathematics behind Tahsin's numbers

This file is for the reader who has to check the tool rather than run it: an auditor, a bank's
security team, or a reviewer deciding whether a figure on the report can be defended. Every quantity
the tool prints is written here as *what is computed, from what, under which assumption, and what it
does not cover*, with the source it follows and the test that pins it.

It is deliberately not a tutorial. Where the tool prints a number it cannot source, the number is
gone from the product and this file says why.

Tests: `tests/math-derivations.test.js` (known-answer values worked out from the sources, not from
the implementation) plus the per-module tests named in each section. Run `node --test tests/*.test.js`.

---

## 0. Conventions

- **Years** are calendar years everywhere a lifetime appears (X, Y, Z, trust lifetime, data
  lifetime). Nothing is in months or days except the effort estimate, which is in person-days and is
  labelled as a planning assumption.
- **Bits** are bits of security strength, not key lengths, unless the text says "key size".
- **"Today"** means the year the analysis runs (`st.now`, default: the current calendar year).
- **A priority is an order, not a measurement.** P0 is the highest. Two assets in the same priority
  are not equal in risk; the tool does not claim they are.
- **Z is a user assumption.** The tool never states when a quantum computer will exist. It computes
  what follows from the Z the user chooses, and shows three scenarios.

---

## 1. Mosca's inequality and the Mosca clock

**Source.** M. Mosca, *Cybersecurity in an era with quantum computers: will we be ready?*, IACR
ePrint 2015/1075, section 1 (https://eprint.iacr.org/2015/1075). Read from the paper, not a summary.

**What the paper defines** (section 1, verbatim in substance):

- *x*, the **security shelf-life**: how long the cryptographic keys must remain secure. "We may have
  x = 0 years for applications requiring only real-time security. Or maybe x = 10, 20, 100 years…"
- *y*, the **migration time**: how long it will take to deploy quantum-safe tools.
- *z*, the **collapse time**: how long before a quantum computer (or another method) breaks the
  deployed public-key cryptography.
- The paper's condition: **"If x + y > z, we have a serious problem today"**, because information
  protected at the end of the next y years can be broken in less than x years from then.

**What the tool computes.**

```
exposed  ⇔  X + Y > Z            (strict: X + Y = Z is NOT exposed)
margin   =  Z − (X + Y)          (years of slack; negative when exposed)
threshold=  Z − Y                (the longest data lifetime that is still safe)
```

- **X** = the longest confidentiality lifetime among the assets in the *Mosca set*. The Mosca set is
  key-establishment and encryption assets that are quantum-vulnerable, plus public-key assets already
  deprecated but still quantum-vulnerable (RSA below 2048 bits). Signature assets are excluded: a
  signature is at risk when it can be forged, not when recorded traffic can be decrypted. Assets
  broken in a purely classical way (MD5, SHA-1, 3DES, RC4, TLS 1.0, HMAC) are excluded: their fix does
  not wait for a quantum computer.
- **The per-asset lifetime.** Each asset has a confidentiality lifetime: the value the user entered
  for that asset if there is one, otherwise the lifetime of the data set it came from. X, the
  scenario table and the per-asset P1/P2 order all read the same number. (Before v1.29.63 the headline
  read the data-set lifetime even when the user had entered a per-asset value, so a row could be
  ranked P1 while the headline said "not exposed". That is fixed; see the test
  `Mosca X reads the per-asset lifetime`.)
- **Y** = the migration time the user sets (default 5 years).
- **Z** = the years until the algorithm breaks. Three scenarios are shown: optimistic (default 25),
  central (default 15), conservative (default 10). These are editable assumptions, not forecasts, and
  the report says so next to them.

**Units and boundary.** All three are years. The comparison is strict, as in the paper: 15 + 5 = 20
against Z = 20 is **not** exposed, 20 against Z = 15 is.

**What it does not cover.** It is a planning inequality, not a probability. It says nothing about
*when* the machine arrives; it answers "if it arrives in Z years, is this data already lost?" It also
does not model partial breaks, key compromise, or the cost of the migration itself.

**Tests.** `mosca: strict inequality and units`, `Mosca X reads the per-asset lifetime`,
`Mosca: three scenarios and editable Z` (tests/analyze.test.js).

---

## 2. Shor resource estimates

**Source.** M. Roetteler, M. Naehrig, K. M. Svore, K. Lauter, *Quantum Resource Estimates for
Computing Elliptic Curve Discrete Logarithms*, ASIACRYPT 2017, Table 2 (arXiv:1706.06752). Read from
the published PDF on 2026-12-19.

**What the table gives** (logical qubits and Toffoli gates, per modulus/field size):

| RSA bits | logical qubits | Toffoli gates | | ECC bits | logical qubits | Toffoli gates |
|---|---|---|---|---|---|---|
| 512 | 1,026 | 6.41·10^10 | | 110 | 1,014 | 9.44·10^9 |
| 1024 | 2,050 | 5.81·10^11 | | 160 | 1,466 | 2.97·10^10 |
| 2048 | 4,098 | 5.20·10^12 | | 192 | 1,754 | 5.30·10^10 |
| 3072 | 6,146 | 1.86·10^13 | | 224 | 2,042 | 8.43·10^10 |
| 7680 | 15,362 | 3.30·10^14 | | 256 | 2,330 | 1.26·10^11 |
| 15360 | 30,722 | 2.87·10^15 | | 384 | 3,484 | 4.52·10^11 |
| | | | | 521 | 4,719 | 1.14·10^12 |

The ECC column is the paper's simulation. The RSA column is the table's own interpolation from another
reference (Häner et al.), which the paper labels as such; the tool says "interpolated value in the
paper" on those rows.

**Sizes the paper does not tabulate.** The tool uses two closed forms that reproduce every row above
exactly:

```
RSA:  qubits = 2n + 2
ECC:  qubits = 9n + 2·⌈log2 n⌉ + 10
```

Both are checked against all 13 rows in the test `the closed forms reproduce every row of Table 2`.
They are a fit to the table, not a derivation from the paper's circuit, so the page labels them
"closed form that reproduces the paper rows", never "tabulated".

The gate count for an unlisted size is scaled **cubically** from the nearest tabulated row:

```
Toffoli(n) ≈ Toffoli(anchor) × (n / anchor)^3
```

and is labelled **"scaled"**. Cubic scaling reproduces the paper's own adjacent-row ratios to within
about 11% (1024→2048 is ×8.95 against ×8 predicted; 2048→3072 is ×3.58 against ×3.375; P-256→P-384 is
×3.59 against ×3.375; P-384→P-521 is ×2.52 against ×2.49). It is an estimate, and the page says so.

**Physical estimates** are printed only for RSA-2048, because that is the only size for which a
published physical estimate exists in this model:

- Gidney & Ekerå (2019/2021): 20 million noisy physical qubits, 8 hours, under a physical gate error
  rate of 10^-3, a 1 µs surface-code cycle and a 10 µs control-system reaction time
  (arXiv:1905.09749).
- Gidney (2025): under a million noisy physical qubits, less than a week, same assumptions
  (arXiv:2505.15917). The paper's circuit uses 1,537 logical qubits, not 4,098: it is a different
  circuit, so the tool does not divide one by the other and says why on the page.

**What it does not cover.**

- These are **logical** gates and qubits. A logical qubit costs thousands of physical ones; a gate
  count is not a runtime.
- The paper's Remark 3 notes that lattice-based post-processing divides the RSA Toffoli counts by 4
  (qubits unchanged). The tool prints the table's own numbers and states the remark; it does not apply
  the division.
- The paper tabulates RSA and ECC. For finite-field discrete log (DH, DSA) the RSA row is used as a
  **stated proxy**, and the row says so.
- Figures are from 2017 and move as research advances.

**Tests.** `Shor logical estimates match Roetteler 2017 Table 2`, `the closed forms reproduce every
row of Table 2`, `a key size the paper tabulates gets its own row` (P-224), `a key size between rows
is shown as a bound` (RSA-4096).

---

## 3. Grover on AES

**Source.** M. Grassl, B. Langenberg, M. Roetteler, R. Steinwandt, *Applying Grover's algorithm to
AES: quantum resource estimates*, PQCrypto 2016, Table 5 (arXiv:1512.04965). Read from the published
PDF.

| key | T gates | T-depth | overall depth | logical qubits |
|---|---|---|---|---|
| AES-128 | 1.19·2^86 | 1.06·2^80 | 1.16·2^81 | 2,953 |
| AES-192 | 1.81·2^118 | 1.21·2^112 | 1.33·2^113 | 4,449 |
| AES-256 | 1.41·2^151 | 1.44·2^144 | 1.57·2^145 | 6,681 |

The paper's body text prints 1.81·2^114 for the AES-192 T-count; Table 5 prints 1.81·2^118. The tool
uses Table 5 and the code comment records the discrepancy.

**The rule used for scoring.** A k-bit block cipher keeps about **k/2** bits against Grover's generic
key search (Grover, STOC 1996). The tool does **not** apply Mosca's inequality to symmetric ciphers:
the search happens when the machine exists, not while the ciphertext sits on disk, so AES-128's reduced
margin does not decay with storage time. That is why AES-128 is not ranked as harvest-now-decrypt-later
exposure.

**What it does not cover.** Grover's quadratic speedup assumes a single sequential search; real
circuits need enormous error-corrected machines, and parallelism eats most of the advantage. The
numbers are a lower bound on the work, not a date.

---

## 4. Security strength

### 4.1 Classical strength (today, without a quantum computer)

**Source.** NIST SP 800-57 Part 1 Rev. 5, section 5.6.1.1, Table 2 (Oct 2020), read from the published
PDF.

| security strength | RSA modulus | ECC field size | symmetric |
|---|---|---|---|
| ≤ 80 | 1024 | 160–223 | 2TDEA |
| 112 | 2048 | 224–255 | 3TDEA |
| 128 | 3072 | 256–383 | AES-128 |
| 192 | 7680 | 384–511 | AES-192 |
| 256 | 15360 | 512+ | AES-256 |

The table covers exactly those five RSA sizes and says nothing about the others. Section 5.6.1.1
points to a formula in IG 7.5 for unlisted sizes; that formula was evaluated and is **not** used,
because at 2048 bits it returns 110 where Table 2 says 112, and at 15360 bits it returns 263 where
Table 2 says 256. Printing its output would put a figure on the page that disagrees with the table it
comes from.

So a size between two rows is printed as the **bracket** the table supports, and a size outside the
table as an at-most or at-least bound:

| key size | printed | basis |
|---|---|---|
| 2048 | 112 | table row |
| 4096 | 128–192 | between rows 3072 (128) and 7680 (192) |
| 512 | ≤ 80 | below the smallest row |
| 20000 | ≥ 256 | above the largest row |

The numeric field carries the conservative end (the weaker bound), so a risk figure is never
overstated. (Before v1.29.63 the tool printed single figures for 512, 768, 4096, 8192 and 16384 from a
"Keylength" table; that table does not contain them, so the figures were unsourced and are gone.)

### 4.2 Quantum-effective strength

**What the tool computes** (`quantumStrength`):

| primitive | quantum-effective strength | why |
|---|---|---|
| RSA, DH, DSA, ECC, EdDSA, X25519/X448, ElGamal | 0 | Shor solves the underlying problem outright |
| AES with a k-bit key | k/2 | Grover's generic key search |
| other symmetric (3TDEA, 2TDEA, …) | half the **classical** strength (3TDEA → 56) | a 168-bit 3TDEA key has 112 bits of classical strength, not 168 |
| hash with an n-bit output | ⌊n/3⌋ (SHA-256 → 85) | collision resistance against a quantum adversary (Brassard–Høyer–Tapp, STOC 1998, quant-ph/9705002); preimage resistance is n/2 |
| anything else | 0, no claim | the function does not halve a number it cannot name |

Only the first row feeds the ranking; the rest are shown in the key-cost page.

---

## 5. The priority function, P0 to P3

This is the part a security team will test first, so it is written as a decision procedure.

**Classes first.** Each asset is classified by name into one status: `weak` (broken or deprecated
today), `vulnerable` (broken by a quantum computer), `review` (no rule matched), `ok` (classical,
still acceptable), `pqc` (post-quantum), `hybrid`.

**Then the priority:**

1. **`weak` → P0, P1 or P3 by rule.** P0 for MD5, DES, RC4, TLS 1.0/1.1, RSA below 2048 bits, and
   SHA-1 or 3DES in a signature, certificate, TLS suite or protocol. P1 for SHA-1 or 3DES where the
   use is unknown. P3 for HMAC-MD5 and HMAC-SHA1, which are message authentication codes: RFC 6151 and
   SP 800-131A Rev. 2 say the SHA-1/MD5 collision attacks do not break the HMAC construction, so the
   move is about margin, not a demonstrated attack. No lifetime, sensitivity or effort field can move
   a weak asset.
2. **`vulnerable`, signature role** → P2 if it is a long-lived signature or critical trust
   infrastructure (CA, code-signing, firmware, secure boot; NIST IR 8547 §4.2 explains why these start
   early), otherwise P3.
3. **`vulnerable`, key-exchange or encryption role** → **P1 if X_asset + Y > Z, otherwise P2**, with
   X_asset the asset's own confidentiality lifetime. This is Mosca's inequality applied per asset, and
   it is the only sourced boundary in the scale.
4. **Modifiers**, applied in this order and only to `vulnerable` assets:
   - sensitivity `low` → one step later (P1→P2, P2→P3);
   - impact `high` and not a signature → one step earlier (P2→P1, P3→P2);
   - a trust lifetime entered for a signature → P2 if it exceeds Z, else P3;
   - a confidentiality lifetime entered for a non-signature → P1 if it plus Y exceeds Z, else P2
     (this replaces step 3 with the same arithmetic on the value the user supplied);
   - change effort `hardware` or `vendor` → one step earlier; `config` → one step later; `library` →
     unchanged.
5. **`review` → R**, `pqc`/`hybrid` → M, `ok` → no priority.

**Invariants the tests hold it to** (`tests/math-derivations.test.js`):

- Only a rule can produce P0. No modifier, lifetime or sensitivity value lifts a quantum-vulnerable
  asset into P0.
- No broken-today asset is ranked below a quantum-vulnerable one, except HMAC-MD5 and HMAC-SHA1, which
  are documented as not broken by the attacks in question.
- Every rank carries a reason sentence naming the fields that produced it, and the confidence rules in
  section 9.

**What is sourced and what is policy.** The P0 rule list is sourced (SP 800-131A Rev. 2, RFC 6151,
RFC 8996, Sweet32, FIPS 198-1). The P1/P2 boundary is Mosca's inequality. The P2/P3 split for
signatures is sourced to NIST IR 8547 §4.2. The sensitivity, impact and change-effort steps are
**policy multipliers**, not published results: they exist so that a bank can encode its own context,
they are applied in a fixed order, and they are named in the reason sentence rather than hidden. An
auditor should treat them as the user's stated policy, not as literature.

---

## 6. The crypto-agility score

**What it measures.** A self-assessment, not an audit: eight yes/partial/no questions about whether an
organisation can change a cryptographic algorithm without a rebuild (inventory, configuration over
code, maintained libraries, TLS 1.3, automated rotation, vendor tracking, a staging environment, known
long-lived data).

**Formula.**

```
points  = 2·(yes) + 1·(partial) + 0·(no), over 8 questions   → 0 … 16
score   = round(100 · points / 16)                            → 0 … 100
grade   = high if score ≥ 70, medium if score ≥ 40, else low
```

**Properties.**

- **Monotone**: raising any single answer from no to partial to yes never lowers the score. Pinned by
  the test `the score is monotone in every answer`.
- **Asset-independent**: the score reads only the answers, so adding or removing an asset cannot move
  it. (The page pre-fills two answers from the current analysis as a convenience; both are
  overridable and the pre-fill is not part of the score.)
- **Equal weights** are a stated design choice, not a measurement: the tool does not claim that
  "TLS 1.3" matters as much as "inventory" in general, only that each counts once here. The grade
  bands (70/40) are round numbers, also a choice.
- An unanswered question scores as "no" and the page says how many are unanswered.

---

## 7. The readiness percentage

**Where it appears.** The dashboard card, the landing-page ring, the report's "migrated / need" pair,
and scan-to-scan comparison.

**Formula.**

```
need     = |quantum-vulnerable| + |weak public-key| + |already migrated| + |hybrid|
readiness = round(100 · |already migrated| / need)      (null when need = 0)
```

- **Numerator**: assets classified `pqc`. A hybrid is in transition and is **not** counted as
  migrated.
- **Denominator**: everything that needs a post-quantum migration — quantum-vulnerable assets,
  public-key assets already deprecated but still quantum-vulnerable (RSA < 2048), what is already
  migrated, and hybrids.
- **Excluded**: purely classical breakage (MD5, SHA-1, 3DES, RC4, TLS 1.0/1.1, HMAC) and assets rated
  `ok` by name (AES-256, SHA-256, TLS 1.3). Replacing HMAC-SHA1 with HMAC-SHA-256 is not a PQC
  migration and must not move this number. (Before v1.29.63 the denominator included every weak
  asset, so a classical-only finding lowered "migration readiness" and fixing it raised it.)

**Properties.**

- Adding a quantum-vulnerable asset lowers it; migrating one raises it; converting a hybrid to a
  finished PQC asset raises it. Pinned by tests.
- Deleting an asset from the inventory always changes a ratio of this kind. The tool cannot prevent
  that; it reports the numerator and denominator beside the percentage so a reader can see what was
  counted, and the report never prints the percentage without them.
- **Across the formula change.** Exports carry `progress_formula: 2` and stored scan rows carry `pf: 2`.
  Where two numbers written by different formulas would meet, the tool refuses to present the
alternative as progress: the scan comparison shows "not compared" instead of a delta, and a stored row
  written before the change is marked `*` with a note rather than read against a newer one. The printed
  report labels the pair "formula 2" so a saved report and a new one are distinguishable by eye. The
  dashboard and the landing ring show one analysis at a time and hold no earlier formula, so there is
  nothing to compare there.

---

## 8. The readiness map

The readiness map draws two rings over the assets of one document:

- **Inner ring**: the status the classifier gave each asset — one of `vulnerable`, `weak`, `review`,
  `ok`, `pqc`, `hybrid`.
- **Outer ring**: the asset type the document declares (algorithm, certificate, key, key material,
  cipher suite, protocol, asset).

**Arithmetic.** Each asset row has exactly one status and one type, so the categories are mutually
exclusive by construction and exhaustive over the rows drawn. A segment's angle is
`2π · count / total`, with `total` the number of unique asset rows, so the inner wedges sum to 2π and
the outer wedges inside each status sum to that status's wedge. A status the page has no word for is
still drawn (grey, with the token it came in) rather than dropped, so a new class cannot silently
vanish from the chart. Counts are unique rows, not raw findings; the caption prints both.

**What it does not cover.** It is a picture of one document, not a score, and it averages nothing
across documents.

**Tests.** `every row has exactly one status and the counts sum to the total` in
`tests/math-derivations.test.js`; rendering is covered by `tests/pages.test.js`.

---

## 9. Confidence and limits

Every ranked asset carries a confidence level and a list of limits. The rule is: *a fact the document
did not supply is recorded as missing, and a confidence is printed only for the facts that carry it.*

**Levels.**

- **high**: every fact the rank depends on is stated by the document (role, size, location, whole-asset
  match) **and** the lifetime that decides the rank is a value the user supplied (or the rank does not
  depend on a lifetime).
- **medium**: the rank is sound but one input is missing or inherited — no key size (`no-size`), a
  composite asset matched on one part (`composite`), a role taken from a suite name (`suite-name`), or
  **the data-set default lifetime** (`default-lifetime`).
- **low**: the document gives no location (`no-location`), or the usage role was guessed from the name
  (`role-guessed`) or is not stated (`role-not-stated`).
- **not claimed**: the asset carries no priority (`not-ranked`) or no rule matched (`no-rule`).

**The `default-lifetime` rule.** The rank of a key-exchange or encryption asset turns on its data
lifetime plus Y against Z. When that lifetime is the data set's default because the user never set one,
the rank rests on an assumption, and a confidence saying "every fact this score depends on is stated by
the document" would be false. Those rows are capped at **medium** and the note says which input to fill
in. Signature rows are unaffected (their rank does not use a lifetime), and a row where the user did
enter a lifetime keeps its level.

**Limits** are short, coded statements printed under the reason: `name-only`, `role-guessed`,
`role-not-stated`, `no-size`, `composite`, `no-location`, `rule-not-deployment`, `no-rule`.

**Tests.** `tests/evidence-gate.test.js` (every ranked row has a level, a note and at least four
supporting facts; no row claims a fact the document does not state) and
`the default lifetime caps confidence at medium` in `tests/math-derivations.test.js`.

---

## 10. Where each formula is tested

| quantity | test |
|---|---|
| Mosca inequality, boundary, units | `tests/math-derivations.test.js` |
| Mosca X reads the per-asset lifetime | `tests/math-derivations.test.js` |
| Shor table and closed forms | `tests/math-derivations.test.js`, `tests/equations.test.js` |
| Shor row selection (exact row, bound) | `tests/math-derivations.test.js` |
| Grover table | `tests/equations.test.js` |
| Classical strength table and brackets | `tests/math-derivations.test.js`, `tests/equations.test.js` |
| Quantum-effective strength | `tests/math-derivations.test.js`, `tests/equations.test.js` |
| Priority decision table and invariants | `tests/math-derivations.test.js`, `tests/priority.test.js` |
| Crypto-agility score | `tests/math-derivations.test.js`, `tests/agility.test.js` |
| Readiness percentage | `tests/math-derivations.test.js`, `tests/analyze.test.js` |
| Readiness map categories | `tests/math-derivations.test.js` |
| Confidence and limits | `tests/evidence-gate.test.js`, `tests/math-derivations.test.js` |

---

## 11. Open items

- The classical strength of a size between two SP 800-57 rows is a bracket, not a figure. If NIST
  publishes a table that covers more sizes, the bracket can be replaced by the row.
- The change-effort, sensitivity and impact steps in the priority function are policy multipliers.
  They are documented here and named in every reason sentence, but they are not derived from a
  published model, and the report does not present them as if they were.
- The scaled gate counts for unlisted key sizes carry about 11% error against the paper's own
  adjacent rows; they are labelled "scaled" and are not presented as the paper's figures.
