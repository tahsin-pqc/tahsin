# The reader in Rust: what was ported, what it costs, what it proves

Branch `poc/rust-core-wasm-2026-12-20`. Nothing here is wired into a page, a build, or a release. The
JavaScript readers still run every page, and the flag that would switch them off is off.

The rank port that came before this proved parity but only moved 1.4% of the pipeline, so speed was
never the argument. This one is about the boundary where the tool touches a file it did not write:
`src/parsers.js` reads a CBOM, a scanner report or a config supplied by the organisation being assessed,
and `src/core.js` applies the rule table to whatever came out. Those two modules are now in Rust
(`rust/core-wasm`), compiled to WASM, with the JavaScript kept as the oracle.

## What is ported

| JavaScript | Rust | Notes |
| --- | --- | --- |
| `parsers.parseSource` (CBOM both dialects, nmap XML, testssl JSON and text, openssl/sslscan text, JWKS, JWT audit, plain lists, input hygiene) | `parsers::parse_source` | complete |
| `parsers.validateCbom`, `validateIbmCbom`, `countAssets` | `parsers::validate_*` | complete |
| `parsers.textScan` / `textScanLine` / `createTextScan` | `parsers::text_scan` | complete |
| `parsers.nmapScan` + the XML tokenizer | `parsers::nmap_scan`, `xml_tree` | complete, including the node/depth limits |
| `core.classify`, `classify0`, `rsaSize`, `family` | `core::Engine::classify` | decisions only; see "the strings" below |
| `core.parse` (the CBOM walk) | `core::walk_cbom` | complete |
| `x509.js` (PEM certificates) | **not ported** | `parse_source` returns `mode: "delegate"`, the JS side reads it |
| `confscan.js` (TLS and SSH configs) | **not ported** | the shim tests the two predicates first and hands those inputs back |
| `stream.js` (the streaming reader) | **not ported** | it is a line pump around `textScanLine`; the line function itself is ported |

Three of the nine input modes still parse in JavaScript. That is the honest hole in the memory-safety
claim: a PEM or a config file reaches the same untrusted-input boundary and is still read by JS. Porting
those two modules is the next step, not a detail.

## The boundary

Rust decides, JavaScript explains. `classify` returns `{status, sev, ruleIds, cls, family, pqStatus}`;
`src/wasm-core.js` looks the rule ids up in the rule table and rebuilds the object the rest of the code
already expects, including `standard` from `META`. The ~9 KB of Arabic and English explanation text
(`why`/`fix` in `src/core.js`) never crosses the boundary.

To make that possible, `src/core.js` exports its rule table: `api = { ..., RULES: R }`. One name added
to one object. It changes the bundle bytes, so it needs the normal release path like any other change.

## Parity, measured

`npm run test:wasm:rust` builds `rust/core.wasm` and runs `tests/lab/rust-core-parity.test.js`.
`node rust/parity.cjs <wasm>` runs the wider harness with per-case diffs.

Corpus: every JSON/TXT/XML/conf/MD file under `tests/corpus` and `tests/fixtures`, `sample-cbom.json`,
`sample-scan.txt`, `tahsin.cdx.json`, 30 hand-written edge cases (empty, binary, 2 MB oversize, 900-deep
JSON, doctype bombs, broken XML, JWTs, secrets, Arabic, emoji, 9,000-character lines), 600 seeded
mutations of the real corpus, 26 probes aimed at the places a general-purpose regex engine differs, and
3,094 algorithm names (the repository's tricky list plus 3,000 seeded generated ones).

| Build | `parseSource` (768 inputs) | `classify` (3,094 names) | `core.parse` (792 inputs) |
| --- | --- | --- | --- |
| own engine (`rust/core.wasm`) | **0 differences** | **0** | **0** |
| `regex-lite` backend | **0 differences** | **0** | **0** |
| `regex` crate backend | 10 differences | 0 | 0 |

The 10 differences are all the same cause: JavaScript's `\b` and `\w` are ASCII, the `regex` crate's are
Unicode-aware by default. `SHA-256تش` finds the token in JS and not in the crate build; a secret next to
an Arabic letter is found by one and not the other; a JWT after Arabic text likewise. With
`default-features = false` the crate refuses `(?i)` at all ("Unicode-aware case insensitivity matching is
not available"), and with `(?i-u)` it refuses the patterns ("pattern can match invalid UTF-8"), so an
ASCII-exact crate build means `regex::bytes` and a second conversion layer. That is the divergence risk
in concrete form: not a hypothetical, ten inputs out of 768.

One more divergence was introduced by my own optimisation and caught by the test, not by reasoning: a
first-character prefilter that skipped a start position for `SHA-256` because the class was `{s,h,a}` and
the text had `S`. It is fixed (the filter folds the way the matcher does). It is also the exact class of
bug a hand-written matcher route is exposed to.

## Size, measured

Release build, `opt-level = "z"`, LTO, `codegen-units = 1`, panic abort, strip. Same source, only the
pattern backend differs.

| Build | `.wasm` | gzip | vs own |
| --- | --- | --- | --- |
| own engine (no regex dependency) | 185,330 B | 82,521 B | — |
| `regex-lite` 0.1 | 238,692 B | 104,527 B | +53.4 KB (+29%) |
| `regex` 1.x, default features | 1,003,093 B | 352,396 B | +817.8 KB (+441%) |

For scale: the whole shipped JS bundle is 378 KB and `classify.wasm` is 48 KB. The `regex` crate alone is
more than twice the entire current bundle.

A separate probe with only the 28 rule-table patterns and no reader code measured the same shape:
`regex` with `RegexSet` 547 KB, `regex` with `std` only 286 KB, `regex-lite` 86 KB, no regex 64 B.

## Speed, measured

One core, one file, repeated; Node 22 on the same machine, the JS oracle through V8's regex engine.

| Input | JS | own engine | `regex-lite` | `regex` crate |
| --- | --- | --- | --- | --- |
| `tests/fixtures/testssl-example.com.txt` (26 KB, 442 lines) | 5.4–6.0 ms | 118 ms | 184 ms | 33 ms |
| `tests/corpus/cbom/cbomkit-kafka.json` | 0.26 ms | 8.0 ms | 8.9 ms | 15.1 ms |
| 25 KB plain list, 3,000 names | ~2 ms | 151 ms | — | — |

The port is 3–30× slower than the JavaScript it replaces, and that is the finding that matters most for
any decision to ship it. The cause is identifiable: the own engine is a backtracking interpreter, so a
pattern like `[A-Za-z0-9]{1,64}WithRSA` costs up to 64 continuation calls at every start position, and
every `classify` call runs 21 rule patterns plus three whole-string rewrites. V8 compiles the same
patterns to a fast automaton. The crate builds are faster than the own engine but still behind JS here,
because the adapter converts `&[char]` to `String` and collects captures for every match; a tuned
adapter would close most of that gap, and a tuned own engine (a real DFA, or literal prefilters) would
too, but neither is done.

Nothing in the current corpus is slow enough to freeze a tab for a 26 KB file. At the tool's 2 MB pasted
cap it would be seconds, not milliseconds, and that is where the JS path has to stay available.

## The three questions that were asked

**1. Regex: the crate, or hand-written matchers.** Measured above. The crate costs 4.4× the module size
in its default configuration and 1.3× as `regex-lite`, and the full crate still cannot run three of the
52 patterns (`hmac[-_ ]?sha-?1(?!\d)`, `rsa[-_ ]?(\d{3,5})(?![0-9])`, `(?:pke|rsaencryption|key)[ -]{1,3}(\d{3,5})(?![0-9])`)
without the lookahead stripped and re-checked by hand, nor `\u001b` without being rewritten, nor `(?i)`
without a feature decision. So the crate does not remove the hand-written part, it moves it: three
lookaheads, two escape rewrites and one flag decision, plus 10 real divergences from Unicode `\b`/`\w`
that then need their own compensation. The "fewer places to be subtly wrong" argument for the crate does
not survive that.

The recommendation is `regex-lite` if a dependency is acceptable (exact parity, 238 KB, a real engine,
ASCII semantics by default, and the fastest route to a maintainable port), and the own engine if
dependency-free is a requirement (185 KB, exact parity, 450 lines to own forever, and the performance
work still to do). The full `regex` crate is the worst of the three on this evidence.

**2. The bilingual strings.** They stay in JavaScript. Moving them would put ~9 KB of Arabic and English
into the WASM (a few KB after compression) and would split the text from `report.js`, which formats it,
for no benefit: the strings are presentation, and presentation is already in JS. The cost of keeping them
is one lookup (`RULES` by id) per classified asset, which is what `src/wasm-core.js` does.

**3. `src/engine.js`.** It is dead as product code and not dead as a file:

- Not in `build.js`'s module list, not required by `src/index.js`, not referenced by any page. Its own
  header says "UNUSED / LEGACY".
- It is a second implementation of the same pipeline with a different readiness formula:
  `100 * (ok + pqc + 0.5 * hybrid) / n` against `core.js`'s `100 * pqc / (vulnerable + weak + pqc + hybrid)`.
  Two different numbers under the same word.
- `tests/registries.test.js` requires it and compares its regulation registry against `src/regs.js` and
  against `evidence-pack.html`. That is the only thing that reads it, and it is a real check: three
  copies of the same registry, compared entry by entry.

So: safe to delete for the product, not safe to delete blindly, because the test that reads it would
then compare two registries instead of three and would still pass. Deleting it means deciding what
happens to that third comparison. Not done here, and not to be done without the user's word.

## What shipping it would touch

- **CSP.** A page that compiles WebAssembly needs `'wasm-unsafe-eval'` in `script-src`. `csp.js` already
  has the mechanism (`opts.scriptExtra`), `gen-pages.js` already passes it for `sql.html` (sql.js), and
  `tests/sql.test.js` already asserts it there. So it is a per-page opt-in, not new machinery: today only
  `index.html` carries the inlined reader.
- **Delivery.** Two options, both real. Fetch `tahsin-core.wasm` from the same origin: `connect-src` in
  every page already includes `'self'`, so no policy change beyond the above, and the file is cached
  separately from the page. Or inline it as base64 in the page: no second request, but 185 KB becomes
  ~247 KB of base64 in a page that is already 546 KB, and it still needs `'wasm-unsafe-eval'` to compile.
- **The signing chain.** Every published file has a SHA-256 in `SHA256SUMS.txt`, an ML-DSA-65 signature
  and a place in the chained hash log; `verify.html` counts every served file. `hash-assets.js` collects
  pages, the scripts they load, fonts, images, the two ES modules, the sitemap and `vendor/` — a new
  root-level `.wasm` is not in any of those categories, so it would appear on the verify page as an
  unsigned file until the collector, the manifest and the signing step know about it. `classify.wasm` is
  listed on the verify page as a test-only file for exactly this reason.
- **`api.html`** loads `tahsin.mjs` as a module rather than inlining; it would need the fetch path, not
  the base64 one.

## Rebuilding and re-running

    npm run build:wasm:rust      # cargo build + copy to rust/core.wasm
    npm run test:wasm:rust       # build, then the parity test in tests/lab
    node rust/parity.cjs rust/core.wasm          # the wider harness, per-case diffs
    node rust/parity.cjs rust/core.wasm --verbose

The alternative backends, for the size and parity tables above:

    cd rust/core-wasm
    cargo build --release --target wasm32-unknown-unknown --features backend-regex-lite
    cargo build --release --target wasm32-unknown-unknown --features backend-regex

`rust/core-wasm/src/bin/check.rs` compiles every pattern and runs one input through each entry point on
the host, which is how a pattern the crate backend cannot compile gets a readable error instead of a
WASM trap.

## Tested, read, untested

- **Tested:** parity of `parseSource`, `classify` and `core.parse` on the corpus above, for three
  backends; the flag-off fallback; the three delegated modes; the wasm build and the parity test through
  `npm run test:wasm:rust`; sizes of three real builds; timings on three inputs.
- **Read, not run:** `src/x509.js` and `src/confscan.js` (out of scope, delegated); the rest of the
  repository's test suite against this branch (only the new test was run; `src/core.js` gained one
  exported name, which the bundle-hash tests will see).
- **Untested:** any browser. All timings and parity runs are Node with the same V8 the site runs on, but
  no page was loaded, so the CSP change, the fetch path and the base64 path are designed, not proven.
  No mobile device. No 2 MB input end to end. No concurrency (the module is single-instance, one buffer).

## Open decisions

1. Dependency or not: `regex-lite` (238 KB, exact, maintained elsewhere) or the own engine (185 KB, exact,
   maintained here).
2. Whether the performance cost is acceptable with the JS path behind the flag, or whether the engine
   needs an optimisation pass before this is wired anywhere.
3. Whether `x509.js` and `confscan.js` are ported too, since without them the memory-safety argument
   covers six of nine input modes.
4. What happens to `src/engine.js` and the third registry comparison in `tests/registries.test.js`.

## Test status on this branch

`npm test` on a clean `main`: 939 pass, 0 fail. On this branch: 912 pass, 17 fail. Every failure is the
repository's own "this tree changed and has not been regenerated and signed" gate, not a behavioural
break:

- 50, 52, 54, 90, 696, 697, 776 — the signed release manifest, the verify bundle and `SHA256SUMS.txt`
  describe the previous bytes. `src/core.js` gained one exported name, so the bundle and every page that
  inlines it changed.
- 306, 506, 535, 539, 572, 773 — generated pages carry the previous nav, footer and CSP hashes.
  Regenerating (`node build-esm.js && node build.js && node gen-pages.js && node hash-assets.js`) fixes
  these mechanically.
- 287, 642 — the proof and the signature verify only for the signed tree. These need the release action
  (the ML-DSA signing key), which is the user's to approve, so this branch deliberately does not run it.
- 825 — the new paths (`rust/`, `src/wasm-core.js`) are not declared as published or as
  served-outside-the-signature yet. That declaration is part of wiring the reader in, not of the port.
- 13 — `tests/claims.test.js`, which reads the same generated pages.

The parity test itself passes (`npm run test:wasm:rust`: 3 of 3), and so does `tests/build-secrets.test.js`
(9 of 9) after the probes in the harness were assembled from parts the way that test's own samples are.
