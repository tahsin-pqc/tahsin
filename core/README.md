# tahsin-core

The C++17 engine that will be the single source of truth for analysis, with the Python CLI and
(later) the browser build calling it, so the same input cannot give two different answers.

## What exists today

- `include/tahsin/json.hpp` — a small dependency-free JSON reader (objects, arrays, strings with
  escapes and surrogate pairs, numbers, bools, null). No third-party library.
- `include/tahsin/cbom.hpp`, `src/cbom.cpp` — CycloneDX CBOM reader. It reads what the document
  says: name, bom-ref, asset type, primitive, crypto function, parameter set, first evidence
  location. A component without `cryptoProperties` is skipped, not guessed at.
- `src/main.cpp` — `tahsin-core <cbom.json>` prints the JSON contract `cbom-assets/1`.
- `include/tahsin/expand.hpp`, `src/expand.cpp` — splitting composite names (cipher suites and
  signature algorithms) into their parts, a port of the splitter the site and the CLI run
  (`src/suites.js`), which the parity test checks this port against name by name.
  Both paths read the same names the same way: `TLS 1.2` becomes `ECDHE`, `RSA`, `AES-128`,
  `SHA-256`, and the static-RSA suite becomes `RSA`, `3DES`, `SHA-1`. TLS 1.3 style names with no
  `WITH` clause are handled too.
- Certificate assets follow their `signatureAlgorithmRef` and `subjectPublicKeyRef` bom-refs,
  falling back to the name written inline when a reference is missing.
- `tests/test_parity_cbom.py` — pytest, 34 cases (1 xfailed). The reference is the engine the site
  and the CLI run, through `core/tests/cbom-assets.js`: full asset parity on `sample-cbom.json`
  (19 assets, same order, same locations); the same parity on a TLS 1.3 style fixture; every cipher
  suite the fixtures carry split the way `src/suites.js` splits it; algorithm components keeping the
  name the document gives them, in document order; a certificate resolving both references; and a
  non-CBOM file reported as `no-components` with zero assets rather than invented output. An unbuilt
  core skips; a missing reference fails.

## Input limits (untrusted files)

The reader fails closed with a clear error (stderr, JSON `error`, exit 1) instead of crashing or
truncating: input over 8 MiB, nesting deeper than 64, more than 100000 elements per array or members
per object, a string or key over 1 MiB, a numeric literal over 64 characters or not finite, duplicate
object keys, and truncated or malformed JSON. Limits are the `tahsin::Limits` struct in `json.hpp`.
`tests/test_limits_cbom.py` covers each class.

## Build and test

    cmake -S core -B core/build -DCMAKE_BUILD_TYPE=Release
    cmake --build core/build -j
    python3 -m pytest core/tests -q

## What is not here yet

What the core reads, and what it deliberately skips: only the three asset types the analysis
understands (algorithm, certificate, protocol). Key material, implementations and anything else in
the document are not assets here, and the engine the site runs skips them too.

Classification, priorities, exposure timeline, crypto domino, HNDL overlap, capacity simulator,
clarity score, hybrid and compliance readiness, P0-P3 output, and the Python CLI calling this core
instead of its own logic. Those are the next slices; nothing above is claimed as working until a
test covers it.
