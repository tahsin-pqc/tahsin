# tests/lab: checks that are not part of `npm test`

`npm test` has to pass on a clean checkout with nothing installed but Node. That is the command a
reviewer runs first, and a red badge beside a security tool is the cheapest negative signal available.

The two files here need something a clean checkout does not have: a Zig toolchain, to compile
`cpp/classify.cpp` into `classify.wasm`. They used to run inside `npm test` through a `pretest` hook
that built the artifact, which meant the documented test command silently required
`pip install ziglang==0.17.1`, and a machine without it failed four parity tests on a missing file.

## What is here

- `wasm.test.js` compares the compiled classifier against the JavaScript one: fixed tricky names, a
  corpus drawn from the fixtures, 20,000 seeded random names, and the over-length code path.
- `build-wasm.test.js` holds the build script itself: it names the pinned install line when the
  toolchain is missing instead of throwing a stack trace, and it writes nothing in that case.
- `rust-core-parity.test.js` compares `rust/core.wasm` (the reader ported to Rust, `rust/core-wasm`)
  with `src/parsers.js` and `src/core.js`: every document under `tests/corpus` and `tests/fixtures`,
  seeded mutations of them, 3,000 generated algorithm names, and probes for the places a
  general-purpose regex engine differs from JavaScript. It needs a Rust toolchain instead of Zig; see
  `RUST-CORE-NOTES.md` for what it measured.

## Running them

    npm run test:wasm        # builds classify.wasm first, then runs both files
    npm run build:wasm       # only the build, with --force to rebuild regardless of timestamps
    npm run test:wasm:rust   # builds rust/core.wasm, then runs the Rust parity test
    npm run build:wasm:rust  # only that build

The build is skipped when `classify.wasm` is newer than everything under `cpp/`, so repeated runs are
free. `npm run verify` still builds the wasm and runs these, because that command is the full local
check and is allowed to need the toolchain.

## Why the wasm exists at all

It is a parity experiment: the same classifier in C++ as in JavaScript, to show the JavaScript one is
not the only reading of the rules. Nothing on the site loads it; `verify.html` lists it among the files
at the repository root that are outside the signed set. If it is ever wired into a page, these tests
come back into `npm test` with it, because then a parity break would be a shipping defect rather than a
lab result.
