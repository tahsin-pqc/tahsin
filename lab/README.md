# Migration Lab result format

One run of one named operation, recorded so that someone who was not there can check it: what was tested,
the source and target configuration, the environment, the pinned build, the exact command, every raw
observation, the timing distribution when a benchmark ran, what was not tested, and a content hash over
all of it. Machine-readable JSON, plus a self-contained page a person can read offline.

This directory is the schema and the runner. It is not the Lab's compatibility checks: those register an
operation in the same shape and need no change here (see [Adding an operation](#adding-an-operation)).

```
node lab/run.js --list
node lab/run.js --op ml-dsa-65.sign --repeat 500 --warmup 50 --out lab/examples/ml-dsa-65-sign.json --render lab/examples/ml-dsa-65-sign.html
node lab/verify.js lab/examples/ml-dsa-65-sign.json
node lab/render.js lab/examples/ml-dsa-65-sign.json --out page.html
node lab/schema.js --check          # the committed schema.json is what the generator writes
```

| file | what it is |
|---|---|
| `schema.js` | the field description; the validator and the published `schema.json` are both generated from it |
| `schema.json` | JSON Schema (2020-12) for other tools; written by `node lab/schema.js --write` |
| `result.js` | sealing, hashing, percentiles, and the verifier |
| `operations.js` | the named operations the runner can measure |
| `run.js` | the benchmark runner |
| `verify.js` | the verifier command |
| `render.js` | the readable page and the text summary |
| `examples/` | real runs, produced by `run.js`, kept so the format has working instances |

## The format

`format` is `tahsin-lab-run/1`. A change of meaning bumps it. Unknown fields are refused everywhere except
`operation.subject`, `config.*.details`, `observations[].detail` and `extensions`: adopter data goes in
those, not in new top-level keys.

| field | what it records |
|---|---|
| `run_id` | `lab-` and the first 12 hex of the hash of everything except the hash and the id: a second tripwire, derived, not chosen |
| `generated_at`, `started_at`, `finished_at` | when the file was written, and the span the measured iterations took |
| `tool` | the program that wrote it, its version, the git commit, and whether the checkout was dirty |
| `operation` | `name`, `kind` (`benchmark` or `compatibility`), a one-sentence `description`, and `subject` (algorithm, sizes, standard, inputs) |
| `config` | `source` and `target`, each a `label` a person reads and `details` a tool reads: where the migration starts and where it goes |
| `build` | every file whose bytes were pinned, with sha256 and size, plus the library and tool versions |
| `environment` | OS, CPU model, visible logical cores, memory, node and OpenSSL versions |
| `commands` | the exact argv that produced the result, with its working directory and exit code |
| `repeat` | `count` measured iterations and `warmup` iterations run but not recorded |
| `observations` | every iteration raw: `iteration`, `ok`, `duration_us` for a benchmark, `expected` and `observed` for a compatibility attempt, plus an optional `detail` |
| `timing` | `null` for a compatibility run; for a benchmark the samples in the order they were measured and the distribution over them |
| `not_tested` | what this run did not cover. A result with an empty list is refused |
| `notes`, `extensions` | free text, and adopter-specific data; both are hashed with the rest |

### Timing

Wall-clock microseconds per iteration, measured with `process.hrtime.bigint()` around the operation only.
Setup (key generation, key import, signing a fixture) runs once, outside the measurement, and the warmup
iterations are run but not recorded.

The distribution is recorded, not just a mean: every sample, plus `min`, `max`, `mean`, `stdev` (sample form,
n-1) and `p50`, `p90`, `p95`, `p99` by **nearest rank** over the sorted samples. Nearest rank means the
number shown is a sample that was actually measured, never an interpolation, so a reader can find it in the
raw list. A mean alone hides exactly what a migration decision cares about: the tail.

## What the hash covers, and what it does not

`hash.value` is SHA-256 over the format line and the canonical JSON of the whole file except the `hash`
object: sorted keys, no whitespace, UTF-8. That is the same canonicalisation `pqcheck` uses for its signed
reports (`cli/lib/util.js`), so a result and a report hash the same way.

It shows the file has not changed since it was sealed. It does **not** show the measurement is true: anyone
can build a result with any numbers in it and seal it, because the sealing code is in this repository. What
the verifier adds is that the three records of the same measurement have to agree, so an edit that is
resealed still shows:

- `repeat.count`, `observations.length` and `timing.samples.length` must be the same number;
- `timing.samples` must repeat `observations[].duration_us`, in order;
- `timing` must be exactly what nearest-rank percentiles give for those samples;
- `observations[].ok` must equal `expected === observed` on every compatibility attempt;
- `run_id` must be derived from the rest of the file.

For tamper evidence against someone who can run the tooling, record the hash somewhere else and pass it
back in: `node lab/verify.js RESULT.json --expect-hash <sha256>`. The hash in a commit message, a release
note or a report's evidence list turns "the file verifies" into "the file is the one that was published".

`--check-build` re-hashes the pinned files in the checkout and reports drift, so a result can be tied to the
bytes that are here now. A signature is deliberately not part of this format: `pqsign.js` and
`cli/lib/report.js` already sign artefacts with ML-DSA-65, and a Lab result that needs a signer should be
wrapped by that path rather than grow a second one.

## The verifier

```
node lab/verify.js RESULT.json [--expect-hash HEX] [--check-build] [--json] [--quiet]
```

Exit 0 verified, 3 not verified, 2 usage or unreadable file. Each check is printed with its name, so a
failure says which record disagrees. The names are `format`, `required_fields`, `hash`, `run_id`,
`expected_hash`, `timestamps`, `counts`, `iterations`, `timing_matches_observations`, `distribution`,
`kind_shape`, `expectation`, `not_tested`, `build_files`.

## Adding an operation

An operation is a plain object in `operations.js`, or one passed to the runner by whoever builds the Lab:

```js
'lab.check.tls13-hybrid': {
  kind: 'compatibility',
  description: 'A TLS 1.3 server offering X25519MLKEM768 must complete a handshake with the client under test.',
  subject: { group: 'X25519MLKEM768', protocol: 'TLS 1.3' },
  build: ['vendor/noble/tahsin-dsa.bundle.js', '@node'],   // '@node' pins the interpreter that ran
  config: {
    source: { label: 'TLS 1.3, X25519 only', details: { group: 'x25519' } },
    target: { label: 'TLS 1.3, hybrid X25519MLKEM768', details: { group: 'X25519MLKEM768' } }
  },
  defaults: { repeat: 5, warmup: 0 },
  not_tested: ['one client build, one server build: no matrix of versions'],
  setup: () => ({}),                                  // runs once, not measured
  run: (state, i) => ({ expected: 'handshake', observed: 'handshake', detail: 'client hello group sent' })
}
```

`setup` runs once outside the measurement. `run(state, i)` is measured for a `benchmark` and recorded for a
`compatibility` attempt, where it returns `{ expected, observed, detail }` and the runner sets
`ok = expected === observed`. A check that throws is recorded as an observation (`observed: 'error'`), not a
crashed run, so a failing check still produces a verifiable result. `repeat` defaults to 100 for a benchmark
and 2 for a compatibility run; `--repeat` and `--warmup` override it. Extra `--not-tested "text"` and
`--note "text"` arguments are appended to the operation's own lists.

## Adopting it from the Lab

1. **Produce results with the runner.** `run.js --op NAME --repeat N --out FILE`. Nothing else is needed to
   get a sealed, verifiable result.
2. **Validate against `lab/schema.json`** if the result is produced by something else (another language, a
   browser build): it is plain JSON Schema 2020-12, generated from the same description the Node validator
   uses.
3. **Verify at build time.** `node lab/verify.js FILE` exits 3 on a tampered or inconsistent file, so a page
   generator can refuse to publish a result that does not verify, the same way `check-repro.js` refuses a
   stale page.
4. **Render, do not re-describe.** `render.js` writes the page from the JSON. A page that prints numbers it
   computed itself is a second source of truth that can disagree with the record.
5. **Keep examples.** `lab/examples/` holds real runs; `tests/lab.test.js` verifies every file there, so a
   format change that orphans them fails the suite.

## Not in scope here

The compatibility checks themselves, the Lab page and its copy, and signing. This is the record and the
runner: what a Lab result is, how it is produced, and how anyone can check it.

Part of Tahsin. MIT.

## One result format, and the two caveats that travel with every result

Every run — a benchmark or a compatibility matrix — is written as `tahsin-lab-run/1` and sealed. The compatibility harness was written to its own JSON first; `lab/compatibility/to-lab-run.js` converts a matrix result into the lab format (kind `compatibility`, one observation per attempt, expected and observed outcome, no timing block) so there is one schema to verify, one verifier, and one place the caveats live. The matrix JSON stays as the raw evidence it was produced from, and the converted run records its SHA-256 in `extensions.compatibility.source_result_sha256`.

Two things a reader must know before quoting a number or an outcome from a result:

- **`dirty: true`** means the checkout had uncommitted changes when the run started. The commit recorded in `tool.commit` then does not reproduce the run: the bytes that ran were the working tree, not that commit. A result with `dirty: true` is evidence of what this machine did at that moment, not of what the commit does.
- **Shared-container timing.** The benchmark numbers come from a container shared with other work, not from a quiet machine. Treat them as an upper bound on what the operation costs, not as a measurement of the hardware, and never as a comparison between machines. A compatibility run makes no timing claim at all; its `timing` is `null` by construction.

What each kind of result is allowed to claim:

- **static check** — read the code, said what it found; nothing ran.
- **modeled simulation** — computed an outcome from a model; nothing ran.
- **executed compatibility test** — started real processes and recorded what they did. This is what `lab/compatibility` produces, and its results say `evidence_kind: executed`.
- **measured benchmark** — ran the operation N times and recorded the distribution. This is what `lab/run.js` produces for a benchmark operation.
- **production validation** — observed a real deployment. Not built, not claimed anywhere.

Nothing in this lab may describe a static check or a simulation as an executed test. A scenario the installed library cannot run is recorded `not_tested` with the reason, never `pass`.
