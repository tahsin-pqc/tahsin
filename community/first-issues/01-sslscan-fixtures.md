parsers: prove the sslscan parser with real fixtures

**Labels:** `good first issue`, `parsers`, `testing`

## Why this exists

`src/parsers.js` says in its header comment that it parses "openssl / testssl / sslscan text", the scan heuristic in the same file matches `sslscan`, and the interface names it as a supported input. But there is no sslscan fixture in `tests/fixtures/`, and `docs/readiness-limits.md` lists it under "Not tested":

> sslscan output, Open Quantum Safe samples, CBOM output from scanners other than CBOMkit, and testssl.sh versions other than 3.3dev.

So the project claims an input format it has never run. Either the claim is true and needs a fixture to keep it true, or it is false and the docs and the parser comment must change. Both outcomes are useful; guessing is not.

## What to do

1. Generate real sslscan output. Run it against a host you control, for example `openssl s_server` on `127.0.0.1`, and record the exact command, the sslscan version and the date. Do not scan hosts you do not own. Three runs are more useful than one: a modern TLS 1.3 server, a server still offering TLS 1.0/1.1, and a server with a weak certificate (RSA 1024 or SHA-1).
2. Save them under `tests/fixtures/` with names that say what they are, and add an entry for each in `tests/fixtures/SOURCES.md`: source, command, version, date, and one sentence saying what the file proves.
3. Write `tests/sslscan.test.js` that asserts what the parser must produce for each fixture: the number of assets, the specific algorithms found, and, for the weak server, that the expected P0 items appear. Assert on the real names, not on a count alone.
4. Run the tests. Fix what is genuinely broken in the parser. If a finding is wrong, say in the issue which line of sslscan output produced it and what the parser did with it.
5. If, after the work, the parser reads sslscan output correctly, remove the sslscan line from `docs/readiness-limits.md` and say in the pull request which fixture now proves it. If it does not, keep the line and change it to say what specifically fails.

## Files involved

- `src/parsers.js` (the text-scan path, `parseSource0`)
- `tests/fixtures/SOURCES.md` (provenance for every fixture)
- `tests/sslscan.test.js` (new)
- `docs/readiness-limits.md` (the claim you are testing)

## Acceptance criteria

- [ ] At least two real sslscan fixtures committed, with command, version and date in `SOURCES.md`
- [ ] Each fixture has a licence note; sslscan output is data, so say whose tool produced it and that the content is a scan of your own host
- [ ] `tests/sslscan.test.js` fails if the parser stops finding the algorithms in the fixtures
- [ ] `npm test` passes, and the output is pasted in the pull request
- [ ] The `docs/readiness-limits.md` line is either corrected or justified in one sentence
- [ ] No real hostname, IP address or certificate from anyone else's infrastructure is in the fixtures; use `localhost`, `127.0.0.1` and self-signed throwaway certificates

## What this is not

Not a request to add sslscan-specific code for its own sake. If the generic text-scan path already reads it, the deliverable is the proof, not a new module. If it does not, the deliverable is the smallest fix that makes the fixtures pass and the reason it was needed.
