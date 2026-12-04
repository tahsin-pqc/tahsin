# tahsin-pro — local Python CLI (experimental, not used by the website)

This directory is the Python project the project's owner sent on 2026-12-01, vendored as-is for
reference and future server-side work. **The website (index.html) does not run any of this code**;
it is a static, browser-only tool. Nothing here is deployed anywhere.

Status (honest):

- Its 11 unit tests pass (`python3 -m unittest discover -s tests`, stdlib only, Python 3.10+).
- The upstream FastAPI service, its Dockerfile and the `push`/`keys` commands were removed: nothing runs
  or needs a server, and it was never run or production-hardened. This is now a local CLI only
  (`python -m tahsin analyze|discover`). `analyze` rejects files over 2 MB (checked before reading),
  more than 20 files, and prints a one-line error instead of a traceback.
  A network service would need a new design (auth, limits, TLS, pinned deps); the original design notes stay in `README-original.md`.
- The discovery agent (`tahsin/discovery.py`) performs network scans only when explicitly invoked
  with `--i-have-authorization`. It has not been run from this repository.
- `data/regulations.json` was a placeholder upstream and has been filled from the website's
  regulation data (`src/regs.js`) with the same verified/partial/unverified semantics.
- Plan limits ("free/pro/enterprise") and billing TODOs in the code are placeholders for a possible
  future paid tier. No paid tier exists or is deployed.

What the website did take from this project (ported to JavaScript with tests):

- Cipher-suite / signature-algorithm decomposition (`algorithms.py expand()` → `src/suites.js`).
- Run-to-run scan comparison (`history.py diff_runs()` → `src/compare.js`, via exported JSON).
- CSV formula-injection protection was already present in the website (`src/util.js csvCell`).

The original upstream README is kept verbatim in `README-original.md`.
