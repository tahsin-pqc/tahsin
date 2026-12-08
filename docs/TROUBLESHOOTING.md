# When something fails

Every message here is the one the tool actually prints. Find yours, read what it means, and run the
fix. If a message is not here, it is a defect worth reporting: open an issue with the command, the
full output, and the version line from `pqcheck version`.

## Running the CLI

| Message | What it means | Fix |
|---|---|---|
| `tahsin: cannot read version (ENOENT)` | You ran `node cli.js`. That file is the older page-report generator, not the CLI. | Use `node cli/main.js version` from a checkout, or the built `pqcheck.js`. |
| `pqcheck: command not found` | The installer put the command under `~/.local/bin`, which is not on `PATH`. | `export PATH="$HOME/.local/bin:$PATH"`, or run `node pqcheck.js`. |
| `pqcheck: no scope declared. Declare what you own first:` | Nothing can be scanned until you say what you own. | `pqcheck scope add example.org`, or `--own example.org` for one run. |
| `pqcheck: <host> is not inside your declared scope` | The target is outside the declaration, or a CIDR is only partly inside it. | Add the exact entry, or narrow the target. A CIDR must sit wholly inside a declared CIDR. |
| `pqcheck: no consent recorded: ... refuse every entry until you run: pqcheck scope consent ENTRY` | Deep checks (`host`, `scan`, `web`, `osint --probe`) need a record of who agreed. | `pqcheck scope consent example.org` and answer the prompts, or pass `--person` and `--email`. |
| `pqcheck: created a new signing key at ~/.config/pqcheck/key.json` | Not an error: the first run made the key your reports are signed with. | Keep it private. Copy it somewhere safe if you want to keep signing with the same identity. |
| `pqcheck: cannot read <file>` | The path is wrong, or the file is not readable. | Check the path; quote it if it contains spaces. |
| `pqcheck: <file> is not a pqcheck scope file` | The `--scope` file is something else. | Point `--scope` at the file `scope add` wrote, or delete it and declare again. |
| A report line says `NOT PERFORMED` | The check needs a live handshake, and an imported file cannot show one. | Run `pqcheck host` against a declared host if you need those checks. |
| `pqcheck doctor` lists tools as `missing` | Those external programs are optional. | Install any you want (`apt install nmap tshark sslyze testssl.sh`); nothing breaks without them. |

## Verifying

| Message | What it means | Fix |
|---|---|---|
| `INVALID` from `pqcheck verify` | The signature, the format, or an evidence hash did not check out: the file was edited, or it is not the file that was signed. | Re-obtain the report from whoever sent it. Do not act on it. |
| `pqcheck verify` exits 3 with `evidence ...` | A file you passed with `--inputs` does not hash to what the report claims. | Use the exact file the report was made from, not a re-export. |
| `FAIL [UNTRUSTED] anchor` / `VERDICT UNTRUSTED` | The anchor file is unusable: a typo, an unknown field, or a payload that does not match its own bytes. | Make a new anchor with `--make-anchor`, or fix the line the message names. |
| `FAIL [REFUSED] file <name> — bytes do not match the manifest` on a checkout | Expected. The checkout is newer than the last signed release. | Nothing to fix. It turns GREEN only after the owner signs the tree. See [VERIFY.md](VERIFY.md). |
| `FAIL [REFUSED] ... unrecorded files` | The tree holds files the manifest does not list. On a source checkout that is the sources and tests. | Add `--allow-extra` for a checkout; on a release tree, the extra file is a real finding. |
| `VERDICT GREEN` from a verifier whose hash you did not check | The copy you ran agrees with itself, nothing more. | Compare its SHA-256 with the one published on `/verify` and in `verify-offline/DEPS.tsv`. |

## Working on the tree

| Message | What it means | Fix |
|---|---|---|
| `Error: Cannot find module 'classify.wasm'` or the wasm tests fail | `npm test` builds `classify.wasm` from `cpp/classify.cpp` first and needs the pinned Zig. | `pip install ziglang==0.17.1` (or put `zig` on `PATH`), then `npm test`. |
| `SHA256SUMS.txt does not describe the files on disk` | A generator ran after the hash list was written, or the other way round. | `node hash-assets.js`, then `node scripts/make-bundle.mjs`. |
| `cli/VERSION says X, package.json says Y` | The version was bumped in one place. | `node scripts/sync-version.mjs`, then rebuild the pages (`node build-esm.js && node build.js && node gen-pages.js && node hash-assets.js && node scripts/make-bundle.mjs`). |
| `docs/CLI.md is not what cli/main.js says` | A flag was added or removed without regenerating the reference. | `npm run docs:cli`. |
| `flags in cli/main.js with no description in this generator` | A new flag has no line in the reference's description table. | Add it to `FLAG` in `scripts/gen-cli-doc.mjs`; the generator refuses to publish an undocumented flag. |
| `docs/CLI.md` and `cli/main.js` disagree in CI but not locally | The committed file is older than the source. | Run `npm run docs:cli` and commit the result with the change. |
| `verification failed` from `node scripts/proof.mjs verify` | A published file changed after the last signature. | Expected on a tree ahead of its signature. Re-signing is a release action and needs the release key. |
| `language layer: N problem(s)` from `check-i18n` | A page carries hand-written Arabic/English pairs instead of going through `i18n-lib.js`, so the language switch cannot reach that text. | Expected today on ten pages (see the README). The fix is a page rewrite: wrap the pairs with `B(ar, en)` in the page's generator so `i18n/*.json` receives them. |
| `check-repro.js` reports pages as `NOT reproducible` | It compares against `git show HEAD:<page>`, and `HEAD` is older than the working tree. | Expected on an uncommitted tree. The same property is measured by two clean builds and by the patch reproducing the tree. |
