# Verifying a release, a page, or a report

There are three different things a reader can check, and they answer three different questions.
Keep them apart; a green result on one says nothing about the others.

| You want to know | Check | Tool |
|---|---|---|
| "Are these bytes the ones the repository published, unedited?" | The release proof in `proof/` | The `/verify` page in a browser, or `verify-offline/tahsin-verify.mjs` |
| "Did this report really come from the operator, unedited?" | The report's own ML-DSA-65 signature | `pqcheck verify`, `pqcheck chain`, `pqcheck report` |
| "Is this download the file the release lists?" | The release's checksum list | `sha256sum` against `SHA256SUMS-cli.txt` or `SHA256SUMS.txt` |

## 1. Verify the release in a browser

Open `https://tahsin-pqc.github.io/tahsin/verify.html`. The page:

- recomputes the manifest root from the file list and compares it with the published signature;
- checks the ML-DSA-65 signature over `proof/message.txt` with the published public key;
- recomputes the log chain line by line and checks that the last line is the head the signature names;
- hashes any file you hand it and compares it with the manifest entry for that path, refusing a
  path that leaves the release root;
- shows both numbers that matter: the **signed release** the proof covers and the **tree version**
  of the page you are looking at. They differ until the owner signs a new release, and the page says
  so rather than implying the signature covers the newer tree.

The page cannot hash its own bytes and does not re-hash every published file; it checks the proof
and whatever files you give it. That limit is printed on the page.

## 2. Verify a release tree offline

`verify-offline/tahsin-verify.mjs` does the same work with no network and no packages outside Node.

**It is in every release since v1.29.32.** v1.29.31 was the last release cut before the verifier
existed, so that tag, its source archive and its download page carry no `verify-offline/`. Since then the
five files the `/verify` page links (`tahsin-verify.mjs`, `tahsin-verify.py`, `DEPS.tsv`, `README.md`,
`anchor-example.txt`) live under `verify-offline/` in the repository, and in the source archive GitHub
builds for each tag. What a release page attaches is not the same from one release to the next, measured
2026-12-09: v1.29.32 attaches all five and a `tahsin-1.29.32.tar.gz`; v1.29.33 attaches all five but no
archive; v1.29.34, the current release, attaches none of the five and no archive. Take the five from the
source archive, and check the asset list rather than assume it.

Run against a release archive. Tested 2026-12-08 on v1.29.32, which ends GREEN with exit 0:

```
mkdir tahsin-1.29.32
curl -L -o r.tgz https://github.com/tahsin-pqc/tahsin/releases/download/v1.29.32/tahsin-1.29.32.tar.gz
tar xzf r.tgz -C tahsin-1.29.32
cd tahsin-1.29.32
node verify-offline/tahsin-verify.mjs --tree . --anchor verify-offline/anchor-example.txt
# VERDICT GREEN, exit 0
```

No `--allow-extra` is needed there: a release archive's file set is the published one. The flag is for a
source checkout, which carries files the manifest never lists, and that is the case below.

A source checkout is the other way to run it:

```
git clone --depth 1 --branch v1.29.33 https://github.com/tahsin-pqc/tahsin tahsin-1.29.33
cd tahsin-1.29.33
node verify-offline/tahsin-verify.mjs --tree . --anchor verify-offline/anchor-example.txt --allow-extra
# VERDICT GREEN, exit 0
```

Every tag from v1.29.32 on carries the five files already, so nothing has to be copied in.
`--allow-extra` is still required on a source checkout: the v1.29.33 tag has 695 tracked files against
the manifest's 232 entries, and the verifier counts 444 as files it does not list, because the twelve
`proof/` files are allowed as they are. Without the flag it refuses them and the verdict is
`REFUSED`, exit 3, in both implementations.

Releases before v1.29.32 predate the verifier, so a checkout of one needs the five files copied into
`verify-offline/` by hand first.

Once a release is cut from a tree that contains the verifier, the command to run against it is the
same one without `--allow-extra`, because a release archive's file set is the published one.

The verifier loads `verify-offline/DEPS.tsv` and will not go green without it. In a tree that carries
the verifier but not the table it prints `PASS [OK] dependency set`, then
`FAIL [REFUSED] verification set — verify-offline/DEPS.tsv is missing: nothing in this tree pins the
files that check it`, and ends `VERDICT REFUSED`. Run it from a tree that holds the whole published
set: the script alone in an empty directory fails the dependency check first, one
`FAIL [REFUSED] dependency <path> — missing from the tree` line for each of the thirteen pinned files.

### What the verdicts mean

| Verdict | Exit | Meaning |
|---|---|---|
| `VERDICT GREEN` | 0 | Every check passed: dependency set, manifest root, every file's bytes, the unlisted-file rule, key id, signature, log chain, and the anchor's acceptance rules. |
| `VERDICT UNTRUSTED` | 2 | The **anchor** could not be used: missing, unreadable, a line that is not `field: value`, an unknown field, a payload that does not match its own bytes, a different verifier set, a different key, or a release newer than the anchor accepts. It says nothing about the release. |
| `VERDICT REFUSED` | 3 | The release does not match the anchor and the signature: a dependency, the manifest, a file's bytes, an unlisted file, the log, the signature, or an acceptance rule (revocation, schema floor, backdating, fork, rollback). The `FAIL` lines name which. |
| usage error | 1 | A missing `--tree` or `--anchor`, an unknown option, or a tree that does not exist. |

`REFUSED` outranks `UNTRUSTED`: when both the anchor and the release fail, you get `REFUSED`.

### The expected refusal on a tree ahead of its signature

A checkout of this repository is newer than the last signed release, so the verifier refuses it:

```
PASS [OK] manifest files — <n> files re-hashed
FAIL [REFUSED] unrecorded files — <n> file(s) the manifest does not list: .github/ISSUE_TEMPLATE/config.yml, …
VERDICT REFUSED
```

One `FAIL` line, and it is the unlisted-file check: the checkout carries files the signed manifest
never listed. Every number in that block is a property of the commit you are standing on: how many
files the manifest lists, how many of them this checkout carries, and how many files it carries that
the manifest does not list all move with every commit and every release. The tool prints them, so read
the lines instead of a number written down here. When a listed file is missing or its bytes differ,
the same check prints `FAIL [REFUSED] manifest files — <n> mismatched, <m> missing of <count>` in
place of the `PASS` line. The tool prints no line per file: the count is the finding. `--allow-extra`
does not silence that check; it only skips the unlisted-file one.

A tree whose manifest was re-staged for a new release without a new signature is a different case,
and prints two more lines, because the published signature still covers the previous root and the log
entry that describes it:

```
FAIL [REFUSED] signature target — signature is over <release the signature covers>/<root>, manifest is <this tree's release>/<root>
FAIL [REFUSED] signed entry — the last log entry does not describe this manifest and signature
```

That is the release tree between staging and signing. A plain checkout does not print those two,
because its manifest is still the one the signature is over.

That is the signature doing its job, not tampering. The signed manifest describes the published
release; the tree has changed since. It turns green only after the owner signs the tree
(`scripts/proof.mjs sign` with the release key), which is a release action. A verifier that returned
GREEN here would be worthless.

### The anchor

An anchor is one `field: value` per line, ending with `payload:` — the SHA-256 of the lines above
it. It records what you already expect, so a later release cannot quietly change the verifier set or
the signing key. `verify-offline/anchor-example.txt` is one made from release v1.29.31. Make your
own with:

```
node verify-offline/tahsin-verify.mjs --tree <release> --make-anchor my-anchor.txt \
  --from-repo tahsin-pqc/tahsin --from-site https://tahsin-pqc.github.io/tahsin/
```

An anchor is not a signature and not a trust root. See `verify-offline/README.md` for the field
list and for the full list of what the tool does not prove.

## 3. Verify a signed report

```
pqcheck verify report.json                    # signature, format, algorithm, key id
pqcheck verify report.json --inputs scan.xml  # also check the hash of the evidence it cites
pqcheck chain a.json b.json c.json            # each signature, and each supersedes link
pqcheck report report.json                    # render it; re-checks the signature and says so
```

`verify` prints one `ok` line per field and then `VALID`, or the failing field and `INVALID`. Exit
code 0 means valid, 3 means the signature or an evidence hash did not check out.

A report carries its own public key. The signature proves **which key** produced the file and that
it has not been edited; it does not prove the key belongs to a named person, and it does not prove
the findings are true. Compare the `key_id` with one the operator gave you through another channel
if the identity matters.

## What is signed and what is not

| Thing | Signed by | Covers | Does not cover |
|---|---|---|---|
| The site's release proof (`proof/`) | The repository's release key (ML-DSA-65), `PROOF_KEY` in CI | The published file set of the last signed release: manifest root, every listed file's SHA-256, the log head | Files published after that release; the analysis; that a person signed |
| A `pqcheck` report | Your own ML-DSA-65 key, generated on your machine | The report body and its evidence hashes | The truth of the findings; your identity to a stranger |
| `SHA256SUMS.txt`, `SHA256SUMS-cli.txt` | Nothing: they are hashes | Integrity against a hash you got elsewhere | Authorship |
| The `.exe`, the binaries, the `.deb` | Nothing: **not code-signed** | — | Anything |
| The release tag | Nothing: tags are not signed | — | Anything |

## The verifier's own integrity

The verifier does not vouch for itself. Every file in the verification set, both implementations and this README included, is pinned by hash in `DEPS.tsv`, and the anchor's `core:` line is the hash of that whole set, so editing any of them makes the verifier refuse the tree with exit 3 and name the file with both hashes. `--expect-core` pins the core in a file of your own, and `--cross-check` runs the second implementation and refuses when the two disagree. What none of this signs is the set itself: a reader who takes the release, both verifiers and the anchor from a single source has no independent value to compare, and closing that needs a signature over the verification set.
