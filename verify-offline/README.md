# The offline verifier

`tahsin-verify.mjs` checks a whole Tahsin release tree against an anchor, on your machine, with no
network and no packages outside Node:

- every file in the manifest against its published SHA-256;
- the manifest root, recomputed from the file list;
- that the tree holds no file the manifest does not list (the proof files and this verifier excepted);
- the log chain, line by line, against the head the signature names;
- the ML-DSA-65 (FIPS 204) signature over `proof/message.txt` with the published public key;
- the pinned dependency list (`DEPS.tsv`), so a swapped crypto library is caught even when the
  manifest was re-signed;
- every manifest path stays inside the release root: a path that leaves it is refused before any
  file is hashed;
- the verification set itself: every file in `DEPS.tsv` is the file it names, and the copy of the
  verifier in the tree is the copy that is running.

`tahsin-verify.py` is the same set of rules as a second implementation, in Python 3 with the standard
library only: its own copy of the pinned hashes, its own manifest, log and anchor code, and its own
ML-DSA-65 verification written from FIPS 204 rather than called from the vendored library. Neither
file can vouch for itself; each one is pinned by `DEPS.tsv`, and `DEPS.tsv` is pinned by the `core:`
line of the anchor you hold.

It refuses instead of crashing. A missing or changed dependency, a truncated manifest or signature,
an unreadable log line, a missing key file, a malformed manifest, a file the manifest does not list,
or an escaping path each exit 3 with one `FAIL` line naming the reason, and no stack trace.

## `verify.html` is not in the release archive

The archive holds the files the manifest lists plus `proof/` and `verify-offline/`, and it has no
`verify.html`. That is deliberate: the page prints the manifest's file list and its root, so it cannot
be one of the files that list covers, and it is not in `SHA256SUMS.txt` either. Every page inside the
archive links to it, so open the published page at the site, or the copy you saved before you unpacked
the archive, when a link in the archive points at `verify.html`. A page cannot hash its own bytes; what
you can compare is the copy you already hold.

Because the page cannot be in the manifest, your anchor pins it instead. An anchor made from a tree
that has a `verify.html` carries a `page:` line with that file's SHA-256, and a verifier given that
anchor hashes the page in the tree it was pointed at: same bytes, `OK`; different bytes, `REFUSED`.
The release archive holds no `verify.html`, so checking the archive reports the page as `NOT-TESTED`
and says why. To check the published page, save it from the site and put it next to the files you
unpacked, or compare its hash with the `page:` line yourself.

## Run it

    node tahsin-verify.mjs --tree <unpacked release> --anchor <your anchor>

Or run the second implementation on the same tree, and compare the two verdicts yourself:

    python3 tahsin-verify.py --tree <unpacked release> --anchor <your anchor>

Either one takes `--cross-check`, which runs the other and refuses when the two do not reach the same
verdict with the same failing checks. Read the limits below before you rely on that: a verifier that
was edited can silence its own cross-check, so the cross-check is a second opinion, not a guard on
the file that runs it.

Exit 0 with `VERDICT GREEN` means every check passed.

Exit 2 with `VERDICT UNTRUSTED` means the anchor itself could not be used: it is missing or
unreadable, a line is not `field: value`, it names a field this format does not have, its `payload:`
line does not match its own bytes, it pins another verifier set (`core:`), it names a key the release
was not signed with, or it does not accept a release newer than the one it names. Nothing is being
said about the release in that case.

Exit 3 with `VERDICT REFUSED` means the release does not match what the anchor and the signature
say: a dependency, the manifest, a file's bytes, an unlisted file, the log, the signature, or one of
the acceptance rules about revocation, the schema floor, backdating, a fork or a rollback. The
`FAIL` lines say which.

For a file in the verification set, the size and the hash are compared separately and the line says
which of them disagreed, with the value found and the value `DEPS.tsv` pins. A byte count edited in
the table and a file whose bytes changed are different faults, and the message names the one that
happened instead of reporting both at once.

Exit 1 is a usage error: a missing `--tree`, a missing `--anchor`, an unknown option, a flag repeated,
a flag standing where a value belongs, a flag that would do nothing in the place it was given (for
example `--cross-check` with `--make-anchor`, or `--anchor` together with `--make-anchor`), or a tree
that does not exist. Each prints one line saying what is wrong, and names the option meant when a
mistyped one is close to a real one. Nothing is checked and no verdict is printed, because a flag that
was quietly ignored would leave the reader believing it had taken effect.

## The anchor

An anchor is one `field: value` per line. Fields may come in any order; the last line must be
`payload:`, the SHA-256 of the bytes above it. A field this format does not define is refused rather
than ignored, so a typo cannot silently drop a rule.

    format: tahsin-anchor-1
    version: 1.29.31
    release: v1.29.31
    root: <manifest root>
    commit: <commit the release was built from>
    seq: <log sequence number the anchor pins>
    entry: <log entry hash at that sequence number>
    key: <key id the release must be signed by>
    min: tahsin-proof-2
    core: <the verifier set this anchor expects>
    page: <sha256 of the verify page, when the anchor was made from a tree that has one>
    from-repo: tahsin-pqc/tahsin
    from-site: https://tahsin-pqc.github.io/tahsin/
    payload: <sha256 of the lines above>

`anchor-example.txt` is such a file: the anchor made from release v1.29.31's tree. Its `version:`,
`release:`, `root:`, `commit:`, `seq:`, `entry:` and `key:` lines are that release's, and its `page:`
line is that tree's `verify.html`, so run against that release it checks that release's bytes. Its
`core:` line is the verification set used to make it, which is the set shipped in this release:
v1.29.31 shipped no verifier at all, so no core can describe that release, and any anchor made today
carries this release's set. It is not an anchor for this tree and does not claim to be one: its root is
v1.29.31's and this tree's manifest is staged for v1.29.32, so run against this tree the core check
passes and the signature-target check refuses it, because the signature here still covers the root the
example pins. An
anchor for this release can only be made after this release is signed. Make your own with
`--make-anchor` (it prints the `core:` and `key:` values it wrote):

    node tahsin-verify.mjs --tree <release> --make-anchor my-anchor.txt --from-repo <owner/repo> --from-site <url>

An anchor is not a signature and not a trust root: it records what the reader already expects, so
that a later release cannot quietly change the verifier set or the signing key. The `core:` line is
the SHA-256 of the verification set: `tahsin-verify.mjs`, `tahsin-verify.py`, this README,
`DEPS.tsv` and the 13 pinned files. Changing any of them changes the core, so a verifier edited after
you made your anchor is refused as `UNTRUSTED` with both values printed. `anchor-example.txt` is not
in that set, because it carries the core and a file cannot pin itself; a field changed inside it
still fails, since the anchor's own payload line and the release's values are compared field by
field.

`page:` is optional and is written only when `--make-anchor` finds a `verify.html` in the tree. The
page is outside both the manifest and the published hash list, as are the five files under
`verify-offline/` and `verify-bundle.json`: six artefacts the release signature does not reach. What is
different about the page is that it is published at the site and readers arrive at it from every other
page, and the manifest cannot list it, because it prints the manifest. Pinning it in the anchor gives
a reader who holds the anchor a way to check the page's bytes even though no manifest entry exists
for them. It is not a second signature; it is the same kind of expectation as `core:` and
`root:`, and it is only worth something when the anchor reached you by another channel.

If you keep the expected core somewhere of your own, pass it and any drift becomes a refusal:

    node tahsin-verify.mjs --tree <release> --anchor <anchor> --expect-core <64 hex characters>

The only signature here is the ML-DSA-65 one over the manifest root and the log head; the SHA-256
values in `SHA256SUMS.txt`, in the manifest and in this verifier's `DEPS.tsv` are hashes, not
signatures, and this tool never describes them as one.

## Checking a source checkout

A release tree holds exactly the published files plus `proof/` and `verify-offline/`. A clone of the
repository holds the sources and the tests too, and those are not in the manifest. `--allow-extra`
skips the unlisted-file check for that case and prints `N/A` for it:

    node tahsin-verify.mjs --tree . --anchor my-anchor.txt --allow-extra

## What it does not prove

- It does not prove the published key belongs to a named person. It proves these bytes are what that
  key signed. Compare the key id over another channel.
- It does not prove no other key could sign: whoever can change the repository's settings can replace
  the key.
- The manifest's `commit` and `built_at` fields are outside what the signature covers, so a manifest
  whose root an attacker rebuilds and signs with their own key passes green for a reader who does not
  compare the key id out of band.
- The release tag is not signed.
- It says nothing about whether the assessment is right. It checks the release, not the analysis.
- The unlisted-file check accepts the proof files and the verifier files as they are, because they
  are outside the signed set. Compare their hashes with what the verify page publishes, and with
  `DEPS.tsv`, if you want to check them too.
- Nothing here signs the verification set. The release signature covers the manifest root and the log
  head; it does not cover these two verifiers, this README or `DEPS.tsv`. What protects them is the
  `core:` line in your anchor, and that only works if the core you compare against came to you by a
  channel other than the tree you are checking. A reader who takes the release, both verifiers and
  the anchor from the same place has no independent value to compare, and a rewritten set with a
  freshly made anchor verifies green. Closing that needs a signature over the verification set: the
  signing key is a repository secret, so the manifest cannot be extended to cover these files here.
- The `page:` line pins `verify.html` only against an anchor you already hold. A reader who takes the
  page, the tree and a freshly made anchor from the same place has nothing to compare, and the page
  stays outside the signature, as it must: it prints the manifest's own file list.
- A verifier you edited can print whatever it likes, including a green verdict on a tree the second
  implementation refuses. The cross-check is code inside the copy you run, so it inherits that copy's
  honesty. The protection is the core check above, and running the other implementation yourself.
