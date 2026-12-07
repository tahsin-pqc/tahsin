# The offline verifier

`tahsin-verify.mjs` checks a whole Tahsin release tree against an anchor, on your machine, with no
network and no packages outside Node:

- every file in the signed set against its published SHA-256;
- the manifest root, recomputed from the file list;
- the log chain, line by line, against the head the signature names;
- the ML-DSA-65 (FIPS 204) signature over `proof/message.txt` with the published public key;
- the pinned dependency list (`DEPS.tsv`), so a swapped crypto library is caught even when the
  manifest was re-signed;
- every manifest path stays inside the release root: a path that leaves it is refused before any
  file is hashed.

It refuses instead of crashing. A missing or changed dependency, a truncated manifest or signature,
an unreadable log line, a missing key file or an escaping path each exit 3 with one `FAIL` line
naming the reason, and no stack trace.

## Run it

    node tahsin-verify.mjs --tree <unpacked release> --anchor anchor-example.txt

Exit 0 with `VERDICT GREEN` means every check passed. Exit 3 with `VERDICT REFUSED` means it found
something and will not give a verdict; the `FAIL` line says what. Exit 2 means `UNTRUSTED`: it could
not read the anchor, or the key id in it does not match the signature.

`anchor-example.txt` shows the anchor format. An anchor is not a signature and not a trust root: it
records which dependency list the reader expects. Write your own with `--make-anchor`, or take the
lines from the release you are checking.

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
- These three files are not in the signed set. Compare their hashes with what the verify page
  publishes if you want to check them too.
