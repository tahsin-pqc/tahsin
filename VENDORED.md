# Vendored code

`vendor/noble/` is the only third-party code this site ships. Everything else here is ours.

## What is in it

The ML-DSA implementation from **@noble/post-quantum 0.7.1** (MIT, Copyright 2024 Paul Miller) and the
@noble/hashes and @noble/curves modules it imports, pinned to the versions in `vendor/noble/MANIFEST.json`.
It is used for one thing: the ML-DSA-65 signature (FIPS 204) on the site's own artefacts, the signed
commitment and the evidence pack seal, and to verify the release proof on `verify.html`.

`vendor/noble/tahsin-dsa.bundle.js` is generated from those files by `scripts/bundle-verify.mjs` and is the
form the pages load, because the pages make no network request and the CSP pins every inline script by hash.

## Why it is vendored and not loaded

The site's promise is that a page makes no network request and needs no server: `connect-src 'none'` on every
tool page, checked by `tests/security.test.js`. A module loaded from a CDN at runtime would break that promise
and would let a third party change what the verifier runs. Copying the files in keeps both properties.

## How it is updated

    node scripts/vendor-noble.mjs     # needs network; maintainer only, never runs in CI
    node scripts/bundle-verify.mjs
    node hash-assets.js

`vendor-noble.mjs` copies the upstream files verbatim except for import specifiers, and writes the SHA-256 of
every file it wrote into `MANIFEST.json`. `tests/pqsign.test.js` and `tests/proof.test.js` fail if the vendored
tree and the bundle disagree, and `hash-assets.js` publishes the hashes in `SHA256SUMS.txt`.

## What it does not carry

No audit. The noble libraries are written to be audited, small, and tested against ACVP and Wycheproof vectors,
but @noble/post-quantum has not had an independent third-party audit, and no page here says it has. The licence
text of each package is in its directory (`vendor/noble/post-quantum/LICENSE`).
