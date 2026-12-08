# Secrets review: the loopback key

**Status: closed.** The finding is published as [GHSA-5qfq-96qp-h265](https://github.com/tahsin-pqc/tahsin/security/advisories/GHSA-5qfq-96qp-h265),
the fix shipped in v1.29.32, and v1.29.33 is the current release. Two things remain open by decision and
are named under "What is left for the owner": the key in the git history, and the test fixture.

This file records what was found about key material in this repository and in the published
releases, what changed, and what is still exposed. Every sentence here was measured; the command that
produced each number is named so a reader can repeat it. Corrected 2026-12-08: the earlier version of
this file still described the state before the fix shipped, and said the CLI request paths ran with
verification off when the code beside it had already closed them.

## What the key was

`cli/lib/hygiene.js` carried a hard-coded RSA-2048 private key and a matching self-signed
certificate for `CN=localhost`. They existed only so the TLS probe could start a server on
127.0.0.1 and see whether this Node build can complete a TLS 1.0 or 1.1 handshake, so that "the
target refused TLS 1.0" can be told apart from "this client cannot speak TLS 1.0". The key
authenticates nothing, encrypts nothing that leaves the process, and was never used for a report
signature: report signatures are ML-DSA-65 with a key generated on the user's machine.

It is still a private key in a public repository, and it must never be treated as a secret.

## Correction (2026-12-07): the certificate is a CA

The certificate that shipped beside the key is not a plain leaf. Measured with `openssl x509 -text` on the
blob `dae83239e5c6d56c340e962a5e631988707d93fc`:

- `X509v3 Basic Constraints: critical` / `CA:TRUE`, with no key usage and no extended key usage extension.
- Self-signed `CN=localhost`, `sha256WithRSAEncryption`, serial `713FB60237E1885663512F5EDADDC282B8EBE49F`,
  valid 2026-12-03 13:46:23 UTC to 2027-01-02 13:46:23 UTC, `SAN DNS:localhost, IP:127.0.0.1`,
  SHA-256 fingerprint `C9:6E:F4:B5:E4:81:DB:50:88:58:1E:08:68:3C:F9:E6:79:05:D7:21:56:24:E0:A1:16:CD:D4:4B:11:6E:EC:DF`.

So the key could issue certificates, not only present one. Measured: a leaf for `CN=bank.example` issued
with it verifies against that certificate as its CA (`openssl verify -CAfile <old cert> leaf.crt` returns
`leaf.crt: OK`, exit 0). It still establishes no real trust: `openssl verify` against
`/etc/ssl/certs/ca-certificates.crt` fails with `error 18 at 0 depth lookup: self-signed certificate`
(exit 2), no public trust store contains it, and nothing in the product trusts it. The sentence above, that
the key "authenticates nothing", is right about the product and about every third party; it is not right
about what the key can do in the abstract. That difference is the reason nobody should ever add that
certificate to a trust store.

The source comment that called the pair a "public throwaway key and certificate" was wrong about the first
word too: the key was private. Both the key and that sentence are gone from the current tree.

## Where it is still exposed

1. **Git history.** It was added in commit `fb444084c03e5740a96ad9a99fd1ffa690a6ffc5`
   (2026-12-03 18:22:21 +0200) and stayed until this change. The blob that holds it is
   `dae83239e5c6d56c340e962a5e631988707d93fc`.
   `git log --all -S MIIEuwIBADAN -- cli/lib/hygiene.js` still finds that commit, and
   `git tag --contains fb44408` lists 102 of the repository's 189 tags (measured 2026-12-08). Removing
   the key from the current tree does not remove it from history; only a history rewrite would, and that
   has not been done.
2. **The published releases v1.21.1 through v1.29.31.** Every CLI artifact of every release in that span
   contains it: 105 releases, and all 105 publish both `pqcheck.js` and a `.deb`. v1.29.31 was the last
   one cut from the tree that carried the key; the span starts at v1.21.1, the first release that
   publishes a CLI artifact at all. Measured on 2026-12-07 for v1.29.31 by downloading each asset and
   searching for the key body:

   | asset | bytes | contains the key |
   | --- | --- | --- |
   | `pqcheck.js` | 834,588 | yes |
   | `pqcheck-linux-x64` | 125,766,848 | yes |
   | `pqcheck-win-x64.exe` | 88,038,912 | yes |
   | `pqcheck-macos-arm64` | 112,953,568 | yes |
   | `pqcheck_1.29.31_all.deb` | 232,464 | yes, inside `usr/lib/pqcheck/pqcheck.js` |

   The `.deb` does not show the key in a raw grep because the payload is compressed; extracting it
   (`dpkg-deb -x`) and searching the extracted tree finds it in `usr/lib/pqcheck/pqcheck.js`, the same
   single-file build as the `pqcheck.js` asset.
3. **The repository's own test fixture.** `cli/test/fixtures/test-key.pem` holds the same key
   material. Keeping it is the owner's decision and it is still open, not settled: removing it means
   regenerating the fixtures that read it, which has not been done. It is outside the product path, no
   build reads it, and `tests/build-secrets.test.js` fails if its bytes ever reach a build.

Not exposed: the site bundle `tahsin-1.29.31.mjs` (0 occurrences), and
`https://tahsin-pqc.github.io/tahsin/cli/lib/hygiene.js` answers 404. The site never served the
source file.

## What the fix changed

- The key and certificate constants are gone from `cli/lib/hygiene.js`; nothing in the product path
  under `cli/` (`main.js`, `lib/`, `VERSION`) contains a private key or a certificate body.
- `cli/lib/loopcert.js` makes a fresh RSA-2048 key and a self-signed `CN=localhost` certificate
  (`SAN DNS:localhost, IP:127.0.0.1`, valid one hour back to one day forward, `CA:FALSE`) in memory,
  once per process. Nothing is written to disk, nothing is shared between runs.
- The probe client now verifies the peer: it pins the certificate this process just made
  (`ca: <that certificate>`, `rejectUnauthorized: true`), so a server presenting any other
  certificate is refused. Before this change the client ran with `rejectUnauthorized: false`.
- Every request that reads a response verifies the peer. `cli/lib/look.js:161`, `cli/lib/hygiene.js:77`,
  `cli/lib/hygiene.js:101` and `cli/lib/web.js:44` all set `rejectUnauthorized: true`, and a host behind
  a private CA is trusted by naming that CA with `--ca FILE`, never by switching verification off.
- Three files still turn it off, on purpose, and each says why in a `tls-noverify:` comment: the raw TLS
  handshake probe `cli/lib/probe.js:21-26`, `worker/handshake.js` and `worker/vercel/api/handshake.js`.
  All three make one handshake and read no response, and for the probe a chain that does not validate is
  itself one of the findings it reports. `tests/tls-noverify.test.js` holds that line: the allowlist of
  three, and the list of files that read a response (`web.js`, `look.js`, `hygiene.js`,
  `worker/vercel/api/headers.js`) which may never turn it off. `tests/loopkey.test.js` fails if any other
  place turns verification off without the comment above it.
- `tests/build-secrets.test.js` builds the single-file CLI in a temporary tree and fails if the build
  carries a private key in any form (PEM, PKCS#8, PKCS#1, SEC1, OpenSSH, or a bare base64 body), if
  the fixture's key material appears in it, or if two builds of the same tree differ.

## What is left for the owner

- **Re-release the CLI artifacts. Done.** v1.29.32 was cut from the fixed tree and shipped on
  2026-12-08, and v1.29.33 followed. Measured on 2026-12-08 on the published assets of both: `pqcheck.js`
  849,018 bytes with no key, `pqcheck-linux-x64` 125,766,848 bytes with no key (SHA-256 `3cc29a0a…` in
  v1.29.32, `c5c83f0a…` in v1.29.33), and both `.deb` payloads unpacked and scanned clean. The Windows and
  macOS binaries of both releases were downloaded and scanned the same day: no key. Withdrawing v1.29.31
  was decided against; the advisory records why, and the artifacts stay downloadable with the key in them.
- **History.** The key stays in the public history unless the history is rewritten and force-pushed.
  That was deliberately not done: it breaks every clone, every tag and every recorded hash for a key
  that protects nothing. If the owner wants it gone, it is a separate, deliberate operation.
- **The fixture.** `cli/test/fixtures/test-key.pem` still holds the same key material. Keeping it is
  the owner's decision; removing it means regenerating the fixtures that use it.

## What shipped with the fix (2026-12-07)

- `scripts/scan-secrets.js` reads the whole tree for private keys, tokens and credentials in every form the
  repository can hold them: PEM blocks (PKCS#8, PKCS#1, SEC1, OpenSSH, PGP, encrypted containers), key
  bodies with no header (base64, hex, raw DER), truncated keys, AWS/GitHub/Slack/Google/Stripe/npm tokens,
  JWTs, bearer headers, passwords in URLs, literal secrets assigned to a named field, and key files,
  dotenv files and credential dotfiles by name. Keystores are recognised by extension only: a PKCS#12 or
  JKS file is reported when it is named `.p12`, `.pfx`, `.jks` or `.keystore`, and one stored under any
  other name is not seen. `tests/fixtures/keystore/key.p12.b64` is that case: a real RSA-2048 private key
  in a PKCS#12 shrouded keybag, passphrase `changeit`, reported clean because of the `.b64` name, while the
  same bytes decoded to `key.p12` report OPEN. It reaches no artifact: it sits under `tests/`, is built
  into no CLI file, deb or package, and was checked independently against the built artifacts. `verify-bundle.json` is scanned entry by entry, decoded,
  not as base64 text.
- `tests/build-secrets.test.js` now runs that detector over the tree and over the built single file, proves
  every rule fires on a real sample of its own form, and fails if an allowlisted hit stops existing. Two
  hits are allowlisted with their reason: the fixture above, and two fake tokens plus one public example
  JWT in the tests that feed the product's own secret detector.
- `SECURITY-ADVISORY-2026-01-local-tls-key.md` states what the key is, what it is not, what it can do, and
  what a user should conclude. It is published as GHSA-5qfq-96qp-h265. The copy inside the v1.29.32 and
  v1.29.33 source tarballs is the earlier draft that names v1.29.31 only; the advisory is authoritative.
- `scripts/rebuild-cli-artifacts.sh` rebuilds the artifacts that carried the key, checks each with the
  scanner, and refuses to stamp them with the released version string.

Measured rebuild on 2026-12-07, Node v22.23.5 on Linux x64, from this tree with the version
`1.29.31+keyless.1` (prepared only: nothing was uploaded, tagged or released):

| prepared artifact | bytes | sha256 | carries the key |
| --- | --- | --- | --- |
| `pqcheck.js` | 837,870 | `4138af9353e6d125c82bb8c033a2b99589622e2fe5f85e05899c15b03d47b4db` | no |
| `pqcheck-linux-x64` | 125,766,848 | `a0b298484f582c739bfd4d983eb5bbd17b48d1436828f03fda7a78086c482025` | no |
| `pqcheck_1.29.31+keyless.1_all.deb` | 237,666 | `a3233c994153612fc4b1f97c5b854d0c2caff85676241c23de0169881c6ad49c` | no, payload unpacked and scanned |

That prepared set is Linux only, because a Windows and a macOS binary need their own runners. The two
releases that shipped the fix carry both: `pqcheck-win-x64.exe` and `pqcheck-macos-arm64` from v1.29.32 and
from v1.29.33 were downloaded and scanned on 2026-12-08, and neither contains the key. Their sizes and
hashes differ from this prepared set because the released artifacts carry the released version string, not
`1.29.31+keyless.1`.
