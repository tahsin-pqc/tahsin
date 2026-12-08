# Secrets review: the loopback key

This file records what was found about key material in this repository and in the published
release, what changed, and what is still exposed. Every sentence here was measured; the command that
produced each number is named so a reader can repeat it.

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
   `git tag --contains fb44408` lists 106 of the repository's 187 tags. Removing the key from the
   current tree does not remove it from history; only a history rewrite would, and that has not
   been done.
2. **The published release v1.29.31.** Every CLI artifact of the latest release contains it. Measured
   on 2026-12-07 by downloading each asset from
   `https://github.com/tahsin-pqc/tahsin/releases/latest/download/…` and searching for the key body:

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
   material and stays there by the owner's decision. It is outside the product path, no build reads
   it, and `tests/build-secrets.test.js` fails if its bytes ever reach a build.

Not exposed: the site bundle `tahsin-1.29.31.mjs` (0 occurrences), and
`https://tahsin-pqc.github.io/tahsin/cli/lib/hygiene.js` answers 404. The site never served the
source file.

## What changed in this tree

- The key and certificate constants are gone from `cli/lib/hygiene.js`; nothing in the product path
  under `cli/` (`main.js`, `lib/`, `VERSION`) contains a private key or a certificate body.
- `cli/lib/loopcert.js` makes a fresh RSA-2048 key and a self-signed `CN=localhost` certificate
  (`SAN DNS:localhost, IP:127.0.0.1`, valid one hour back to one day forward, `CA:FALSE`) in memory,
  once per process. Nothing is written to disk, nothing is shared between runs.
- The probe client now verifies the peer: it pins the certificate this process just made
  (`ca: <that certificate>`, `rejectUnauthorized: true`), so a server presenting any other
  certificate is refused. Before this change the client ran with `rejectUnauthorized: false`.
- Four requests in `cli/` still turn verification off, on purpose, and each says so in a
  `tls-noverify:` comment: the declared-host GETs (`look.js`, `web.js`, `hygiene.js` HSTS) and the
  raw TLS probe (`probe.js`). They inspect a host the operator declared, and a chain that does not
  validate is one of the findings those checks report. `tests/loopkey.test.js` fails if any other
  place in `cli/` turns verification off without that comment.
- `tests/build-secrets.test.js` builds the single-file CLI in a temporary tree and fails if the build
  carries a private key in any form (PEM, PKCS#8, PKCS#1, SEC1, OpenSSH, or a bare base64 body), if
  the fixture's key material appears in it, or if two builds of the same tree differ.

## What is left for the owner

- **Re-release the CLI artifacts.** The key in the published binaries is harmless in itself, but the
  artifacts still contain a private key, and any scanner will flag them. A new release built from this
  tree does not contain it. Whether to cut that release, and whether to withdraw v1.29.31, is the
  owner's decision.
- **History.** The key stays in the public history unless the history is rewritten and force-pushed.
  That was deliberately not done: it breaks every clone, every tag and every recorded hash for a key
  that protects nothing. If the owner wants it gone, it is a separate, deliberate operation.
- **The fixture.** `cli/test/fixtures/test-key.pem` still holds the same key material. Keeping it is
  the owner's decision; removing it means regenerating the fixtures that use it.

## What this tree adds (2026-12-07)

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
- `SECURITY-ADVISORY-2026-01-local-tls-key.md` is a draft advisory, prepared and unpublished, stating what
  the key is, what it is not, what it can do, and what a user should conclude.
- `scripts/rebuild-cli-artifacts.sh` rebuilds the artifacts that carried the key, checks each with the
  scanner, and refuses to stamp them with the released version string.

Measured rebuild on 2026-12-07, Node v22.23.5 on Linux x64, from this tree with the version
`1.29.31+keyless.1` (prepared only: nothing was uploaded, tagged or released):

| prepared artifact | bytes | sha256 | carries the key |
| --- | --- | --- | --- |
| `pqcheck.js` | 837,870 | `4138af9353e6d125c82bb8c033a2b99589622e2fe5f85e05899c15b03d47b4db` | no |
| `pqcheck-linux-x64` | 125,766,848 | `a0b298484f582c739bfd4d983eb5bbd17b48d1436828f03fda7a78086c482025` | no |
| `pqcheck_1.29.31+keyless.1_all.deb` | 237,666 | `a3233c994153612fc4b1f97c5b854d0c2caff85676241c23de0169881c6ad49c` | no, payload unpacked and scanned |

`pqcheck-win-x64.exe` and `pqcheck-macos-arm64` were **not** rebuilt: a Windows and a macOS binary need
their own runners, and this machine cannot produce either. That is a blocker by name, not a pass.
