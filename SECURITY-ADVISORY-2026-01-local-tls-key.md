# Security advisory: the loopback private key in the CLI artifacts, v1.21.1 through v1.29.31

**Status: corrected 2026-12-08 with the measured affected range; published as GHSA-5qfq-96qp-h265.**
Prepared 2026-12-07. This is the
repository's own copy of the facts. The published advisory is GHSA-5qfq-96qp-h265
(https://github.com/tahsin-pqc/tahsin/security/advisories/GHSA-5qfq-96qp-h265), and it is the authoritative
statement of the range: where the two differ, the advisory wins. The copy that shipped inside the v1.29.32 and v1.29.33
source tarballs is the earlier draft and names v1.29.31 only.

## Summary

The CLI artifacts of releases **v1.21.1 through v1.29.31** contain an **RSA-2048 private key** and a
matching self-signed certificate for `CN=localhost`. The key was hard-coded in `cli/lib/hygiene.js`, so
every artifact built from that file carried it: the single-file CLI, the three platform executables, and
the `.deb`.

## Affected range, measured

The key entered at commit `fb44408` (2026-12-03 18:22:21 +0200). The earliest tag whose history contains
that commit is **v1.21.1**; v1.21.0 does not contain it, so no release at or before v1.21.0 has the key in
its tree. **105 releases fall in the span v1.21.1 through v1.29.31, and all 105 publish both
`pqcheck.js` and a `.deb`**. v1.21.1 is the first release that publishes a
CLI artifact at all: v1.21.0, v1.20.0, v1.19.0 and v1.10.0 answer 404 for `pqcheck.js`.

Measured with a 32-character slice of the key body on the downloaded `pqcheck.js` of v1.21.1 (796,975
bytes), v1.22.0 (801,862), v1.24.5 (817,918), v1.29.30 (834,588) and v1.29.31 (834,588): present in every
one. **The key and the certificate are byte-identical in every release checked.** One key, one
certificate, one use, unchanged across the span.

Patched in **v1.29.32**; v1.29.33 and every release after it are clean. A CLI built by hand from any tag in the span
contains the key, whether or not that tag published an artifact.

The key has one job: let the CLI start a TLS server on `127.0.0.1` so it can tell "the target refused
TLS 1.0" apart from "this Node build cannot speak TLS 1.0". It signs no report, protects no data, and
authenticates no third party. It is still a private key in public files, and a scanner is right to flag
it.

## What it is, measured

Measured on 2026-12-07 from the blob that introduced it (`dae83239e5c6d56c340e962a5e631988707d93fc`,
commit `fb444084c03e5740a96ad9a99fd1ffa690a6ffc5`, 2026-12-03 18:22:21 +0200) with `openssl x509 -text`
and `openssl pkey -text`.

| Field | Value |
| --- | --- |
| Key algorithm | RSA, 2048 bit, two primes, unencrypted PKCS#8 (`BEGIN PRIVATE KEY`) |
| Certificate subject and issuer | `CN=localhost` (self-signed: subject equals issuer) |
| Signature algorithm | `sha256WithRSAEncryption` |
| Serial | `713FB60237E1885663512F5EDADDC282B8EBE49F` |
| Valid from / to | 2026-12-03 13:46:23 UTC / 2027-01-02 13:46:23 UTC (30 days) |
| Subject alternative names | `DNS:localhost`, `IP Address:127.0.0.1` |
| Subject key id / authority key id | `02:F1:7E:93:2C:C2:69:FB:99:4A:30:D1:D6:65:5E:1E:DF:3C:90:D7` (identical) |
| Basic constraints | **critical, `CA:TRUE`** |
| Key usage / extended key usage | none present |
| SHA-256 fingerprint | `C9:6E:F4:B5:E4:81:DB:50:88:58:1E:08:68:3C:F9:E6:79:05:D7:21:56:24:E0:A1:16:CD:D4:4B:11:6E:EC:DF` |

How it was made is not recorded anywhere. The certificate's own fields point one way: a 30-day validity,
`CA:TRUE` with no key usage extension, identical subject and issuer, and a serial that is not a counter
are what `openssl req -x509` produces by default with `-days 30`, and the commit that added it is 2 hours
36 minutes after its `notBefore`. That is an inference from the artifact, not a record of the command.

## What it was for, and how far its use reached

`cli/lib/hygiene.js` (`clientCanSpeak`) used it in one place: `tls.createServer({ key, cert })` on
`127.0.0.1`, then `tls.connect` to that server at a given protocol version. If the handshake completes,
this Node build can speak that version, so a refusal from a real target is the target's.

The client at the time ran with `rejectUnauthorized: false`, so nothing ever checked the certificate: any
certificate would have done, and the key's contents never mattered to the code. Two files in the tree
name the constants, not one: `cli/lib/hygiene.js`, which creates the server, and `cli/lib/selftest.js`,
which imports them from it and starts the same loopback server on `127.0.0.1` to self-test the check.
Neither is on a path that touches a user's target, report or key. The site bundle `tahsin-1.29.31.mjs`
contains zero occurrences, and `https://tahsin-pqc.github.io/tahsin/cli/lib/hygiene.js` answers 404, so
the site never served the source.

Report signatures are unrelated: they are ML-DSA-65, made with a key generated on the user's machine
(`cli/lib/report.js`, `pqsign.js`), and the release manifest is signed with `PROOF_KEY` from the release
workflow. The loopback key never signed anything a user or an auditor looks at.

## Can it sign, and can it establish trust?

**It can sign.** It is an RSA-2048 private key, and its certificate carries `CA:TRUE`, so it can issue
certificates as well as sign. Measured: a leaf certificate for `CN=bank.example` was issued with it and
`openssl verify -CAfile <old cert> leaf.crt` returned `leaf.crt: OK` (exit 0). Anyone who explicitly
trusted that one certificate would accept certificates it signed. This is why the `CA:TRUE` field matters
and why nobody should ever add it to a trust store.

**It cannot establish real trust.** Measured:

- `openssl verify /tmp/cert.pem` returns `error 18 at 0 depth lookup: self-signed certificate`, exit 2:
  it chains to no root.
- `openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt /tmp/cert.pem` returns the same error 18:
  the system trust store on this machine does not contain it, and no public trust store ever has.
- Nothing in the product consumes it as an anchor. The probe now generates a fresh pair per process and
  pins that exact certificate (`ca: <that certificate>`, `rejectUnauthorized: true`), so a server
  presenting any other certificate is refused (`tests/loopkey.test.js` proves both directions).
- No user was ever asked to trust it, and it was never served as a TLS certificate for any host. It
  therefore grants no ability to impersonate a real host to any real client, and no ability to read
  traffic: it decrypted nothing, because it encrypted nothing that left the process.

## What a user should conclude

If you downloaded a CLI artifact of any release from v1.21.1 through v1.29.31 (`pqcheck.js`,
`pqcheck-linux-x64`, `pqcheck-win-x64.exe`, `pqcheck-macos-arm64`, or that release's `.deb`), it contains
a private key. That is what a scanner reports, and the scanner is correct.

The key gives no access to your machine, your scans, your reports or any account. It is not a credential
for any service, it does not sign your reports, and there is nothing for you to rotate or revoke. What you
should do is what you should always do with a downloaded binary: check its SHA-256 against the release's
list, and prefer an artifact built from a tree that does not contain the key. Artifacts from v1.29.32 onward are built
from a tree without the key; the artifacts of the affected releases remain downloadable and still carry
it.

Do not add the certificate to a trust store, for any reason.

## What is prepared in this tree

- The key and certificate constants are gone from `cli/lib/hygiene.js`. `cli/lib/loopcert.js` makes a
  fresh RSA-2048 pair and a self-signed `CN=localhost` certificate per process, `CA:FALSE`, valid one day,
  never written to disk, never shared between runs. The probe client pins it.
- `scripts/scan-secrets.js` reads the whole tree for private keys, tokens and credentials in every form
  the repository can hold them, and `tests/build-secrets.test.js` fails if any appears, if a build carries
  one, or if an allowlisted exception stops being true.
- `scripts/rebuild-cli-artifacts.sh` rebuilds the artifacts that carried the key, checks each one with the
  scanner, and writes a manifest. It refuses to stamp them with the released version, because two
  different files must never carry the same version string.
- The owner decisions this document waited on are recorded in `REVIEW-SECRETS.md`. Two were taken: the fix
  shipped in v1.29.32, and the affected artifacts and the git history were left in place, because removing
  the key from history means rewriting every tag and breaking every recorded hash for a key that protects
  nothing.

## Evidence

```
$ openssl x509 -in cert.pem -noout -subject -issuer -serial -dates
subject=CN = localhost
issuer=CN = localhost
serial=713FB60237E1885663512F5EDADDC282B8EBE49F
notBefore=Dec  3 13:46:23 2026 GMT
notAfter=Jan  2 13:46:23 2027 GMT

$ openssl x509 -in cert.pem -noout -text | grep -A2 'Basic Constraints'
X509v3 Basic Constraints: critical
    CA:TRUE

$ openssl pkey -in key.pem -noout -text | head -1
Private-Key: (2048 bit, 2 primes)

$ openssl verify cert.pem
CN = localhost
error 18 at 0 depth lookup: self-signed certificate
error cert.pem: verification failed

$ openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt cert.pem
CN = localhost
error 18 at 0 depth lookup: self-signed certificate
error cert.pem: verification failed

$ openssl x509 -req -in leaf.csr -CA cert.pem -CAkey key.pem -set_serial 0x1234 -days 1 -out leaf.crt
Certificate request self-signature ok
subject=CN = bank.example
$ openssl verify -CAfile cert.pem leaf.crt
leaf.crt: OK
```
