# Migration compatibility lab

The rest of Tahsin plans migrations. This directory is the first part that runs
one. It starts a real TLS server and a real TLS client, each with a named group
configuration, and records what the two libraries actually did: the command, the
exit code, the negotiated group read out of the ServerHello key_share bytes, the
TLS alert when the handshake fails, the digest of the full transcript, and the
library build. Nothing in the result is modelled. If a scenario cannot run, it
says so instead of producing a plausible answer.

## The scenario

TLS 1.3 key exchange moves from `X25519` to `X25519MLKEM768`, the hybrid group
(ML-KEM-768 plus X25519) that OpenSSL 3.5 offers by default.

Why this one: it is the quantum-migration step a bank can take without touching a
single certificate. The chain stays RSA/SHA-256 while the group list changes, it
can be rolled out one endpoint at a time, and it is the same change browsers and
CDNs are already making. The mixed-rollout rows below are the part a migration
plan usually gets wrong. One further row moves the chain to ML-DSA-65, because
key exchange and certificates migrate on different schedules and a plan that
only tests the first half is half a test.

## What runs

Each row starts its own `openssl s_server` and connects one `openssl s_client`
against it, over loopback, with a test chain generated fresh for the run: an
RSA-2048/SHA-256 chain for the classical rows, an ML-DSA-65 chain for the
post-quantum one. The client transcript is captured with `-msg`, so the chosen
group comes from the wire, not from a summary line.

| Scenario | Client groups | Server groups | Expected | Meaning |
| --- | --- | --- | --- | --- |
| `baseline-classical` | `X25519` | `X25519` | success, `X25519` | the source configuration works |
| `target-hybrid` | `X25519MLKEM768:X25519` | `X25519MLKEM768:X25519` | success, `X25519MLKEM768` | the target configuration |
| `target-hybrid-mldsa-chain` | `X25519MLKEM768:X25519` | `X25519MLKEM768:X25519` | success, `X25519MLKEM768`, `mldsa65` | both halves moved: hybrid key exchange and a post-quantum certificate chain |
| `rollout-hybrid-client-legacy-server` | `X25519MLKEM768:X25519` | `X25519` | success, `X25519` | clients can move first |
| `rollout-legacy-client-hybrid-server` | `X25519` | `X25519MLKEM768:X25519` | success, `X25519` | servers can move first |
| `strict-hybrid-server-legacy-client` | `X25519` | `X25519MLKEM768` | failure, alert 40 | what is lost when the classical group is dropped |
| `strict-hybrid-both` | `X25519MLKEM768` | `X25519MLKEM768` | success, `X25519MLKEM768` | hybrid with no classical fallback |

The ML-DSA row also checks the authentication half: the client must report
`Peer signature type: mldsa65` and the leaf certificate must be signed with
ML-DSA-65, otherwise the row fails even if the key exchange was right.

A row passes when every attempt matches its expectation. A failed handshake that
was expected to fail is a pass; a successful handshake that was expected to fail
is a failure. `not_tested` is used when the installed library cannot offer a
required group, and `blocked` when the harness cannot run at all. A `not_tested`
or `blocked` row never counts toward a pass verdict.

## Running it

Any OpenSSL 3.5 or newer works. To build the pinned version (3.5.9, tarball
SHA-256 checked):

```
./lab/compatibility/bootstrap-openssl.sh
TAHSIN_OPENSSL=$PWD/.openssl-3.5.9/bin/openssl node lab/compatibility/run.js --repeat 3 \
  --out lab/compatibility/results/openssl-3.5.9-linux-x86_64.json --keep-logs /tmp/compat-logs
```

Without `TAHSIN_OPENSSL` the harness uses `openssl` from `PATH` and records that
binary's version, build date and group list. The committed result
`results/openssl-3.5.9-linux-x86_64.json` came from OpenSSL 3.5.9 on Ubuntu
22.04 x86_64, three handshakes per scenario.

Exit code is 0 for `pass` and `partial`, 1 for `fail`, so it can gate a release
check without pretending a partial run is green.

## Tests

```
TAHSIN_OPENSSL=/path/to/openssl-3.5 node --test lab/compatibility/test/compatibility.test.js
```

The tests assert the evidence, not just the verdict: recorded commands, the
library version and group list, the output digest, the group parsed from the
ServerHello, and that the result digest covers the whole result. Two tests exist
only to catch dishonest reporting:

- with an OpenSSL that lacks `X25519MLKEM768` (for example 3.0.2) the hybrid rows
  must come back `not_tested`, with no fabricated attempts, and the verdict must
  not be `pass`;
- with no usable binary at all every row must be `blocked`, not passed.

## What this does not prove

The result JSON repeats these limits, so an exported result carries them:

- both endpoints run on one host over loopback; no network path, middlebox,
  proxy or load balancer is involved;
- TLS 1.3 only; TLS 1.2 and below are not exercised;
- certificates are RSA-2048/SHA-256 in the classical rows and ML-DSA-65 in the
  post-quantum row; other post-quantum signature algorithms, composite
  certificates and public trust stores are not tested;
- the peers are OpenSSL's own `s_server` and `s_client` from the same build;
  browsers, Java, Go, Node and network appliances are not tested here;
- only the key-exchange group list varies; cipher suites, signature algorithms,
  session resumption and 0-RTT do not;
- nothing here measures performance, CPU cost or latency.

It also does not replace a plan. The planner in `migration-plan.js` decides what
to move and in which order; this lab answers one narrow question about one step:
do these two configurations actually talk to each other, and what exactly did
they agree on.
