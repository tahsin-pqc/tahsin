# Shahed (شاهد) witness log: spec v1 (draft)

## 1. What a record claims
"From vantage V, using scanner S, at time T, domain D showed posture P." Nothing more.

## 2. Canonical JSON
UTF-8; object keys sorted by code point; no whitespace; strings escaped as JSON requires (non-ASCII kept as is);
**no floats** (integers, strings, booleans, null, arrays, objects only). Domain names are ASCII (punycode).
Both verifiers implement exactly this; vectors/vectors.json pins it.

## 3. Chain
`entry_hash = lowercase hex SHA-256( canonical_json(record without entry_hash) )`.
`prev_hash` of seq 0 is 64 zeros, else the previous entry's `entry_hash`. One chain per domain.
A log is valid iff: every line parses; `v==1`; `seq` = line index; same `domain` throughout; `prev_hash` links; `entry_hash` recomputes;
`observed_at` is `YYYY-MM-DDTHH:MM:SSZ` and never earlier than the previous entry. Any failure reports `BROKEN at seq N`.
Known gap, tested as vector `whole-tail-rewritten-chain-valid-needs-anchor`: someone who rewrites the whole tail from seq N and
recomputes every hash produces a valid chain. Only an external anchor (a copy of an earlier head held by someone else: git history,
forks, Wayback, OpenTimestamps; build step 6, not built yet) detects that. Until anchors exist, trust in "past entries were not
rewritten" rests on git history of the public repo.

## 4. Record
Top level: `v, seq, domain, observed_at, vantage{kind,runner,network_region}, scanner{name,version,openssl,python}, target_ip, reach,
measured{...}, not_measured[{field,reason}], pqc{key_exchange,basis,authentication}, reason, posture_hash, prev_hash, entry_hash`.
- `reach`: ok | dns_failed | tls_failed. A failed scan is still evidence and is logged.
- `measured.tls_versions`: per version 1.0/1.1/1.2/1.3: `accepted` | `rejected` (handshake failed from this vantage) | `not_measured` (the scanner's own TLS stack cannot try it; also listed in `not_measured` with the reason).
- `measured.tls13_key_exchange`: from a raw ClientHello offering ML-KEM hybrids and classical groups with only an x25519 key share; a PQ-preferring server answers with HelloRetryRequest naming its group. Records `selected_group` and whether it came via HRR. It shows the server's preference when offered both, not whether it can be forced to classical.
- `measured.certificate`: chain SHA-256 (leaf first), leaf validity dates, key and signature algorithm, key size/curve, whether the chain validates in the scanner's trust store.
- `measured.http`: one GET of `https://domain/`, redirects NOT followed: status, HSTS value, CSP present, XCTO, XFO, Referrer-Policy, Permissions-Policy present.
- `pqc.key_exchange`: hybrid_pq_preferred | classical_only | not_measured. **This verdict covers key exchange only.** Authentication is "not assessed"; certificate algorithms are recorded, not judged. There is no score.
- `reason`: first | changed | heartbeat. `posture_hash` = hash of (reach, measured, not_measured, pqc), so unchanged postures are not re-logged.
- Unknown is never pass or fail. A field that could not be measured is null and listed in `not_measured`.

## 5. Storage and serving
`ledger/<domain>/log.jsonl` (append-only; one line per entry), `ledger/<domain>/head.json`, `ledger/index.json`. Entries are written on change plus a
7-day heartbeat. Served as static files. Workflow `.github/workflows/daily.yml`: verify everything, run tests, scan, append, verify again, commit; the appender refuses to append to a log that fails verification.

## 6. Verify offline
`python3 verify/verify.py ledger/<domain>/log.jsonl` or `node verify/verify.mjs ...`. Exit 0 intact, 1 broken. Tests: `python3 tests/run_tests.py && python3 tests/test_append.py`.

## 7. Honest limits
One vantage (GitHub-hosted runner, region not controlled by us). CDN/geo/A-B differences are invisible. Observed, not guaranteed for every visitor.
`rejected` means a handshake failed from here, which can also be a middlebox or rate limit. The operator can skip a domain or day (gaps visible, not preventable).
Timestamps are the scanner clock until anchored. Scans use public handshake and header data only.
