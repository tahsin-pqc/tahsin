# Tahsin Pro (v0.1): PQC readiness engine

Foundation for a paid version of https://tahsin-pqc.github.io/tahsin/ . Python 3.10+. Core engine is stdlib-only.

## What is here
| Module | Purpose |
|---|---|
| `algorithms.py` | Ordered classification rules (pqc / hybrid / vulnerable / deprecated / broken / classical / unknown) and cipher-suite / signature-algorithm decomposition |
| `parsers.py` | CycloneDX CBOM, openssl/testssl text, nmap XML, plain lists. Rejects secrets, >2 MB, XML with DOCTYPE/ENTITY |
| `analysis.py` | Mosca (X+Y>Z, 3 scenarios), P0-P3 priorities, effort/cost estimate, readiness %, validated settings |
| `discovery.py` | **Agent** (runs on the customer side): TLS scan, certificate files, source-code regex scan, experimental OpenSSL key-exchange probe, CBOM writer |
| `report.py` | Bilingual (AR/EN, RTL) printable HTML, CSV (formula-injection safe), JSON |
| `history.py` | SQLite: hashed API keys, runs per org (tenant-isolated), run-to-run diff and P0/P1 alerts |
| `api.py` | FastAPI: `/v1/analyze`, `/v1/analyze/upload`, `/v1/runs`, `/v1/runs/{a}/diff/{b}`, report/CSV endpoints, plan limits |
| `cli.py` | `analyze`, `discover`, `push`, `keys create` |

## Quick start
```
pip install -e ".[api]"
python -m unittest discover -s tests
python -m tahsin keys create --org acme --plan pro        # prints the key once
uvicorn tahsin.api:app --reload
python -m tahsin discover --tls myserver.example:443 --certs ./certs --code ./src --i-have-authorization --out cbom.json
python -m tahsin push cbom.json --url http://localhost:8000 --api-key tsn_...
python -m tahsin analyze cbom.json --org "Acme" --format html --out report.html
```
Connect the existing static site by POSTing to `/v1/analyze` (CORS origin configurable via `TAHSIN_CORS_ORIGINS`).

## Design decisions (keep them)
- The API has **no network-scan endpoint** (SSRF). Scanning happens in the agent on the customer's network; the API receives CBOM only.
- No "automatic quantum-ready" for AES-256/SHA-256/TLS 1.3. Readiness % is progress toward PQC over assets that need migration.
- Roles guessed from names are tagged `role_source=guess` and shown with `*` in reports.
- Z values and effort numbers are editable assumptions, not forecasts.
- Private-key files are reported by path only, never read.

## Tested vs NOT tested
Tested: unit tests (`tests/`), and the TLS/certificate/file agent against a local self-signed server.
**Not tested:** real testssl/openssl/nmap output beyond the small samples in tests; `probe_kex` (needs OpenSSL 3.5+ for ML-KEM); the FastAPI app was only compiled, never run (FastAPI was not installable in the build environment); CBOM output is not validated against the CycloneDX schema; Python-stdlib TLS enumeration of old protocols depends on local OpenSSL policy.

## TODO before selling (in this order)
1. Run the API, add API tests (auth, plan limits, tenant isolation), rate limiting at the reverse proxy, HTTPS, backups of the DB (it stores asset names: sensitive).
2. **Regulation data:** `tahsin/data/regulations.json` is a placeholder. Port the verified items and their status/dates from the existing site. Never show "verified" without reading the official text.
3. Validate parsers on real scanner outputs from customers (with permission); add sslscan, Java keystores, SSH configs, cloud KMS inventories.
4. Replace SQLite with Postgres + migrations when multi-instance; add SSO/teams for enterprise.
5. Billing (plans in `api.py` are placeholders), audit log, data-retention/deletion endpoints.
6. Open-source split: keep the engine open, the agent + API + history + reports paid (decide licence).
7. Do NOT add a "quantum server": the analysis is ordinary computation; free quantum hardware cannot help and weakens credibility. A Shor demo page as an educational simulator is fine.
