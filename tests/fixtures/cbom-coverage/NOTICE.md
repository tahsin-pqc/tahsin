# Third-party fixture: PQC TLS Key-Exchange Regression Dataset v2.0.0

The 32 JSON files under `1.6/` and `1.7/` in this directory are not written here. They are copied
unmodified from a published dataset and are redistributed under its data licence.

- Dataset: PQC TLS Key-Exchange Regression Dataset, version v2.0.0, published 9 December 2026.
- Authors: Georgios Feretzakis and Alexandros Papaspyridis (securagen.ai).
- DOI: https://doi.org/10.5281/zenodo.24372079 (concept DOI, resolves to v2.0.0, record 24992265).
- Source repository: https://github.com/securagenai/pqc-tls-benchmark-dataset, tag v2.0.0
  (commit 8c4238c7658fa6747f22ce30091e8d09c416dc22), path `measurements/v2/cbom/`.
- Licence: data CC BY 4.0 (https://creativecommons.org/licenses/by/4.0/). The dataset's code is
  Apache-2.0; no code from it is copied here.
- Modifications: none. Each file's SHA-256 matches the `PUBLIC_SHA256SUMS` published in that
  repository at the same tag, and the files regenerate byte for byte from the dataset's own
  `measurements/v2/ground_truth.json` with its `tools/v2_cbom.py`.

## What these files are

Sixteen lab endpoints, each described twice, once as CycloneDX 1.6 and once as 1.7. Each document
inventories the TLS protocol versions the endpoint was measured to accept, and states the
key-exchange groups it offers and the groups it was observed not to offer, in two properties the
dataset defines: `pqc:tls:group` (present) and `pqc:tls:observed-absent-group` (observed absent).
The dataset's own documentation says these two properties are dataset conventions and that an
ordinary CBOM may omit them.

They carry no cipher suites, no certificates, no key material and no evidence locations. That is
the point of using them here: they are a real document that answers three of the nine questions a
crypto inventory is asked, and the coverage report must say exactly that and nothing more.

## What this repository uses them for

`scripts/check-coverage.js` and `tests/coverage.test.js`. The check fails if the reader ever claims
coverage a document does not have, and it pins the coverage these files produce. It is a regression
fixture, not a claim that these files are a complete inventory.

The dataset's own terms apply to the files: attribution above, no warranty, and the authors'
statement that the results describe lab endpoints and are not an assessment of production systems.
