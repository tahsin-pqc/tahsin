# Where these CBOMs come from

Fourteen files. Twelve are real scanner output from six public projects, under a licence that lets this
repository redistribute them unchanged: `corpus.json` carries the source URL at the exact commit each one
was taken from, and the counts this tool produces for it. Nothing in those twelve was edited: a fixture
that has been changed no longer tests what the scanner wrote. The other two are written in this
repository, and each says so in `corpus.json` and below.

| source | licence | files |
| --- | --- | --- |
| [CycloneDX/bom-examples](https://github.com/CycloneDX/bom-examples) | CC0-1.0 | `cyclonedx-protocol.json`, `cyclonedx-key.json`, `cyclonedx-certificate.json` |
| [cbomkit/cbomkit](https://github.com/cbomkit/cbomkit) | Apache-2.0 | `cbomkit-kafka.json`, `cbomkit-keycloak.json` |
| [cbomkit/cbomkit-theia](https://github.com/cbomkit/cbomkit-theia) | Apache-2.0 | `cbomkit-theia-unknown-key-size.json` |
| [AppThreat/cdxgen](https://github.com/AppThreat/cdxgen) | Apache-2.0 | `cdxgen-tracebom-chain.json`, `cdxgen-draft-kyber.json` |
| [SEG-UNIBE/DynamicCBOM](https://github.com/SEG-UNIBE/DynamicCBOM) | MIT | `dynamiccbom-hashing-ground-truth.json`, `dynamiccbom-crypto-all-ground-truth.json` |
| [qtonicquantum/cbom-cyclonedx-examples](https://github.com/qtonicquantum/cbom-cyclonedx-examples) | MIT for the code, CC-BY-4.0 for the examples | `qtonic-nginx.json`, `qtonic-python-venv.json` |
| [IBM/CBOM](https://github.com/IBM/CBOM) published schema, at commit `09fbe57` | MIT for these two files; the schema they are written against is Apache-2.0 | `ibm-cbom-1.0-examples.json`, `ibm-cbom-1.0-forge-shape.json` |

Attribution: the two `qtonic-*` files are content under CC-BY-4.0, which asks for credit. Their entries in
`corpus.json` name the project and the commit, and this table names it again. The other four sources ask
for nothing beyond keeping their notice, which the licence line above is.

## The two IBM-dialect files

They are the only documents here in the older IBM dialect (`bomFormat` `CBOM`, `specVersion`
`1.4-cbom-1.0`, schema `bom-1.4-cbom-1.0.schema.json`). Both are written in this repository, and
`corpus.json` marks them `"built": true` and names the schema commit they follow:

- `ibm-cbom-1.0-examples.json` takes its field values from the examples published with the schema
  ([EXAMPLES.md](https://github.com/IBM/CBOM/blob/09fbe5781bfa90fba104846c90e0d1cb643a4d97/EXAMPLES.md),
  Apache-2.0): an algorithm named by `variant`, a protocol whose suites are plain strings, a certificate
  that names its two algorithms inline, and a related public key. The organisation, the file paths and
  the certificate fields are invented for the test.
- `ibm-cbom-1.0-forge-shape.json` reproduces the output shape documented by
  [Santandersecurityresearch/cryptobom-forge](https://github.com/Santandersecurityresearch/cryptobom-forge),
  the only bank-authored CBOM generator found in the wild and the reason this dialect is read at all.
  Its component names, paths and timestamps are ours.

Why they are written here rather than captured: cryptobom-forge is GPL-3.0, and a GPL-licensed file is
not redistributed from this MIT repository without a decision that has not been made. The shape is what
this corpus needs to hold, and the shape is reproducible from the schema, so nothing from that project is
copied. Two other projects publish a CBOM or a generator under the GPL (`CipherIQ/cbom-generator`,
`scanoss/crypto-finder`) and are left out for the same reason; they can still be run locally.

What the corpus is not: no bank, government or vendor production inventory is published anywhere, and the
largest file here has 56 components. The corpus proves the reader, not the product. A real inventory of a
few thousand assets has never been through it.
