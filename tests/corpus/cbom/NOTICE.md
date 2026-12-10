# Where these CBOMs come from

Twelve files, six public projects, all of them under a licence that lets this repository redistribute
them unchanged. `corpus.json` carries the source URL at the exact commit each file was taken from, and
the counts this tool produces for it. Nothing here was edited: a fixture that has been changed no longer
tests what the scanner wrote.

| source | licence | files |
| --- | --- | --- |
| [CycloneDX/bom-examples](https://github.com/CycloneDX/bom-examples) | CC0-1.0 | `cyclonedx-protocol.json`, `cyclonedx-key.json`, `cyclonedx-certificate.json` |
| [cbomkit/cbomkit](https://github.com/cbomkit/cbomkit) | Apache-2.0 | `cbomkit-kafka.json`, `cbomkit-keycloak.json` |
| [cbomkit/cbomkit-theia](https://github.com/cbomkit/cbomkit-theia) | Apache-2.0 | `cbomkit-theia-unknown-key-size.json` |
| [AppThreat/cdxgen](https://github.com/AppThreat/cdxgen) | Apache-2.0 | `cdxgen-tracebom-chain.json`, `cdxgen-draft-kyber.json` |
| [SEG-UNIBE/DynamicCBOM](https://github.com/SEG-UNIBE/DynamicCBOM) | MIT | `dynamiccbom-hashing-ground-truth.json`, `dynamiccbom-crypto-all-ground-truth.json` |
| [qtonicquantum/cbom-cyclonedx-examples](https://github.com/qtonicquantum/cbom-cyclonedx-examples) | MIT for the code, CC-BY-4.0 for the examples | `qtonic-nginx.json`, `qtonic-python-venv.json` |

Attribution: the two `qtonic-*` files are content under CC-BY-4.0, which asks for credit. Their entries in
`corpus.json` name the project and the commit, and this table names it again. The other four sources ask
for nothing beyond keeping their notice, which the licence line above is.

Not included, on purpose: three projects that publish CBOMs or a CBOM generator under the GPL
(Santandersecurityresearch/cryptobom-forge, CipherIQ/cbom-generator, scanoss/crypto-finder). They can be
run locally, but a GPL-licensed file is not redistributed from this MIT repository without a decision that
has not been made. Santander's files are also the only CBOMs found in the older IBM dialect
(`bomFormat` `CBOM`, `specVersion` `1.4-cbom-1.0`), which this tool refuses with a message naming it.

What the corpus is not: no bank, government or vendor production inventory is published anywhere, and the
largest file here has 56 components. The corpus proves the reader, not the product. A real inventory of a
few thousand assets has never been through it.
