# Real-file fixtures

- `cdx-*.json`: CycloneDX specification repository, `tools/src/test/resources/1.6` and `1.7` (valid-cryptography-*). Apache-2.0. https://github.com/CycloneDX/specification
- `cbomkit-*.json`: CBOMkit examples (flick, kafka, keycloak). Apache-2.0. https://github.com/PQCA/cbomkit/tree/main/example
- `openssl-sclient-example.com.txt`: `openssl s_client -connect example.com:443 -showcerts` run on 2026-11-30 (OpenSSL 3.0.2).
- `testssl-example.com.json` / `.txt`: testssl.sh 3.3dev (GPLv2 tool; output is data) run against example.com:443 on 2026-11-30. The run was cut off by a 100 second timeout, so it is partial.
- `nmap-ullaakut-scan_base.xml`: real nmap -oX output (nmap 4.53 format, no TLS scripts) from the Ullaakut/nmap Go library test data (MIT). https://github.com/Ullaakut/nmap
- `nmap-SYNTHETIC-ssl-enum-ciphers.xml`: SYNTHETIC, hand-written in the documented nmap ssl-enum-ciphers XML shape. NOT real nmap output.
