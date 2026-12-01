# Real-file fixtures

- `cdx-*.json`: CycloneDX specification repository, `tools/src/test/resources/1.6` and `1.7` (valid-cryptography-*). Apache-2.0. https://github.com/CycloneDX/specification
- `cbomkit-*.json`: CBOMkit examples (flick, kafka, keycloak). Apache-2.0. https://github.com/PQCA/cbomkit/tree/main/example
- `openssl-sclient-example.com.txt`: `openssl s_client -connect example.com:443 -showcerts` run on 2026-11-30 (OpenSSL 3.0.2).
- `testssl-example.com.json` / `.txt`: testssl.sh 3.3dev (GPLv2 tool; output is data) run against example.com:443 on 2026-11-30. The run was cut off by a 100 second timeout, so it is partial.
- `nmap-ullaakut-scan_base.xml`: real nmap -oX output (nmap 4.53 format, no TLS scripts) from the Ullaakut/nmap Go library test data (MIT). https://github.com/Ullaakut/nmap
- `nmap-SYNTHETIC-ssl-enum-ciphers.xml`: SYNTHETIC, hand-written in the documented nmap ssl-enum-ciphers XML shape. NOT real nmap output.
- `nmap-7.95-real-ssl-enum-ciphers-localhost.xml`: REAL nmap 7.95 output (`-sT -sV --script ssl-enum-ciphers,ssl-cert -oX`) against a local `openssl s_server` (OpenSSL 3.5, TLS 1.2, self-signed RSA 2048 cert) on 127.0.0.1, run on 2026-12-01 in the Tahsin crash-test sandbox. One scan, localhost only.
- `certs/`: REAL certificates generated with OpenSSL 3.0.2 on 2026-12-01 in the Tahsin crash-test sandbox, for the X.509 parser tests. `rsa2048.crt` (RSA 2048, SHA-256), `ecp256.crt` (ECDSA P-256), `sha1rsa1024.crt` (RSA 1024 with a real SHA-1 signature: `openssl req -x509 -newkey rsa:1024 -sha1`), `ca.crt` (CA:TRUE basic-constraints), `ed25519.crt` (Ed25519). All self-signed with throwaway keys; the private keys were deleted after generation.
- `openssh-portable-sshd_config`, `openssh-portable-ssh_config`: the REAL default config files from the OpenSSH portable repository (BSD licence), https://github.com/openssh/openssh-portable, fetched 2026-12-01. Nearly every line is a commented-out example, so they test that commented lines are not reported as findings.
