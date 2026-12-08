#!/bin/sh
# Builds dist/pqcheck_<version>_all.deb from dist/pqcheck.js. Needs: dpkg-deb, gzip. Run from the repository root.
set -eu
V="$(cat cli/VERSION)"; ROOT="$(pwd)"; B="$ROOT/dist/deb-build"
# Reproducible by default: the changelog stamp and the tar mtimes come from SOURCE_DATE_EPOCH,
# so two builds of one tree are the same bytes.
: "${SOURCE_DATE_EPOCH:=$(date +%s)}"; export SOURCE_DATE_EPOCH
STAMP="$(date -u -R -d "@$SOURCE_DATE_EPOCH" 2>/dev/null || date -u -R)"
node cli/build.js >/dev/null
rm -rf "$B"; mkdir -p "$B/DEBIAN" "$B/usr/lib/pqcheck" "$B/usr/bin" "$B/usr/share/man/man1" "$B/usr/share/bash-completion/completions" "$B/usr/share/zsh/vendor-completions" "$B/usr/share/doc/pqcheck" "$B/usr/lib/systemd/system"
install -m 0755 dist/pqcheck.js "$B/usr/lib/pqcheck/pqcheck.js"
install -m 0755 packaging/systemd/pqcheck-scheduled "$B/usr/lib/pqcheck/pqcheck-scheduled"
install -m 0644 packaging/systemd/pqcheck-scan.service packaging/systemd/pqcheck-scan.timer "$B/usr/lib/systemd/system/"
ln -s ../lib/pqcheck/pqcheck.js "$B/usr/bin/pqcheck"
while read -r c; do [ -n "$c" ] && ln -s ../lib/pqcheck/pqcheck.js "$B/usr/bin/pqcheck-$c"; done < packaging/commands.txt
install -m 0755 packaging/verify-install.sh "$B/usr/lib/pqcheck/verify-install"
ln -s ../lib/pqcheck/verify-install "$B/usr/bin/pqcheck-verify-install"
gzip -9n -c packaging/man/pqcheck.1 > "$B/usr/share/man/man1/pqcheck.1.gz"
install -m 0644 packaging/completions/pqcheck.bash "$B/usr/share/bash-completion/completions/pqcheck"
install -m 0644 packaging/completions/_pqcheck "$B/usr/share/zsh/vendor-completions/_pqcheck"
install -m 0644 LICENSE "$B/usr/share/doc/pqcheck/copyright"
install -m 0644 cli/README.md "$B/usr/share/doc/pqcheck/README.md"
printf 'pqcheck (%s) kali-rolling; urgency=medium\n\n  * Command-line tool: scan declared hosts, import nmap/tshark/pcap/sslyze/testssl/Metasploit, signed ML-DSA-65 report.\n\n -- Osama Mohamed <tahsin.pqc@gmail.com>  %s\n' "$V" "$STAMP" | gzip -9n > "$B/usr/share/doc/pqcheck/changelog.gz"
SIZE=$(du -sk "$B" | cut -f1)
cat > "$B/DEBIAN/control" <<CTL
Package: pqcheck
Version: $V
Section: net
Priority: optional
Architecture: all
Depends: nodejs (>= 18)
Recommends: nmap, tshark, sslyze, testssl.sh
Suggests: metasploit-framework
Installed-Size: $SIZE
Maintainer: Osama Mohamed <tahsin.pqc@gmail.com>
Homepage: https://github.com/tahsin-pqc/tahsin
Description: post-quantum cryptography readiness, as a signed report
 Reads what nmap, tshark, sslyze, testssl.sh and Metasploit already collected
 (or probes hosts you declare with plain TLS handshakes), classifies every
 algorithm for quantum risk, and writes one dated report signed with
 ML-DSA-65. The report verifies offline. Scans only declared scope. No
 exploit code. MIT licence; the external tools are not bundled.
CTL
find "$B" -type d -exec chmod 0755 {} +
# Every mtime inside the tar comes from SOURCE_DATE_EPOCH too, not from when install ran.
find "$B" -exec touch -h -d "@$SOURCE_DATE_EPOCH" {} +
dpkg-deb --root-owner-group --build "$B" "dist/pqcheck_${V}_all.deb"
echo "built dist/pqcheck_${V}_all.deb"
