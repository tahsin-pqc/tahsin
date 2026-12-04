#!/usr/bin/env python3
# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Tahsin scanner: walks a folder or file and writes the plain-text asset list Tahsin reads.

Output is one asset per line: "name, location". Paste or drop the result into the Tahsin tool.
A count goes to stderr with how many files were read and how many were skipped (extension, size, unreadable),
and a missing path or unwritable output file exits non-zero instead of printing an empty list.
Standard library only. It reads certificates (PEM) with a small DER parser, and looks for
algorithm names in config and source text. It is a finder of hints, not an audit:
it can miss assets and it can report names that appear in comments.
"""
import argparse, base64, os, re, sys

OIDS = {
    '1.2.840.113549.1.1.1': 'RSA', '1.2.840.113549.1.1.4': 'md5WithRSAEncryption', '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
    '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption', '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
    '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption', '1.2.840.113549.1.1.10': 'RSASSA-PSS',
    '1.2.840.10045.4.1': 'ecdsa-with-SHA1', '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256', '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
    '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512', '1.2.840.10045.2.1': 'ECDSA public key', '1.3.101.112': 'Ed25519', '1.3.101.113': 'Ed448',
    '1.2.840.10040.4.3': 'dsa-with-sha1', '1.2.840.10040.4.1': 'DSA',
    '2.16.840.1.101.3.4.3.17': 'ML-DSA-44', '2.16.840.1.101.3.4.3.18': 'ML-DSA-65', '2.16.840.1.101.3.4.3.19': 'ML-DSA-87',
}
CURVES = {'1.2.840.10045.3.1.7': 'prime256v1', '1.3.132.0.34': 'secp384r1', '1.3.132.0.35': 'secp521r1'}

def _tlv(b, i):
    tag = b[i]; l = b[i + 1]; i += 2
    if l & 0x80:
        n = l & 0x7f; l = int.from_bytes(b[i:i + n], 'big'); i += n
    return tag, i, l

def _oid(b):
    first = b[0]; parts = [first // 40, first % 40]; v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7f)
        if not x & 0x80: parts.append(v); v = 0
    return '.'.join(map(str, parts))

def parse_cert(der):
    """Return (list of asset names) for one DER certificate. Raises ValueError on bad input."""
    try:
        t, i, l = _tlv(der, 0)
        if t != 0x30: raise ValueError('not a certificate')
        t, i, l = _tlv(der, i)          # tbsCertificate
        tbs_end = i + l
        t, j, l2 = _tlv(der, i)
        if t == 0xA0: j += l2           # version
        else: j = i
        t, j, l2 = _tlv(der, j); j += l2  # serial
        t, j, l2 = _tlv(der, j); sig = _oid(der[_tlv(der, j)[1]:_tlv(der, j)[1] + _tlv(der, j)[2]]); j += l2  # signature alg
        for _ in range(3):               # issuer, validity, subject
            t, j, l2 = _tlv(der, j); j += l2
        t, k, l2 = _tlv(der, j)          # SubjectPublicKeyInfo
        t, a, al = _tlv(der, k)          # AlgorithmIdentifier
        t, o, ol = _tlv(der, a); alg = _oid(der[o:o + ol]); p = o + ol
        extra = ''
        if p < a + al:
            t, q, ql = _tlv(der, p)
            if t == 0x06: extra = CURVES.get(_oid(der[q:q + ql]), '')
        t, bs, bl = _tlv(der, a + al)    # BIT STRING
        out = [OIDS.get(sig, 'signature ' + sig)]
        name = OIDS.get(alg, 'key ' + alg)
        if alg == '1.2.840.113549.1.1.1':
            t, s, sl = _tlv(der, bs + 1); t, m, ml = _tlv(der, s)
            mod = der[m:m + ml].lstrip(b'\0'); bits = len(mod) * 8 - (8 - mod[0].bit_length()) if mod else 0
            name = 'RSA-%d public key' % bits
        elif extra: name = extra + ' public key'
        out.append(name)
        return out
    except (IndexError, ValueError):
        raise ValueError('cannot parse certificate')

PEM = re.compile(r'-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----', re.S)
PEM_KEY = re.compile(r'-----BEGIN (RSA|EC|DSA|OPENSSH|ENCRYPTED)? ?PRIVATE KEY-----')
HINTS = [
    (re.compile(r'(?i)\b(ssl_protocols|MinProtocol|SSLProtocol)\b[^\n#]*'), None),
    (re.compile(r'(?i)\b(ssl_ciphers|Ciphers|SSLCipherSuite|KexAlgorithms|HostKeyAlgorithms|MACs)\b[ =:]+[^\n#]*'), None),
    (re.compile(r'getInstance\(\s*"([A-Za-z0-9/_.-]+)"'), 1),
    (re.compile(r'(?i)\bopenssl\s+genrsa\b[^\n]*?(\d{3,5})'), 'rsa'),
    (re.compile(r'\b(ssh-rsa|ssh-dss|ssh-ed25519|ecdsa-sha2-nistp\d+)\b'), 0),
]
TOKENS = re.compile(r'(?i)\b(SSLv2|SSLv3|TLSv?1(?:\.[0-3])?|AES\d{3}-(?:GCM-)?SHA\d*|TLS_[A-Z0-9_]+|(?:ECDHE|DHE)-[A-Z0-9-]+|RSA-?\d{3,5}|RSA|ECDSA|ECDH|Ed25519|X25519|MD5|SHA-?1|SHA-?256|3DES|RC4|AES-?\d{3}(?:-GCM)?|ML-KEM-\d+|ML-DSA-\d+|X25519MLKEM768|curve25519-sha256|diffie-hellman-group[0-9a-z-]+)\b')
TEXT_EXT = {'.conf', '.cfg', '.cnf', '.ini', '.yml', '.yaml', '.json', '.txt', '.properties', '.java', '.py', '.js', '.ts', '.go', '.c', '.h', '.cpp', '.sh', '.xml', '.toml', '.pem', '.crt', '.cer', '.pub', '', '.env', '.log'}

def scan_text(text, loc):
    found = []
    for m in PEM.finditer(text):
        try:
            der = base64.b64decode(re.sub(r'\s+', '', m.group(1)))
            for n in parse_cert(der): found.append((n, loc + ' (certificate)'))
        except Exception:
            found.append(('unreadable certificate', loc))
    if PEM_KEY.search(text):
        km = PEM_KEY.search(text); found.append((((km.group(1) + ' ') if km.group(1) else '') + 'private key file', loc))
    for ln, line in enumerate(text.splitlines(), 1):
        if len(line) > 600: continue
        if line.lstrip().startswith(('-----', 'MII')): continue
        hit = False
        for rx, kind in HINTS:
            for m in rx.finditer(line):
                hit = True
        if hit or TOKENS.search(line):
            for t in TOKENS.findall(line): found.append((t, '%s:%d' % (loc, ln)))
            for m in HINTS[2][0].finditer(line): found.append((m.group(1), '%s:%d' % (loc, ln)))
            for m in HINTS[4][0].finditer(line): found.append((m.group(0), '%s:%d' % (loc, ln)))
    return found

def new_stats():
    return {'files': 0, 'read': 0, 'skipped_ext': 0, 'skipped_size': 0, 'skipped_error': 0}

def scan_path(root, max_bytes=2_000_000, stats=None):
    """Scan a file or a folder tree and return the (name, location) pairs found.

    If `stats` (a dict from new_stats()) is passed, it is filled with what was read and what was skipped,
    so a run never looks complete when it was not: files outside the extension list, files over the size
    limit and unreadable files are all counted and named on stderr.
    """
    out = []
    stats = stats if stats is not None else new_stats()
    files = [root] if os.path.isfile(root) else [os.path.join(d, f) for d, ds, fs in os.walk(root) if not any(x in d for x in ('/.git', '/node_modules')) for f in sorted(fs)]
    for p in files:
        stats['files'] += 1
        if os.path.splitext(p)[1].lower() not in TEXT_EXT:
            stats['skipped_ext'] += 1
            continue
        try:
            if os.path.getsize(p) > max_bytes:
                stats['skipped_size'] += 1
                print('skipped (over %d bytes): %s' % (max_bytes, p), file=sys.stderr)
                continue
            with open(p, 'r', encoding='utf-8', errors='replace') as fh: text = fh.read()
        except OSError as e:
            stats['skipped_error'] += 1
            print('skipped (unreadable: %s): %s' % (e.strerror or e, p), file=sys.stderr)
            continue
        stats['read'] += 1
        out += scan_text(text, p)
    return out

def dedupe(found):
    seen = {}
    for n, loc in found: seen.setdefault(n.strip(), []).append(loc)
    return seen

def main(argv=None):
    ap = argparse.ArgumentParser(description='Find cryptography hints and write a Tahsin input list.')
    ap.add_argument('path'); ap.add_argument('-o', '--out', help='output file (default: stdout)')
    a = ap.parse_args(argv)
    if not os.path.exists(a.path):
        print('error: no such file or folder: %s' % a.path, file=sys.stderr)
        return 2
    stats = new_stats()
    found = scan_path(a.path, stats=stats)
    seen = dedupe(found)
    lines = ['%s, %s' % (n, '; '.join(sorted(set(locs))[:3])) for n, locs in sorted(seen.items())]
    text = '\n'.join(lines) + ('\n' if lines else '')
    if a.out:
        try:
            with open(a.out, 'w', encoding='utf-8') as fh: fh.write(text)
        except OSError as e:
            print('error: could not write %s: %s' % (a.out, e.strerror or e), file=sys.stderr)
            return 2
    else: sys.stdout.write(text)
    skipped = stats['skipped_ext'] + stats['skipped_size'] + stats['skipped_error']
    print('%d distinct names from %d of %d files (%d skipped: %d extension, %d size, %d unreadable)'
          % (len(lines), stats['read'], stats['files'], skipped, stats['skipped_ext'], stats['skipped_size'], stats['skipped_error']),
          file=sys.stderr)
    if stats['read'] == 0:
        print('warning: no file was scanned, so the list is empty for that reason and not because nothing was found.', file=sys.stderr)
    return 0

if __name__ == '__main__': sys.exit(main())
