# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Algorithm classification. Rules are ordered: first match wins."""
from __future__ import annotations
import re
from .models import Asset

# (regex on UPPERCASE name, canonical or None, class, default role)
RULES = [
    (r"(X25519|X448|SECP\d+R1|P-?\d{3})[-_ ]?(MLKEM|ML-KEM|KYBER)\w*", "Hybrid KEM", "hybrid", "kex"),
    (r"ML-?KEM|KYBER", "ML-KEM", "pqc", "kex"),
    (r"ML-?DSA|DILITHIUM", "ML-DSA", "pqc", "signature"),
    (r"SLH-?DSA|SPHINCS", "SLH-DSA", "pqc", "signature"),
    (r"FN-?DSA|FALCON", "FN-DSA", "pqc", "signature"),
    (r"\bXMSS|\bLMS\b|\bHSS\b", "Hash-based signature", "pqc", "signature"),
    (r"3DES|TDES|DES-?EDE|DES-CBC3", "3DES", "deprecated", "encryption"),
    (r"RC4|ARCFOUR|\bRC2\b|\bDES\b|NULL|EXPORT|ANON|\bADH\b|\bAECDH\b", "Broken cipher/suite", "broken", "encryption"),
    (r"SSL ?V?[23]\b|SSLV[23]", "SSLv2/v3", "broken", "protocol"),
    (r"TLS ?V?1(\.[01])?$|TLS ?V?1\.[01]\b", "TLS 1.0/1.1", "deprecated", "protocol"),
    (r"\bMD[245]\b", "MD5", "broken", "hash"),
    (r"\bSHA-?1\b", "SHA-1", "deprecated", "hash"),
    (r"ED25519|ED448|EDDSA", "EdDSA", "vulnerable", "signature"),
    (r"X25519|X448", "ECDH (X25519/X448)", "vulnerable", "kex"),
    (r"ECDSA", "ECDSA", "vulnerable", "signature"),
    (r"ECDH", "ECDH", "vulnerable", "kex"),
    (r"SECP\d+R1|PRIME256V1|(?<![A-Z])P-?(256|384|521)\b|BRAINPOOL|\bECC\b|\bEC\b", "ECC", "vulnerable", "unknown"),
    (r"\bDSA\b|\bDSS\b", "DSA", "vulnerable", "signature"),
    (r"\bE?DHE?\b|FFDHE|DIFFIE", "DH", "vulnerable", "kex"),
    (r"\bRSA", "RSA", "vulnerable", "unknown"),
    (r"AES[-_ ]?(128|192|256)", None, "classical", "encryption"),
    (r"CHACHA20", "ChaCha20-Poly1305", "classical", "encryption"),
    (r"SHA-?(224|256|384|512)|SHA-?2|SHA3", None, "classical", "hash"),
    (r"TLS ?V?1\.[23]", "TLS 1.2/1.3", "classical", "protocol"),
]

_KEX = {"ECDHE", "DHE", "EDH", "ECDH", "DH", "ADH", "AECDH"}
_AUTH = {"RSA", "ECDSA", "DSS", "DSA"}
_BULK = ("AES", "3DES", "DES", "RC4", "CAMELLIA", "CHACHA20", "SEED", "IDEA", "ARIA", "NULL")
_BULK_RE = re.compile(r"(AES-?(?:128|192|256)|3DES|DES-CBC3|DES|RC4|CHACHA20|CAMELLIA-?\d*|NULL|SEED|IDEA|ARIA)")
_SUITE_START = re.compile(r"(ECDHE|DHE|EDH|ECDH|DH|ADH|AECDH|AES\d{3}|DES-CBC3|RC4|CAMELLIA\d*|SEED|IDEA)-")


def _hash(tok: str):
    if tok == "SHA":
        return "SHA-1"
    if tok in ("AEAD", ""):
        return None
    if tok == "MD5":
        return "MD5"
    return re.sub(r"^SHA(\d+)$", r"SHA-\1", tok)


def expand(name: str):
    """Split composite names (cipher suites, signature algorithms) into
    [(component, role|None)]. Returns [(name, None)] if not composite."""
    n = name.strip().upper()
    flat = n.replace("-", "").replace("_", "")
    m = re.fullmatch(r"(SHA\d{1,3}|MD5)WITH(RSA|ECDSA|DSA)(ENCRYPTION)?", flat)
    if m:
        return [(m.group(2), "signature"), (_hash(m.group(1)), "hash")]
    m = re.fullmatch(r"ECDSAWITH(SHA\d{1,3})", flat)
    if m:
        return [("ECDSA", "signature"), (_hash(m.group(1)), "hash")]
    iana = n.startswith(("TLS_", "SSL_"))
    if not (iana or _SUITE_START.match(n)):
        return [(name, None)]
    toks = re.split(r"[-_]", n[4:] if iana else n)
    if iana and "WITH" in toks:
        i = toks.index("WITH")
        head, tail = toks[:i], toks[i + 1:]
    elif iana:
        head, tail = [], toks            # TLS 1.3 style: kex comes from the group
    else:
        i = next((k for k, t in enumerate(toks) if t.startswith(_BULK)), len(toks))
        head, tail = toks[:i], toks[i:]
    out, kex_found = [], False
    for t in head:
        if t in _KEX:
            out.append(("DHE" if t == "EDH" else t, "kex"))
            kex_found = True
    for t in head:
        if t in _AUTH:
            out.append(("DSA" if t == "DSS" else t, "signature" if kex_found else "kex"))
    if not iana and not any(r == "kex" for _, r in out):
        out.append(("RSA", "kex"))       # OpenSSL naming: no kex token = static RSA
    joined = "-".join(tail)
    m = _BULK_RE.search(joined)
    if m:
        out.append((re.sub(r"AES-?(\d+)", r"AES-\1", m.group(1)), "encryption"))
    if tail:
        h = _hash(tail[-1])
        if h:
            out.append((h, "hash"))
    return [(nm, r) for nm, r in out if nm] or [(name, None)]


def classify(a: Asset) -> Asset:
    n = a.name.upper()
    for pat, canon, klass, role in RULES:
        m = re.search(pat, n)
        if not m:
            continue
        a.canonical = canon or m.group(0).replace("_", "-").replace(" ", "")
        a.klass = klass
        if a.role == "unknown":
            a.role = role
        break
    else:
        a.canonical, a.klass = a.name, "unknown"
        return a
    if a.canonical in ("RSA", "DH", "DSA"):
        if a.key_bits is None:
            mm = re.search(r"(?<!\d)(\d{3,5})(?!\d)", a.name)
            if mm:
                a.key_bits = int(mm.group(1))
        if a.key_bits and a.key_bits < 2048:
            a.klass = "deprecated"
            a.note = f"key size {a.key_bits} < 2048 bits: weak today, independent of quantum"
    if a.canonical == "AES-128":
        a.note = "AES-128 is generally considered acceptable post-quantum; AES-256 gives more margin (verify against current guidance)"
    if a.canonical == "ECC" and a.role == "unknown":
        a.note = "curve only: role (signature vs key exchange) unknown"
    return a
