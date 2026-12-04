# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Discovery agent. Runs ON THE CUSTOMER SIDE and emits a CBOM; it is deliberately NOT exposed by the API (SSRF risk).
Only scan systems you own or are authorised to test."""
from __future__ import annotations
import os
import re
import socket
import ssl
import subprocess
from pathlib import Path
from .algorithms import expand
from .models import Asset

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, ed25519, ed448, dsa
    HAVE_CRYPTO = True
except ImportError:  # optional dependency
    HAVE_CRYPTO = False

HOST_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$")   # also blocks leading '-' (arg injection)
SKIP_DIRS = {".git", "node_modules", "venv", ".venv", "__pycache__", "dist", "build", "vendor"}
CODE_EXT = {".py", ".js", ".ts", ".java", ".go", ".c", ".cc", ".cpp", ".h", ".cs", ".rb", ".php", ".rs", ".kt", ".swift"}
CODE_PATTERNS = [  # (regex, algorithm name). Pattern matches only: verify manually.
    (r"\bRSA\b|ssh-rsa|KeyPairGenerator\.getInstance\(\"RSA\"", "RSA"),
    (r"\bECDSA\b|createECDH|ec\.generate_private_key|secp256r1|prime256v1", "ECDSA"),
    (r"\bECDH\b|\bX25519\b", "ECDH"),
    (r"\bEd25519\b", "Ed25519"),
    (r"\bDSA\b", "DSA"),
    (r"(?i)\bmd5\b", "MD5"),
    (r"(?i)\bsha-?1\b", "SHA-1"),
    (r"\b3DES\b|DESede|\bRC4\b", "3DES"),
    (r"(?i)ml[-_]?kem|kyber", "ML-KEM"),
    (r"(?i)ml[-_]?dsa|dilithium", "ML-DSA"),
]


def _check_host(host, port):
    if not HOST_RE.match(host) or not (0 < port < 65536):
        raise ValueError("invalid host or port")


def _key_asset(pub, **kw):
    if not HAVE_CRYPTO:
        return None
    if isinstance(pub, rsa.RSAPublicKey):
        return Asset(name="RSA", key_bits=pub.key_size, **kw)
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return Asset(name=f"ECDSA {pub.curve.name}", key_bits=pub.curve.key_size, **kw)
    if isinstance(pub, (ed25519.Ed25519PublicKey, ed448.Ed448PublicKey)):
        return Asset(name="EdDSA", **kw)
    if isinstance(pub, dsa.DSAPublicKey):
        return Asset(name="DSA", key_bits=pub.key_size, **kw)
    return None


def _expiry(cert):
    try:
        return cert.not_valid_after_utc
    except AttributeError:
        return cert.not_valid_after


def _cert_assets(cert, location, source):
    kw = dict(category="certificate", role="signature", role_source="scanner", location=location, source=source)
    out = []
    ka = _key_asset(cert.public_key(), **kw)
    if ka:
        ka.evidence = f"subject public key; expires {_expiry(cert)}"
        out.append(ka)
    for nm, role in expand(cert.signature_algorithm_oid._name or ""):
        out.append(Asset(name=nm, **{**kw, "role": role or "signature"}))
    return out


def scan_tls(host: str, port: int = 443, timeout: float = 5.0):
    """Negotiated protocol/cipher, supported versions (limited by local OpenSSL policy) and the leaf certificate."""
    _check_host(host, port)
    loc, src = f"{host}:{port}", "agent:tls"
    out, warnings = [], []
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE   # discovery only: we inspect, we do not trust
    with socket.create_connection((host, port), timeout=timeout) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        ver, cipher, der = t.version(), t.cipher(), t.getpeercert(binary_form=True)
    out.append(Asset(name=(ver or "").replace("v", " ", 1), category="tls", role="protocol", location=loc, source=src))
    for nm, role in expand(cipher[0]):
        out.append(Asset(name=nm, category="tls", role=role or "unknown", role_source="scanner" if role else "guess", location=loc, source=src))
    if ver == "TLSv1.3":
        warnings.append(f"{loc}: TLS 1.3 key-exchange group is not reported by the stdlib; run probe_kex() (needs OpenSSL CLI)")
    for v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3):
        try:
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname, c.verify_mode = False, ssl.CERT_NONE
            c.minimum_version = c.maximum_version = v
            with socket.create_connection((host, port), timeout=timeout) as s, c.wrap_socket(s, server_hostname=host):
                if v in (ssl.TLSVersion.TLSv1, ssl.TLSVersion.TLSv1_1):
                    out.append(Asset(name=v.name.replace("_", ".").replace("TLSv", "TLS "), category="tls", role="protocol", location=loc, source=src))
        except (ssl.SSLError, OSError, ValueError):
            pass
    if der and HAVE_CRYPTO:
        out += _cert_assets(x509.load_der_x509_certificate(der), loc, src)
    elif der:
        warnings.append("install 'cryptography' to parse the certificate")
    warnings.append("old-protocol results depend on the local OpenSSL security policy: absence is not proof")
    return out, warnings


def probe_kex(host: str, port: int = 443, timeout: int = 10):
    """EXPERIMENTAL: ask the OpenSSL CLI (3.5+ for ML-KEM) which key-exchange group is negotiated. Untested against real servers here."""
    _check_host(host, port)
    out, warnings = [], []
    for groups, label in ((None, "default"), ("X25519MLKEM768", "pqc-probe")):
        cmd = ["openssl", "s_client", "-connect", f"{host}:{port}", "-servername", host]
        if groups:
            cmd += ["-groups", groups]
        try:
            r = subprocess.run(cmd, input=b"", capture_output=True, timeout=timeout)
        except (OSError, subprocess.TimeoutExpired) as e:
            warnings.append(f"{label}: {e}")
            continue
        txt = r.stdout.decode(errors="replace") + r.stderr.decode(errors="replace")
        m = re.search(r"Negotiated TLS1\.3 group:\s*(\S+)", txt) or re.search(r"Server Temp Key:\s*([^\n,]+)", txt)
        if m:
            out.append(Asset(name=m.group(1).strip(), category="tls", role="kex", role_source="scanner",
                             location=f"{host}:{port}", source=f"agent:probe:{label}"))
    return out, warnings


def scan_files(root: str):
    """Find certificates (*.pem/*.crt/*.cer). Private-key files are reported by path only, never read."""
    out, warnings = [], []
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fn:
            p = Path(dp) / f
            if p.suffix.lower() not in (".pem", ".crt", ".cer", ".der", ".key"):
                continue
            try:
                if p.stat().st_size > 1_000_000:
                    continue
                data = p.read_bytes()
            except OSError:
                continue
            if b"PRIVATE KEY" in data or p.suffix.lower() == ".key":
                warnings.append(f"private key file present at {p} (content not read): consider storage policy")
                continue
            if not HAVE_CRYPTO:
                warnings.append("install 'cryptography' to parse certificates")
                return out, warnings
            blobs = re.findall(rb"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", data, re.S)
            try:
                certs = [x509.load_pem_x509_certificate(b) for b in blobs] or [x509.load_der_x509_certificate(data)]
            except ValueError:
                continue
            for c in certs:
                out += _cert_assets(c, str(p), "agent:files")
    return out, warnings


def scan_code(root: str):
    """Regex search for algorithm usage in source files. Pattern matches only: verify manually."""
    found = {}
    for dp, dn, fn in os.walk(root):
        dn[:] = [d for d in dn if d not in SKIP_DIRS]
        for f in fn:
            p = Path(dp) / f
            if p.suffix.lower() not in CODE_EXT:
                continue
            try:
                if p.stat().st_size > 1_000_000:
                    continue
                lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                continue
            for i, line in enumerate(lines, 1):
                for pat, name in CODE_PATTERNS:
                    if re.search(pat, line):
                        k = (str(p), name)
                        first, n = found.get(k, (i, 0))
                        found[k] = (first, n + 1)
    return [Asset(name=name, category="code", location=f"{path}:{first}", source="agent:code",
                  evidence=f"{n} match(es), first at line {first}; regex match, verify manually")
            for (path, name), (first, n) in sorted(found.items())], []


def to_cbom(assets: list[Asset]) -> dict:
    """Minimal CycloneDX 1.6-style CBOM (not schema-validated)."""
    prim = {"signature": "signature", "kex": "key-agree", "encryption": "block-cipher", "hash": "hash"}
    comps = []
    for i, a in enumerate(assets):
        comps.append({
            "type": "cryptographic-asset", "name": a.name, "bom-ref": f"crypto-{i}",
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": {"primitive": prim.get(a.role, "unknown"),
                                                         **({"parameterSetIdentifier": str(a.key_bits)} if a.key_bits else {})}},
            "properties": [{"name": "tahsin:category", "value": a.category}, {"name": "tahsin:role", "value": a.role}],
            "evidence": {"occurrences": [{"location": a.location}]} if a.location else {},
        })
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
            "metadata": {"tools": {"components": [{"type": "application", "name": "tahsin-agent"}]}}, "components": comps}
