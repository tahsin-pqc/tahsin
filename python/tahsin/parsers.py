# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Input parsers: CycloneDX CBOM (JSON), openssl/testssl text, nmap XML, plain lists."""
from __future__ import annotations
import json
import re
import xml.etree.ElementTree as ET
from .algorithms import expand
from .models import Asset

MAX_BYTES = 2 * 1024 * 1024
SECRET_PATTERNS = [
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
    r"AKIA[0-9A-Z]{16}",
    r"xox[baprs]-[0-9A-Za-z-]{10,}",
    r"(?i)\b(password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*\S{6,}",
]


class SourceRejected(ValueError):
    pass


def check_secrets(text: str):
    for p in SECRET_PATTERNS:
        if re.search(p, text):
            raise SourceRejected("source looks like it contains a secret (private key, password or token); remove it and retry")


def _emit(name, out, **kw):
    """Expand composite names and append Assets."""
    for nm, role in expand(name):
        a = Asset(name=nm, **kw)
        if role:
            a.role, a.role_source = role, "scanner"
        out.append(a)


def parse_source(source: str, data, fmt: str | None = None) -> list[Asset]:
    if isinstance(data, bytes):
        if len(data) > MAX_BYTES:
            raise SourceRejected("file larger than 2 MB")
        data = data.decode("utf-8", errors="replace")
    if len(data) > MAX_BYTES:
        raise SourceRejected("file larger than 2 MB")
    check_secrets(data)
    s = data.lstrip()
    fmt = fmt or ("cbom" if s.startswith("{") else "nmap" if s.startswith("<") else "text")
    if fmt == "cbom":
        return parse_cbom(source, json.loads(data))
    if fmt == "nmap":
        return parse_nmap(source, data)
    return parse_text(source, data)


def _digits(s):
    m = re.search(r"(?<!\d)(\d{3,5})(?!\d)", s or "")
    return int(m.group(1)) if m else None


def parse_cbom(source, doc) -> list[Asset]:
    comps = doc.get("components", []) or []
    refs = {c.get("bom-ref"): c for c in comps if c.get("bom-ref")}
    out: list[Asset] = []
    for c in comps:
        cp = c.get("cryptoProperties")
        if not cp:
            continue
        props = {p.get("name"): p.get("value") for p in c.get("properties", []) if isinstance(p, dict)}
        loc = (c.get("evidence", {}).get("occurrences") or [{}])[0].get("location", "")
        base = dict(source=source, location=loc)
        t = cp.get("assetType")
        name = c.get("name", "")
        if t == "algorithm":
            ap = cp.get("algorithmProperties", {})
            prim = ap.get("primitive", "")
            role = {"signature": "signature", "kem": "kex", "key-agree": "kex", "hash": "hash",
                    "block-cipher": "encryption", "stream-cipher": "encryption", "ae": "encryption"}.get(prim)
            if props.get("tahsin:role"):
                role = props["tahsin:role"]
            bits = _digits(str(ap.get("parameterSetIdentifier", ""))) or _digits(name)
            a = Asset(name=name, category=props.get("tahsin:category", "other"), key_bits=bits, **base)
            if role:
                a.role, a.role_source = role, "cbom"
            out.append(a)
        elif t == "certificate":
            cert = cp.get("certificateProperties", {})
            ref = refs.get(cert.get("signatureAlgorithmRef"), {})
            _emit(ref.get("name") or cert.get("signatureAlgorithm") or name, out, category="certificate", **base)
            pk = refs.get(cert.get("subjectPublicKeyRef"), {})
            if pk.get("name"):
                _emit(pk["name"], out, category="certificate", key_bits=_digits(pk["name"]), **base)
        elif t == "protocol":
            pp = cp.get("protocolProperties", {})
            if pp.get("version"):
                out.append(Asset(name=f"{pp.get('type', 'TLS').upper()} {pp['version']}", category="tls", role="protocol", **base))
            for cs in pp.get("cipherSuites", []) or []:
                _emit(cs.get("name", ""), out, category="tls", **base)
    return out


_CIPHER_RE = re.compile(
    r"\b(?:TLS_[A-Z0-9_]+|(?:ECDHE|DHE|EDH|ECDH|ADH|AECDH)-[A-Za-z0-9-]+|(?:AES\d{3}|DES-CBC3|RC4|CAMELLIA\d*)-[A-Za-z0-9-]+)\b")


def parse_text(source, text) -> list[Asset]:
    out: list[Asset] = []
    base = dict(source=source)
    seen = set()
    for m in re.finditer(r"^\s*(SSLv2|SSLv3|TLS 1(?:\.[0-3])?)\s+offered(?!\s*\(not)", text, re.M):
        out.append(Asset(name=m.group(1), category="tls", role="protocol", **base))
    for m in _CIPHER_RE.finditer(text):
        if m.group(0) not in seen:
            seen.add(m.group(0))
            _emit(m.group(0), out, category="tls", **base)
    algo = re.search(r"Public Key Algorithm:\s*(\S+)", text)
    bits = re.search(r"Public-Key:\s*\((\d+) bit\)", text) or re.search(r"Server public key is (\d+) bit", text) \
        or re.search(r"Server key size\s+\w+\s+(\d+) bits", text)
    if algo:
        _emit(algo.group(1), out, category="certificate", key_bits=int(bits.group(1)) if bits else None, **base)
    for m in re.finditer(r"Signature Algorithm:\s*(\S+)", text):
        if m.group(1) not in seen:
            seen.add(m.group(1))
            _emit(m.group(1), out, category="certificate", **base)
    for m in re.finditer(r"(?:Negotiated TLS1\.3 group|Server Temp Key):\s*([^\n,]+)", text):
        out.append(Asset(name=m.group(1).strip(), category="tls", role="kex", role_source="scanner",
                         key_bits=_digits(text[m.end():m.end() + 20]), **base))
    if out:
        return out
    # plain list: "name" or "name,role,lifetime_years", one per line
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or len(line) > 80:
            continue
        parts = [p.strip() for p in line.split(",")]
        a = Asset(name=parts[0], source=source)
        if len(parts) > 1 and parts[1] in ("signature", "kex", "encryption", "hash", "protocol"):
            a.role, a.role_source = parts[1], "scanner"
        if len(parts) > 2:
            try:
                a.data_lifetime_years = float(parts[2])
            except ValueError:
                pass
        out.append(a)
    return out


def parse_nmap(source, xml_text) -> list[Asset]:
    if re.search(r"<!(DOCTYPE|ENTITY)", xml_text, re.I):
        raise SourceRejected("XML with DOCTYPE/ENTITY is rejected")
    root = ET.fromstring(xml_text)
    out: list[Asset] = []
    for host in root.iter("host"):
        el = host.find("address")
        addr = el.get("addr", "") if el is not None else ""
        for port in host.iter("port"):
            loc = f"{addr}:{port.get('portid')}"
            base = dict(source=source, location=loc, category="tls")
            for sc in port.iter("script"):
                if sc.get("id") == "ssl-enum-ciphers":
                    for t in sc.iter("table"):
                        k = t.get("key", "")
                        if re.match(r"(SSL|TLS)v", k):
                            out.append(Asset(name=k.replace("v", " ", 1) if k.startswith("TLS") else k, role="protocol", **base))
                    for e in sc.iter("elem"):
                        if e.get("key") == "name" and e.text and re.match(r"(TLS|SSL)_", e.text):
                            _emit(e.text, out, **base)
                elif sc.get("id") == "ssl-cert":
                    for e in sc.iter("elem"):
                        if e.get("key") == "sig_algo" and e.text:
                            _emit(e.text, out, **{**base, "category": "certificate"})
                    for t in sc.iter("table"):
                        if t.get("key") == "pubkey":
                            kv = {e.get("key"): e.text for e in t.iter("elem")}
                            if kv.get("type"):
                                _emit(kv["type"].upper(), out, key_bits=int(kv["bits"]) if (kv.get("bits") or "").isdigit() else None,
                                      **{**base, "category": "certificate"})
    return out
