#!/usr/bin/env python3
"""Tahsin · تحصين | Island layer 2: wrap data-encryption keys (DEKs) to an ML-KEM-768 public key.

Verified tooling on the build host: Python `cryptography` 50.0.2 (mlkem module).
OpenSSL on that host was 3.0.2, which has NO ML-KEM, so OpenSSL is not used.
Verify the same on your target host with:  python3 islandwrap.py selftest

Roles
  keygen  run on an OFFLINE machine or separate device. Writes the private seed there.
  wrap    runs on the host. Needs only the PUBLIC key. Cannot undo itself.
  unwrap  run OFFLINE with the private seed. Never run on the host.

What this protects: wrapped DEK files, copied off the host as ciphertext.
What it does not protect: anything readable on the host right now (the active
working set), anything the attacker copied before the wrap, and the public key
file itself if the attacker replaces it before the wrap runs.
"""
import argparse, base64, hashlib, json, os, sys

KEM = "ML-KEM-768"
INFO = b"tahsin-island/v1/dek-wrap"


def _libs():
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem
        from cryptography.hazmat.primitives.kdf.hkdf import HKDF
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        return mlkem, HKDF, hashes, AESGCM
    except Exception as e:  # missing package or no ML-KEM in this build
        raise SystemExit("ML-KEM is not available through python 'cryptography' here (%s). "
                         "Layer 2 cannot run on this host." % e)


b64 = lambda b: base64.b64encode(b).decode()
unb64 = lambda s: base64.b64decode(s)


def keygen(pub_path, seed_path):
    mlkem, *_ = _libs()
    k = mlkem.MLKEM768PrivateKey.generate()
    seed = k.private_bytes_raw()
    with open(seed_path, "wb") as f:
        os.fchmod(f.fileno(), 0o600)
        f.write(seed)
    with open(pub_path, "wb") as f:
        f.write(k.public_key().public_bytes_raw())
    return hashlib.sha256(k.public_key().public_bytes_raw()).hexdigest()


def _key(ss, HKDF, hashes):
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None, info=INFO).derive(ss)


def wrap_bytes(pub_raw, dek, label):
    mlkem, HKDF, hashes, AESGCM = _libs()
    pk = mlkem.MLKEM768PublicKey.from_public_bytes(pub_raw)
    ss, ct = pk.encapsulate()
    nonce = os.urandom(12)
    aad = ("%s|%s" % (KEM, label)).encode()
    blob = AESGCM(_key(ss, HKDF, hashes)).encrypt(nonce, dek, aad)
    return {"tahsin": "Tahsin \u00b7 \u062a\u062d\u0635\u064a\u0646", "v": 1, "kem": KEM, "kdf": "HKDF-SHA256", "aead": "AES-256-GCM", "label": label,
            "pub_sha256": hashlib.sha256(pub_raw).hexdigest(), "kem_ct": b64(ct), "nonce": b64(nonce),
            "wrapped": b64(blob)}


def unwrap_bytes(seed_raw, rec):
    mlkem, HKDF, hashes, AESGCM = _libs()
    k = mlkem.MLKEM768PrivateKey.from_seed_bytes(seed_raw)
    ss = k.decapsulate(unb64(rec["kem_ct"]))
    aad = ("%s|%s" % (rec["kem"], rec["label"])).encode()
    return AESGCM(_key(ss, HKDF, hashes)).decrypt(unb64(rec["nonce"]), unb64(rec["wrapped"]), aad)


def _fsync_dir(path):
    fd = os.open(os.path.dirname(os.path.abspath(path)) or ".", os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def wrap_file(pub_path, dek_path, out_path, expected_pub_sha256=None):
    """Wrap, write, fsync file and directory, read back, then overwrite and delete the plaintext DEK. Returns evidence.
    Refuses if the public key bytes do not match expected_pub_sha256 (the same bytes are used to wrap: no race),
    and refuses to replace an existing wrapped file."""
    with open(pub_path, "rb") as f:
        pub = f.read()
    got = hashlib.sha256(pub).hexdigest()
    if expected_pub_sha256 and got != expected_pub_sha256:
        raise ValueError("public key sha256 %s does not match the pinned %s: refusing to wrap" % (got[:16], expected_pub_sha256[:16]))
    if os.path.exists(out_path):
        raise FileExistsError("wrapped file already exists, refusing to overwrite: %s" % out_path)
    with open(dek_path, "rb") as f:
        dek = f.read()
    rec = wrap_bytes(pub, dek, os.path.abspath(dek_path))
    tmp = out_path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(rec, f)
        f.flush()
        os.fsync(f.fileno())
    os.link(tmp, out_path)            # link, not rename: fails if the name appeared since the check, never replaces
    os.unlink(tmp)
    _fsync_dir(out_path)              # the new name must be durable BEFORE the plaintext is destroyed
    chk = json.load(open(out_path))
    assert chk["kem_ct"] == rec["kem_ct"] and chk["pub_sha256"] == got, "wrapped file did not read back"
    size = os.path.getsize(dek_path)
    with open(dek_path, "r+b") as f:
        f.write(b"\0" * size)
        f.flush()
        os.fsync(f.fileno())
    os.remove(dek_path)
    _fsync_dir(dek_path)
    return {"dek": dek_path, "wrapped_file": out_path, "pub_sha256": rec["pub_sha256"], "bytes": size,
            "caveat": "overwrite-then-delete is best effort: SSD wear levelling, journals, snapshots "
                      "and copy-on-write filesystems may keep old copies"}


def selftest():
    mlkem, *_ = _libs()
    k = mlkem.MLKEM768PrivateKey.generate()
    dek = os.urandom(32)
    rec = wrap_bytes(k.public_key().public_bytes_raw(), dek, "selftest")
    ok = unwrap_bytes(k.private_bytes_raw(), rec) == dek
    bad = False
    try:
        other = mlkem.MLKEM768PrivateKey.generate()
        unwrap_bytes(other.private_bytes_raw(), rec)
    except Exception:
        bad = True
    print("Tahsin \u00b7 \u062a\u062d\u0635\u064a\u0646 | islandwrap | selftest\nML-KEM-768 wrap/unwrap round trip:", "OK" if ok else "FAIL", "| wrong key rejected:", "OK" if bad else "FAIL")
    return ok and bad


def main():
    ap = argparse.ArgumentParser(prog="islandwrap", description=__doc__.split("\n")[0])
    sp = ap.add_subparsers(dest="c", required=True)
    g = sp.add_parser("keygen", help="OFFLINE machine only")
    g.add_argument("--pub", required=True)
    g.add_argument("--seed", required=True)
    w = sp.add_parser("wrap")
    w.add_argument("--pub", required=True)
    w.add_argument("--dek", required=True)
    w.add_argument("--out", required=True)
    u = sp.add_parser("unwrap", help="OFFLINE machine only")
    u.add_argument("--seed", required=True)
    u.add_argument("--wrapped", required=True)
    u.add_argument("--out", required=True)
    sp.add_parser("selftest")
    a = ap.parse_args()
    if a.c == "keygen":
        print("public key sha256 (record it somewhere other than this host):", keygen(a.pub, a.seed))
    elif a.c == "wrap":
        print(json.dumps(wrap_file(a.pub, a.dek, a.out), indent=1))
    elif a.c == "unwrap":
        dek = unwrap_bytes(open(a.seed, "rb").read(), json.load(open(a.wrapped)))
        with open(a.out, "wb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(dek)
        print("DEK written to", a.out)
    else:
        sys.exit(0 if selftest() else 1)


if __name__ == "__main__":
    main()
