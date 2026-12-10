# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Parity check: the C++ core reads a CBOM the way the engine this tree ships reads it.

Run after building the core:
    cmake -S core -B core/build && cmake --build core/build
    python3 -m pytest core/tests -q

Two absences, treated differently on purpose. An unbuilt core is a normal local state, so these tests
skip: an unbuilt binary is not evidence of anything. A missing reference is not a state, it is a broken
claim, so it raises instead of skipping. That distinction is the whole of the v1.29.45 regression:
python/ was deleted, the import that named the reference went with it, and every test in this file
skipped quietly while the run that signed the tag reported success.

The reference is core/tests/cbom-assets.js. It calls the engine the site and the CLI run (src/parsers.js
for the document, src/suites.js for splitting composite names) and prints the asset list the report
renders. It is not a second implementation of the parser, so it cannot drift from the shipped one
without the shipped one drifting first.

What this file compares is the asset names, their order, and the split of every cipher suite the
fixtures carry. It does not compare display labels: the shipped engine composes a label from the
document (name plus parameter set plus curve, and a related key as "name type (ALG bits)"), while
tahsin-core prints the facts it reads and leaves composition to its caller. That is a known and
reported difference between the two, not something a test should paper over.
"""
import json
import pathlib
import shutil
import subprocess

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "core" / "build" / "tahsin-core"
BRIDGE = pathlib.Path(__file__).with_name("cbom-assets.js")
NODE = shutil.which("node")

import pytest  # noqa: E402


def _bridge(*args):
    """Run the reference, or raise: a missing reference must never read as a pass."""
    if not BRIDGE.exists():
        raise RuntimeError(
            "the parity reference is missing: " + str(BRIDGE) + ". Every test in this file would skip, "
            "and a skipped parity check is exactly the claim this step exists to make. Restore the file, "
            "or re-point these tests at whatever now owns CBOM parsing.")
    if not NODE:
        raise RuntimeError(
            "node is not on PATH, so the parity reference cannot run. Skipping here would delete the "
            "claim this step makes; install Node, which the tool needs anyway.")
    out = subprocess.run([NODE, str(BRIDGE)] + [str(a) for a in args], capture_output=True, text=True)
    if out.returncode != 0:
        raise RuntimeError("the parity reference failed: " + out.stderr.strip())
    return json.loads(out.stdout)


def reference_assets(path):
    """The assets the shipped engine finds in a document, in document order."""
    return [a["asset"] for a in _bridge(path)["assets"]]


def reference_parts(name):
    """The parts the shipped splitter makes of one composite name."""
    return _bridge("--expand", name)["parts"]


def core_assets(path):
    out = subprocess.run([str(BIN), str(path)], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


def test_the_reference_is_present():
    """Not skipped when the core is unbuilt: this test is about the reference, not the binary."""
    assert BRIDGE.exists(), "the parity reference " + str(BRIDGE) + " is gone"
    assert NODE, "node is not on PATH, so the parity reference cannot run"


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
def test_algorithm_components_keep_the_name_the_document_gives_them():
    """Algorithm assets are never renamed or split: the name in the CBOM is the name in the report."""
    path = ROOT / "sample-cbom.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    expected = [c["name"] for c in doc["components"]
                if isinstance(c.get("cryptoProperties"), dict)
                and c["cryptoProperties"].get("assetType") == "algorithm"]
    cpp = core_assets(path)
    names = [a["asset"] for a in cpp["assets"]]
    assert cpp["error"] is None
    # Subsequence check: the algorithm names appear in document order, with the protocol's
    # expanded parts allowed in between.
    it = iter(names)
    assert all(any(n == e for n in it) for e in expected)


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
def test_full_asset_parity_with_the_shipped_engine():
    """Same assets, same order, same locations as the shipped engine, including the cipher-suite
    expansion (TLS 1.2 -> ECDHE, RSA, AES-128, SHA-256 and 3DES, SHA-1 for the static-RSA suite)."""
    path = ROOT / "sample-cbom.json"
    cpp = core_assets(path)
    assert [a["asset"] for a in cpp["assets"]] == reference_assets(path)


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
def test_tls13_style_suites_match_the_shipped_engine():
    """TLS 1.3 suite names carry no WITH clause; the key exchange is the group. Both paths
    must read them the same way."""
    path = ROOT / "core" / "tests" / "fixtures" / "suites-tls13.json"
    cpp = core_assets(path)
    assert [a["asset"] for a in cpp["assets"]] == reference_assets(path)


FIXTURES = ([ROOT / "sample-cbom.json"]
            + sorted((ROOT / "core" / "tests" / "fixtures").glob("*.json"))
            + sorted((ROOT / "tests" / "fixtures").glob("*.json")))


def _cbom_docs():
    out = []
    for f in FIXTURES:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(doc, dict) and "components" in doc:
            out.append((f, doc))
    return out


def _suite_names():
    """Every cipher-suite name the CBOM fixtures carry, deduplicated, in a stable order."""
    names, seen = [], set()
    for _, doc in _cbom_docs():
        for c in doc.get("components", []) or []:
            cp = c.get("cryptoProperties") if isinstance(c, dict) else None
            if not isinstance(cp, dict) or cp.get("assetType") != "protocol":
                continue
            pp = cp.get("protocolProperties") or {}
            for cs in pp.get("cipherSuites") or []:
                n = cs.get("name") if isinstance(cs, dict) else None
                if isinstance(n, str) and n and n not in seen:
                    seen.add(n)
                    names.append(n)
    return names


# Splits where core/src/expand.cpp and src/suites.js disagree today. Listed rather than dropped: the
# test below still compares every one of them, and the check under it fails as soon as one of these
# starts agreeing, so the list cannot quietly become a place where a difference hides.
KNOWN_SPLITTER_DIVERGENCES = {
    "TLS_DHE_RSA_WITH_AES_128_CCM":
        "expand.cpp keeps the AEAD mode as its own part (DHE, RSA, AES-128, CCM) and says so in a "
        "comment that points at the Python parser, which no longer exists; src/suites.js folds the mode "
        "into the bulk cipher and drops it (DHE, RSA, AES-128). tahsin-core is not shipped, so this "
        "reaches no user; it is reported for the owner to settle, not patched here.",
}


def _core_parts(suite, tmp_path):
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [{
        "type": "cryptographic-asset", "name": "protocol", "bom-ref": "p1",
        "cryptoProperties": {"assetType": "protocol", "protocolProperties": {
            "type": "tls", "version": "1.2", "cipherSuites": [{"name": suite}]}}}]}
    path = tmp_path / "suite.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    cpp = core_assets(path)
    assert cpp["error"] is None
    return [a["asset"] for a in cpp["assets"] if a["asset"] != "TLS 1.2"]


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
@pytest.mark.parametrize("suite", _suite_names())
def test_every_cipher_suite_splits_the_way_the_shipped_splitter_splits_it(suite, tmp_path):
    """The split rules are the one piece of parsing both engines own, so they are checked name by
    name against the shipped splitter instead of only through whole fixtures."""
    got, want = _core_parts(suite, tmp_path), reference_parts(suite)
    if got != want and suite in KNOWN_SPLITTER_DIVERGENCES:
        pytest.xfail(KNOWN_SPLITTER_DIVERGENCES[suite])
    assert got == want


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
def test_a_known_splitter_divergence_has_not_quietly_gone_away(tmp_path):
    """If the two splitters start agreeing, the entry above is stale and this fails: the divergence
    has to leave the list in the same change that ends it."""
    for suite in KNOWN_SPLITTER_DIVERGENCES:
        assert _core_parts(suite, tmp_path) != reference_parts(suite), (
            suite + " now splits the same way in both engines: remove it from "
            "KNOWN_SPLITTER_DIVERGENCES, and say so in the change that aligned them")


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
def test_certificate_assets_follow_their_references():
    """A certificate names its signing algorithm and its key by bom-ref; the core follows both
    references and emits the two names it finds, in that order."""
    path = ROOT / "core" / "tests" / "fixtures" / "certificate-refs.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    by_ref = {c["bom-ref"]: c for c in doc["components"] if c.get("bom-ref")}
    cert = next(c for c in doc["components"]
                if (c.get("cryptoProperties") or {}).get("assetType") == "certificate")
    cp = cert["cryptoProperties"]["certificateProperties"]
    sig = by_ref[cp["signatureAlgorithmRef"]]["name"]
    pk = by_ref[cp["subjectPublicKeyRef"]]["name"]
    cpp = core_assets(path)
    assert cpp["error"] is None
    names = [a["asset"] for a in cpp["assets"]]
    assert names[:2] == [sig, pk], "the certificate did not resolve both references: " + repr(names)
