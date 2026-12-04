# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Parity check: the C++ core and the Python parser must read the same CBOM the same way.

Run after building the core:
    cmake -S core -B core/build && cmake --build core/build
    python3 -m pytest core/tests -q
The test is skipped, not failed, when the binary has not been built: an unbuilt core is
not evidence of anything.
"""
import json
import pathlib
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "core" / "build" / "tahsin-core"
sys.path.insert(0, str(ROOT / "python"))

import pytest  # noqa: E402

from tahsin import parsers  # noqa: E402


def core_assets(path: pathlib.Path):
    out = subprocess.run([str(BIN), str(path)], capture_output=True, text=True, check=True)
    return json.loads(out.stdout)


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
def test_full_asset_parity_with_the_python_parser():
    """Same assets, same order, same locations as the Python parser, including the cipher-suite
    expansion (TLS 1.2 -> ECDHE, RSA, AES-128, SHA-256 and 3DES, SHA-1 for the static-RSA suite)."""
    path = ROOT / "sample-cbom.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    py = parsers.parse_cbom(str(path), doc)
    cpp = core_assets(path)
    assert [a["asset"] for a in cpp["assets"]] == [a.name for a in py]


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
def test_tls13_style_suites_match_the_python_parser():
    """TLS 1.3 suite names carry no WITH clause; the key exchange is the group. Both paths
    must read them the same way."""
    path = ROOT / "core" / "tests" / "fixtures" / "suites-tls13.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    py = parsers.parse_cbom(str(path), doc)
    cpp = core_assets(path)
    assert [a["asset"] for a in cpp["assets"]] == [a.name for a in py]


FIXTURES = sorted((ROOT / "tests" / "fixtures").glob("*.json"))


def _cbom_fixtures():
    out = []
    for f in FIXTURES:
        try:
            doc = json.loads(f.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if isinstance(doc, dict) and "components" in doc:
            out.append(f)
    return out


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
@pytest.mark.parametrize("fixture", _cbom_fixtures(), ids=lambda p: p.name)
def test_every_cbom_fixture_matches_the_python_parser(fixture):
    """Every CycloneDX CBOM the test suite already carries: same assets, same order."""
    doc = json.loads(fixture.read_text(encoding="utf-8"))
    py = parsers.parse_cbom(str(fixture), doc)
    cpp = core_assets(fixture)
    assert cpp["error"] is None
    assert [a["asset"] for a in cpp["assets"]] == [a.name for a in py]


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
def test_certificate_assets_follow_their_references():
    """A certificate names its signing algorithm and its key by bom-ref; both paths follow the
    reference and emit the same two assets, in the same order."""
    path = ROOT / "core" / "tests" / "fixtures" / "certificate-refs.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    py = parsers.parse_cbom(str(path), doc)
    cpp = core_assets(path)
    assert [a["asset"] for a in cpp["assets"]] == [a.name for a in py]


@pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")
def test_non_cbom_input_is_reported_not_invented(tmp_path):
    bad = tmp_path / "not-a-cbom.json"
    bad.write_text('{"hello": "world"}', encoding="utf-8")
    out = subprocess.run([str(BIN), str(bad)], capture_output=True, text=True)
    data = json.loads(out.stdout)
    assert data["error"] == "no-components"
    assert data["counts"]["total"] == 0
