# Copyright (c) 2026 Osama Mohamed. Created by Osama Mohamed.
"""Hostile-input checks for the C++ core: every limit fails closed with a clear message.

For each class of hostile file the binary must not crash (no signal, no abort), must exit 1,
must say why on stderr and in the JSON "error" field, and must emit no assets.
"""
import json
import pathlib
import subprocess

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[2]
BIN = ROOT / "core" / "build" / "tahsin-core"
pytestmark = pytest.mark.skipif(not BIN.exists(), reason="tahsin-core not built")

GOOD = ('{"bomFormat":"CycloneDX","components":[{"type":"cryptographic-asset","name":"AES-256",'
        '"cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"block-cipher"}}}]}')


def run(tmp_path, data, name="in.json"):
    p = tmp_path / name
    p.write_bytes(data if isinstance(data, bytes) else data.encode())
    r = subprocess.run([str(BIN), str(p)], capture_output=True, text=True, timeout=60)
    return r


def assert_rejected(r, needle):
    assert r.returncode == 1, f"rc={r.returncode} (negative means a signal/crash) stderr={r.stderr[:200]}"
    assert needle in r.stderr
    doc = json.loads(r.stdout)
    assert doc["error"] and needle in doc["error"]
    assert doc["assets"] == []


def test_legitimate_document_still_accepted(tmp_path):
    r = run(tmp_path, GOOD)
    assert r.returncode == 0
    assert json.loads(r.stdout)["counts"]["total"] == 1


def test_deep_nesting_rejected(tmp_path):
    n = 1_000_000
    assert_rejected(run(tmp_path, '{"a":' + "[" * n + "]" * n + "}"), "nesting too deep")


def test_deep_nesting_just_inside_limit_accepted(tmp_path):
    n = 60
    r = run(tmp_path, '{"components":[],"x":' + "[" * n + "]" * n + "}")
    assert r.returncode == 0


def test_very_wide_array_rejected(tmp_path):
    r = run(tmp_path, '{"components":[' + ",".join(["0"] * 200_000) + "]}")
    assert_rejected(r, "too many elements")


def test_very_wide_object_rejected(tmp_path):
    body = ",".join(f'"k{i}":0' for i in range(200_000))
    assert_rejected(run(tmp_path, "{" + body + "}"), "too many members")


def test_huge_string_rejected(tmp_path):
    r = run(tmp_path, '{"components":[],"x":"' + "A" * (3 * 1024 * 1024) + '"}')
    assert_rejected(r, "string too long")


def test_huge_key_rejected(tmp_path):
    r = run(tmp_path, '{"' + "K" * (3 * 1024 * 1024) + '":1}')
    assert_rejected(r, "string too long")


def test_duplicate_keys_rejected(tmp_path):
    assert_rejected(run(tmp_path, '{"components":[],"components":[]}'), "duplicate key")


def test_ten_megabyte_file_rejected(tmp_path):
    data = GOOD + " " * (10 * 1024 * 1024)
    assert_rejected(run(tmp_path, data), "input too large")


def test_endless_input_does_not_exhaust_memory():
    r = subprocess.run([str(BIN), "/dev/zero"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 1
    assert "input too large" in r.stderr


@pytest.mark.parametrize("cut", [1, 20, 60, 120, len(GOOD) - 1])
def test_truncated_json_rejected(tmp_path, cut):
    r = run(tmp_path, GOOD[:cut])
    assert r.returncode == 1, r.stderr
    assert json.loads(r.stdout)["error"].startswith("not-json")
    assert r.stderr.strip()


def test_truncated_real_sample_rejected(tmp_path):
    raw = (ROOT / "sample-cbom.json").read_bytes()
    r = run(tmp_path, raw[: len(raw) // 2])
    assert r.returncode == 1 and r.stderr.strip()


@pytest.mark.parametrize("num", ["1e999", "-1e999", "1" * 100, "-", "1e"])
def test_oversized_or_bad_numbers_rejected(tmp_path, num):
    r = run(tmp_path, '{"components":[],"n":' + num + "}")
    assert r.returncode == 1, r.stderr
    assert r.stderr.strip()


def test_bad_unicode_escape_rejected_cleanly(tmp_path):
    r = run(tmp_path, '{"components":[],"s":"\\uZZZZ"}')
    assert r.returncode == 1 and "escape" in r.stderr
