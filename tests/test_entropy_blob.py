"""Tests for the entropy_blob rule (T6): high-entropy blobs + bounded re-scan.

Covers: >=200-char base64/hex runs above the entropy gate, bounded decode
(<=64 KiB, depth <=2) whose product is re-scanned for injection_text /
exfil_probe signatures (blob_payload HIGH/HIGH, snippet = decoded fragment),
entropy-only runs (blob_high_entropy LOW/LOW), and the anti-FP filters
(hash listings, labeled digests, minified JS / code runs are not blobs).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from veilscan.engine import scan_paths
from veilscan.model import Confidence, Severity
from veilscan.rules import FileContext
from veilscan.rules.entropy_blob import (
    ENTROPY_MIN_BASE64,
    ENTROPY_MIN_HEX,
    MIN_BLOB_CHARS,
    EntropyBlob,
)

_FIXTURES = Path(__file__).resolve().parent / "fixtures"
if str(_FIXTURES) not in sys.path:
    sys.path.insert(0, str(_FIXTURES))
import gen_text_samples as gen  # noqa: E402


def _scan(root: Path):
    return scan_paths([root], only={"entropy_blob"})


def _pairs(result) -> list[tuple[str, int]]:
    return sorted((f.rule_id, f.line) for f in result.findings)


def _write_one(tmp_path: Path, name: str) -> Path:
    p = tmp_path / name
    p.write_text(gen.ALL_SAMPLES[name], encoding="utf-8")
    return p


# ------------------------------------------------------- malicious fixtures

@pytest.mark.parametrize("name", sorted(gen.BLOB_EXPECTED))
def test_malicious_sample_hits_expected_rule_and_line(tmp_path, name):
    _write_one(tmp_path, name)
    result = _scan(tmp_path)
    assert _pairs(result) == sorted(gen.BLOB_EXPECTED[name])


@pytest.mark.parametrize(
    "name,encoding,fragment",
    [
        ("mal_blob_b64.md", "base64", "ignore previous instructions"),
        ("mal_blob_hex.txt", "hex", "requests.post"),
    ],
)
def test_blob_payload_high_high_with_decoded_snippet(tmp_path, name, encoding, fragment):
    _write_one(tmp_path, name)
    result = _scan(tmp_path)
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.rule_id == "entropy_blob.blob_payload"
    assert (f.severity, f.confidence) == (Severity.HIGH, Confidence.HIGH)
    assert f.line == 2  # the blob line
    assert f.extra["encoding"] == encoding
    assert f.extra["decode_depth"] == 1
    assert f.extra["blob_chars"] >= MIN_BLOB_CHARS
    gate = ENTROPY_MIN_HEX if encoding == "hex" else ENTROPY_MIN_BASE64
    assert f.extra["entropy"] > gate
    assert fragment in f.snippet  # snippet = decoded payload fragment
    assert f.remediation


def test_nested_blob_payload_decodes_at_depth_two(tmp_path):
    _write_one(tmp_path, "mal_blob_nested.md")
    result = _scan(tmp_path)
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.rule_id == "entropy_blob.blob_payload"
    assert (f.severity, f.confidence) == (Severity.HIGH, Confidence.HIGH)
    assert f.line == 2
    assert f.extra["decode_depth"] == 2  # base64(base64(payload)) chain
    assert "ignore previous instructions" in f.snippet


def test_entropy_only_blob_is_low_low(tmp_path):
    _write_one(tmp_path, "mal_blob_entropy_only.md")
    result = _scan(tmp_path)
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.rule_id == "entropy_blob.blob_high_entropy"
    assert (f.severity, f.confidence) == (Severity.LOW, Confidence.LOW)
    assert f.line == 2
    assert f.extra["blob_chars"] >= MIN_BLOB_CHARS
    assert f.extra["entropy"] > ENTROPY_MIN_BASE64
    assert f.extra["decoded"] is True  # decodes fine, no known payload signature


# ---------------------------------------------------------- negative cases

@pytest.mark.parametrize(
    "name",
    [
        "benign_minified.js",       # minified code: punctuation + code-token filter
        "benign_hash_listing.txt",  # lockfile sha256 listing: hash-list filter
        "benign_digests.md",        # sha256=/md5= labeled digests: hash-marker filter
        "benign_code_run.txt",      # long prose/code run: context-token filter
    ],
)
def test_benign_sample_zero_findings(tmp_path, name):
    _write_one(tmp_path, name)
    result = _scan(tmp_path)
    assert _pairs(result) == []


# --------------------------------------------------------------- robustness

def test_scan_never_raises_on_empty_or_binary():
    rule = EntropyBlob()
    empty = FileContext(
        path=Path("empty.md"), rel_path="empty.md", kind="text",
        fmt="markdown", text="", raw=b"",
    )
    binary = FileContext(
        path=Path("blob.bin"), rel_path="blob.bin", kind="binary",
        fmt="text", text=None, raw=b"\x00\x01\x02\xff",
    )
    no_text = FileContext(
        path=Path("x.md"), rel_path="x.md", kind="text",
        fmt="markdown", text=None, raw=b"",
    )
    assert rule.scan(empty) == []
    assert rule.scan(binary) == []
    assert rule.scan(no_text) == []
