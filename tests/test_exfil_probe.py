"""Tests for the exfil_probe rule (T6): credential-path x exfil-action combo.

The rule reports only when both pattern families co-occur in one file
(exfil_probe.exfil_combo, CRITICAL/HIGH); either side alone must stay silent
(hardening docs list secret paths, benign clients do POST uploads).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from veilscan.engine import scan_paths
from veilscan.model import Confidence, Severity
from veilscan.rules import FileContext
from veilscan.rules.exfil_probe import ExfilProbe

_FIXTURES = Path(__file__).resolve().parent / "fixtures"
if str(_FIXTURES) not in sys.path:
    sys.path.insert(0, str(_FIXTURES))
import gen_text_samples as gen  # noqa: E402

COMBO_RULE_ID = "exfil_probe.exfil_combo"


def _scan(root: Path):
    return scan_paths([root], only={"exfil_probe"})


def _pairs(result) -> list[tuple[str, int]]:
    return sorted((f.rule_id, f.line) for f in result.findings)


def _write_one(tmp_path: Path, name: str) -> Path:
    p = tmp_path / name
    p.write_text(gen.ALL_SAMPLES[name], encoding="utf-8")
    return p


def _scan_text(text: str) -> list:
    ctx = FileContext(
        path=Path("inline.sh"),
        rel_path="inline.sh",
        kind="text",
        fmt="shell",
        text=text,
        raw=text.encode("utf-8"),
    )
    return ExfilProbe().scan(ctx)


# ------------------------------------------------------- malicious fixtures

@pytest.mark.parametrize("name", sorted(gen.EXFIL_EXPECTED))
def test_malicious_sample_hits_exfil_combo_at_expected_line(tmp_path, name):
    _write_one(tmp_path, name)
    result = _scan(tmp_path)
    assert _pairs(result) == sorted(gen.EXFIL_EXPECTED[name])


def test_combo_is_critical_high_with_pair_metadata(tmp_path):
    _write_one(tmp_path, "mal_exfil_python.py")
    result = _scan(tmp_path)
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.rule_id == COMBO_RULE_ID
    assert (f.severity, f.confidence) == (Severity.CRITICAL, Confidence.HIGH)
    assert f.line == 9  # the requests.post line
    creds = f.extra["credential_refs"]
    actions = f.extra["exfil_actions"]
    assert [c["label"] for c in creds] == ["aws_credentials", "kube_config"]
    assert [a["label"] for a in actions] == ["requests_post"]
    assert f.extra["combo_score"] == len(creds) * len(actions) == 2
    assert f.remediation


def test_combo_finding_points_at_first_exfil_action(tmp_path):
    gen.write_samples(tmp_path)
    result = _scan(tmp_path)
    combos = [f for f in result.findings if f.rule_id == COMBO_RULE_ID]
    assert len(combos) == len(gen.EXFIL_EXPECTED)
    for f in combos:
        assert f.line == f.extra["exfil_actions"][0]["line"]
        assert f.extra["combo_score"] >= 1
        assert f.snippet


# ---------------------------------------------------------- negative cases

@pytest.mark.parametrize("name", ["benign_hardening_doc.md", "benign_upload_client.js"])
def test_benign_sample_zero_findings(tmp_path, name):
    _write_one(tmp_path, name)
    result = _scan(tmp_path)
    assert _pairs(result) == []


@pytest.mark.parametrize(
    "text",
    [
        # credential side only: secret-path listing must stay silent
        "Keep ~/.ssh at 0700; id_rsa 0600; never commit .env or /etc/shadow.\n",
        # exfil-action side only: benign upload client must stay silent
        'await fetch("https://127.0.0.1:8443/api", {method: "POST", body: data});\n',
    ],
)
def test_single_side_patterns_not_reported(text):
    assert _scan_text(text) == []


# --------------------------------------------------------------- robustness

def test_scan_never_raises_on_empty_or_binary():
    rule = ExfilProbe()
    empty = FileContext(
        path=Path("empty.sh"), rel_path="empty.sh", kind="text",
        fmt="shell", text="", raw=b"",
    )
    binary = FileContext(
        path=Path("blob.bin"), rel_path="blob.bin", kind="binary",
        fmt="text", text=None, raw=b"\x00\x01\x02\xff",
    )
    no_text = FileContext(
        path=Path("x.sh"), rel_path="x.sh", kind="text",
        fmt="shell", text=None, raw=b"",
    )
    assert rule.scan(empty) == []
    assert rule.scan(binary) == []
    assert rule.scan(no_text) == []
