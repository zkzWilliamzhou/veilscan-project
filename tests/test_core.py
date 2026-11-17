"""Core contract tests: model, registry, engine, CLI."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from veilscan import cli
from veilscan.engine import detect_fmt, scan_paths
from veilscan.model import Confidence, Finding, Severity
from veilscan.rules import all_rules

EXPECTED_RULE_IDS = {
    "hidden_media",
    "unicode_tricks",
    "install_hooks",
    "injection_text",
    "exfil_probe",
    "entropy_blob",
}


def test_finding_roundtrip():
    f = Finding(
        rule_id="x.y",
        severity=Severity.HIGH,
        confidence=Confidence.MEDIUM,
        message="msg",
        path="a/b.md",
        line=3,
        snippet="snip",
        remediation="fix it",
    )
    d = f.to_dict()
    assert d["severity"] == "high"
    assert d["confidence"] == "medium"
    assert d["line"] == 3
    json.dumps(d)  # must be JSON-serializable


def test_registry_loads_all_rules():
    ids = {r.meta.id for r in all_rules()}
    assert ids == EXPECTED_RULE_IDS


def test_detect_fmt_tokens():
    png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 16
    assert detect_fmt(Path("x.png"), png) == ("image", "png")
    assert detect_fmt(Path("SKILL.md"), b"hello") == ("text", "skill_md")
    assert detect_fmt(Path(".github/workflows/ci.yml"), b"x: 1") == ("text", "actions")
    assert detect_fmt(Path("a.bin"), b"\x00\x01\x02") == ("binary", "binary")


def test_engine_skips_excluded_dirs(tmp_path):
    (tmp_path / "ok.md").write_text("fine", encoding="utf-8")
    nm = tmp_path / "node_modules"
    nm.mkdir()
    (nm / "bad.md").write_text("should be skipped", encoding="utf-8")
    result = scan_paths([tmp_path])
    assert result.files_scanned == 1
    assert all("node_modules" not in f.path for f in result.findings)


def test_cli_rules(capsys):
    assert cli.main(["rules"]) == 0
    out = capsys.readouterr().out
    assert "hidden_media" in out


def test_cli_rules_json(capsys):
    assert cli.main(["rules", "--format", "json"]) == 0
    doc = json.loads(capsys.readouterr().out)
    assert {r["id"] for r in doc} == EXPECTED_RULE_IDS


def test_cli_scan_smoke(tmp_path, capsys):
    (tmp_path / "plain.md").write_text("# doc\nnothing to see", encoding="utf-8")
    rc = cli.main(["scan", str(tmp_path), "--format", "json", "--no-color"])
    out = capsys.readouterr().out
    doc = json.loads(out)
    assert doc["schema_version"] == "1"
    assert doc["summary"]["files_scanned"] == 1
    assert rc in (0, 1)


def test_cli_missing_path_exit_2(capsys):
    assert cli.main(["scan", "/definitely/not/here-12345"]) == 2
