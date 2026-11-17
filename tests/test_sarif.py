"""Tests for SARIF 2.1.0 rendering (report/sarif.py).

Findings are hand-constructed (no dependency on rule implementations).
"""
from __future__ import annotations

import json

from veilscan import __version__
from veilscan.engine import ScanResult
from veilscan.model import Confidence, Finding, Severity
from veilscan.report import render as dispatch_render
from veilscan.report import sarif


def make_finding(**overrides) -> Finding:
    base = dict(
        rule_id="test.sarif.rule",
        severity=Severity.MEDIUM,
        confidence=Confidence.LOW,
        message="a finding",
        path="docs/readme.md",
        line=3,
        column=1,
        snippet="evidence",
        remediation="fix it",
        extra={"k": "v"},
    )
    base.update(overrides)
    return Finding(**base)


def render_doc(findings: list[Finding]) -> dict:
    result = ScanResult(findings=findings, files_scanned=1)
    doc = json.loads(sarif.render(result))
    return doc


def driver(doc: dict) -> dict:
    return doc["runs"][0]["tool"]["driver"]


def first_result(doc: dict) -> dict:
    return doc["runs"][0]["results"][0]


# --- structural basics -----------------------------------------------------


def test_schema_and_version_and_tool_metadata():
    doc = render_doc([])
    assert doc["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert doc["version"] == "2.1.0"
    assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1
    drv = driver(doc)
    assert drv["name"] == "veilscan"
    assert drv["version"] == __version__
    assert isinstance(drv["informationUri"], str) and drv["informationUri"]
    assert isinstance(drv["rules"], list)


def test_rules_and_results_counts_and_rule_index_consistency():
    findings = [
        make_finding(rule_id="test.sarif.alpha", path="a.txt", line=1),
        make_finding(rule_id="test.sarif.beta", path="b.txt", line=2),
        make_finding(rule_id="test.sarif.alpha", path="c.txt", line=3),
    ]
    doc = render_doc(findings)
    run = doc["runs"][0]
    assert len(run["results"]) == len(findings)  # results count == findings count
    rules = driver(doc)["rules"]
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))  # rule ids unique
    for rule_id in ("test.sarif.alpha", "test.sarif.beta"):
        assert rule_id in ids  # every finding rule has a rule entry
    for res in run["results"]:
        assert rules[res["ruleIndex"]]["id"] == res["ruleId"]
    # ruleIndex dedupes: two alpha findings share one rule entry
    alpha_indexes = {r["ruleIndex"] for r in run["results"] if r["ruleId"] == "test.sarif.alpha"}
    assert len(alpha_indexes) == 1
    # rule entry shape from RuleMeta mapping
    alpha = rules[alpha_indexes.pop()]
    assert set(alpha) == {"id", "fullName", "shortDescription", "description"}
    assert isinstance(alpha["shortDescription"]["text"], str)
    assert isinstance(alpha["description"]["text"], str)


# --- level mapping (all five severity bands) -------------------------------


def test_level_mapping_all_severities():
    findings = [
        make_finding(rule_id="test.lvl.critical", severity=Severity.CRITICAL),
        make_finding(rule_id="test.lvl.high", severity=Severity.HIGH),
        make_finding(rule_id="test.lvl.medium", severity=Severity.MEDIUM),
        make_finding(rule_id="test.lvl.low", severity=Severity.LOW),
        make_finding(rule_id="test.lvl.info", severity=Severity.INFO),
    ]
    doc = render_doc(findings)
    levels = [r["level"] for r in doc["runs"][0]["results"]]
    assert levels[0] == "error"    # critical
    assert levels[1] == "error"    # high
    assert levels[2] == "warning"  # medium
    assert levels[3] == "note"     # low
    assert levels[4] == "note"     # info


# --- locations ------------------------------------------------------------


def test_uri_is_relative_posix_with_region():
    finding = make_finding(path="assets\\img\\a.png", line=3, column=7)
    doc = render_doc([finding])
    physical = first_result(doc)["locations"][0]["physicalLocation"]
    uri = physical["artifactLocation"]["uri"]
    assert uri == "assets/img/a.png"
    assert "\\" not in uri
    assert not uri.startswith("/")
    assert physical["region"] == {"startLine": 3, "startColumn": 7}


def test_no_line_omits_region_for_binary_media():
    finding = make_finding(
        rule_id="test.media.bin",
        path="photos/x.jpg",
        line=None,
        column=None,
        snippet=None,
    )
    doc = render_doc([finding])
    physical = first_result(doc)["locations"][0]["physicalLocation"]
    assert physical["artifactLocation"]["uri"] == "photos/x.jpg"
    assert "region" not in physical


# --- properties -----------------------------------------------------------


def test_properties_roundtrip_including_extra():
    extra = {"layer": "alpha", "offsets": [1, 2, 3], "meta": {"ok": True, "n": None}}
    finding = make_finding(
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        snippet="line-证据",
        remediation="strip the layer",
        extra=extra,
    )
    doc = render_doc([finding])
    props = first_result(doc)["properties"]
    assert set(props) == {"confidence", "severity", "snippet", "remediation", "extra"}
    assert props["confidence"] == "high"
    assert props["severity"] == "high"
    assert props["snippet"] == "line-证据"
    assert props["remediation"] == "strip the layer"
    assert props["extra"] == extra  # JSON round-trip fidelity (incl. nested / null)


def test_message_text_and_non_ascii_not_escaped():
    finding = make_finding(message="发现隐藏图层 alpha")
    raw = sarif.render(ScanResult(findings=[finding]))
    doc = json.loads(raw)
    assert first_result(doc)["message"]["text"] == "发现隐藏图层 alpha"
    assert "发现隐藏图层" in raw  # ensure_ascii=False


# --- empty result ---------------------------------------------------------


def test_empty_result_is_valid_sarif():
    doc = render_doc([])
    run = doc["runs"][0]
    assert run["results"] == []
    assert isinstance(driver(doc)["rules"], list)
    assert doc["$schema"].startswith("https://")
    assert doc["version"] == "2.1.0"


# --- dispatch contract ----------------------------------------------------


def test_report_dispatch_sarif_format():
    result = ScanResult(findings=[make_finding()])
    doc = json.loads(dispatch_render(result, fmt="sarif"))
    assert doc["version"] == "2.1.0"
    assert len(doc["runs"][0]["results"]) == 1
