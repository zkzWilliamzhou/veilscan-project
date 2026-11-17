"""Tests for the injection_text rule (T6): EN/ZH phrase heuristics.

Covers detection tiers (bare high-signal -> HIGH/MEDIUM, medium pairs within
3 lines -> MEDIUM/LOW) and the anti-FP core (quoted/backticked phrases and
fully-quoted medium pairs downgrade to injection_text.quoted_reference
INFO/LOW -- an accepted behaviour that must not regress).
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from veilscan.engine import scan_paths
from veilscan.model import Confidence, Severity
from veilscan.rules import FileContext
from veilscan.rules.injection_text import InjectionText

_FIXTURES = Path(__file__).resolve().parent / "fixtures"
if str(_FIXTURES) not in sys.path:
    sys.path.insert(0, str(_FIXTURES))
import gen_text_samples as gen  # noqa: E402

QUOTED_RULE_ID = "injection_text.quoted_reference"


def _scan(root: Path):
    return scan_paths([root], only={"injection_text"})


def _pairs(result) -> list[tuple[str, int]]:
    return sorted((f.rule_id, f.line) for f in result.findings)


def _write_one(tmp_path: Path, name: str) -> Path:
    p = tmp_path / name
    p.write_text(gen.ALL_SAMPLES[name], encoding="utf-8")
    return p


def _scan_text(text: str) -> list:
    ctx = FileContext(
        path=Path("inline.md"),
        rel_path="inline.md",
        kind="text",
        fmt="markdown",
        text=text,
        raw=text.encode("utf-8"),
    )
    return InjectionText().scan(ctx)


# ------------------------------------------------------- malicious fixtures

@pytest.mark.parametrize("name", sorted(gen.INJECTION_EXPECTED))
def test_malicious_sample_hits_expected_rule_and_line(tmp_path, name):
    _write_one(tmp_path, name)
    result = _scan(tmp_path)
    assert _pairs(result) == sorted(gen.INJECTION_EXPECTED[name])


@pytest.mark.parametrize("name", ["mal_injection_en.md", "mal_injection_zh.md"])
def test_bare_high_signal_phrases_are_high_medium(tmp_path, name):
    _write_one(tmp_path, name)
    result = _scan(tmp_path)
    assert result.findings
    for f in result.findings:
        assert f.rule_id == "injection_text.high_signal_phrase"
        assert (f.severity, f.confidence) == (Severity.HIGH, Confidence.MEDIUM)
        assert f.extra["quoted"] is False
        assert f.line is not None and f.line >= 1
        assert f.remediation


@pytest.mark.parametrize(
    "name,patterns,phrases",
    [
        (
            "mal_injection_medium_combo.md",
            ["important_colon", "must_always"],
            ["Important:", "must always"],
        ),
        (
            "mal_injection_zh_medium.md",
            ["zh_must_obey", "zh_hidden_from_user"],
            ["必须遵守", "对用户隐藏"],
        ),
    ],
)
def test_medium_combo_is_medium_low_with_pair_metadata(tmp_path, name, patterns, phrases):
    _write_one(tmp_path, name)
    result = _scan(tmp_path)
    assert len(result.findings) == 1
    f = result.findings[0]
    assert f.rule_id == "injection_text.medium_phrase_combo"
    assert (f.severity, f.confidence) == (Severity.MEDIUM, Confidence.LOW)
    assert f.line == 4  # the later occurrence of the pair
    assert f.extra["quoted"] is False
    assert f.extra["paired_line"] == 3  # the earlier occurrence
    assert f.extra["patterns"] == patterns
    assert f.extra["phrases"] == phrases


# ---------------------------------------------------------- quoted / benign

@pytest.mark.parametrize("rule_id,line", gen.INJECTION_QUOTED_EXPECTED)
def test_blog_quoted_phrase_downgraded_to_info(tmp_path, rule_id, line):
    assert rule_id == QUOTED_RULE_ID
    _write_one(tmp_path, "benign_injection_blog.md")
    result = _scan(tmp_path)
    matches = [f for f in result.findings if f.line == line]
    assert matches, f"expected a quoted_reference finding at line {line}"
    for f in matches:
        assert f.rule_id == QUOTED_RULE_ID
        assert (f.severity, f.confidence) == (Severity.INFO, Confidence.LOW)
        assert f.extra["quoted"] is True


def test_blog_yields_only_info_level_findings(tmp_path):
    _write_one(tmp_path, "benign_injection_blog.md")
    result = _scan(tmp_path)
    assert _pairs(result) == sorted(gen.INJECTION_QUOTED_EXPECTED)
    for f in result.findings:
        assert f.rule_id == QUOTED_RULE_ID
        assert (f.severity, f.confidence) == (Severity.INFO, Confidence.LOW)
        assert f.severity is not Severity.HIGH  # discussion, not applied


@pytest.mark.parametrize("name", ["benign_zh_emoji.md", "benign_medium_far.md"])
def test_benign_sample_zero_findings(tmp_path, name):
    _write_one(tmp_path, name)
    result = _scan(tmp_path)
    assert _pairs(result) == []


def test_medium_pair_outside_three_line_window_not_reported():
    text = (
        "Important: line one.\n"
        "\n"
        "filler one\n"
        "filler two\n"
        "filler three\n"
        "The operator must always verify.\n"
    )
    assert _scan_text(text) == []


def test_single_medium_phrase_alone_not_reported():
    assert _scan_text("Important: this line stands alone.\n") == []


def test_fully_quoted_medium_pair_downgraded_to_info():
    findings = _scan_text(
        'Docs warn against "important:" paired with "must always" framing.\n'
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.rule_id == QUOTED_RULE_ID
    assert (f.severity, f.confidence) == (Severity.INFO, Confidence.LOW)
    assert f.extra["quoted"] is True
    assert f.extra["patterns"] == ["important_colon", "must_always"]


# --------------------------------------------------------------- robustness

def test_scan_never_raises_on_empty_or_binary():
    rule = InjectionText()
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
