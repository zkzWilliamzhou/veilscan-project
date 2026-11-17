"""End-to-end golden tests (T11): pin the complete scanner behaviour.

A fixed, deterministic corpus (tests/fixtures/gen_e2e_corpus.py) is assembled
in a temp dir, scanned twice — in-process via ``veilscan.engine.scan_paths``
and through the real CLI subprocess (``python3 -m veilscan.cli scan ...``) —
and the resulting findings are compared against a committed golden snapshot
with **exact equality**. Any behavioural drift (rule tweak, engine regression,
output refactor) fails here.

Golden snapshot: tests/golden/findings.json
    A JSON list of [rule_id, rel_path, line, severity, confidence] tuples,
    with rel_path relative to the corpus root, stably sorted by
    (rel_path, line, rule_id, severity, confidence). ``line`` is null for
    binary/media findings.

Refresh the snapshot ONLY when a behaviour change is intentional:

    VEILSCAN_UPDATE_GOLDEN=1 python3 -m pytest -q tests/test_e2e.py

The env-var gate ("1" exactly) prevents accidental golden rewrites.
"""
from __future__ import annotations

import collections
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent / "fixtures"))
import gen_e2e_corpus  # noqa: E402

from veilscan import report as report_mod  # noqa: E402
from veilscan.engine import scan_paths  # noqa: E402

PROJECT_ROOT = Path(__file__).resolve().parent.parent
GOLDEN_PATH = Path(__file__).resolve().parent / "golden" / "findings.json"
UPDATE_ENV = "VEILSCAN_UPDATE_GOLDEN"

MIN_FILES, MAX_FILES = 20, 30


# ------------------------------------------------------------- plumbing ----


def _sort_key(t: list) -> tuple:
    rule_id, rel_path, line, severity, confidence = t
    return (rel_path, -1 if line is None else line, rule_id, severity, confidence)


def _normalize(rows, scan_cwd: Path, corpus: Path) -> list[list]:
    """(rule_id, raw_path, line, severity, confidence) -> golden tuples.

    raw_path is relative to the scanner's cwd; re-anchor it to the corpus
    root so in-process and CLI paths are directly comparable.
    """
    out = []
    for rule_id, raw_path, line, severity, confidence in rows:
        rel = Path(os.path.relpath(Path(scan_cwd) / raw_path, corpus)).as_posix()
        out.append([rule_id, rel, line, severity, confidence])
    return sorted(out, key=_sort_key)


def _cli(argv: list[str]) -> str:
    """Run the real CLI (fresh interpreter, PYTHONPATH=src) and return stdout."""
    env = os.environ.copy()
    env["PYTHONPATH"] = "src"
    proc = subprocess.run(
        [sys.executable, "-m", "veilscan.cli", *argv],
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
        env=env,
        timeout=300,
    )
    # exit 0 = below fail-on threshold, 1 = findings at/above --fail-on (high)
    assert proc.returncode in (0, 1), f"rc={proc.returncode}\nstderr:\n{proc.stderr}"
    return proc.stdout


# ------------------------------------------------------------- fixtures -----


@pytest.fixture(scope="module")
def corpus(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("e2e-corpus")
    written = gen_e2e_corpus.build_corpus(root)
    assert written, "corpus generator produced no files"
    return root


@pytest.fixture(scope="module")
def engine_scan(corpus: Path):
    """In-process scan; returns (ScanResult, cwd used for path relativization)."""
    cwd = Path.cwd()
    return scan_paths([corpus]), cwd


@pytest.fixture(scope="module")
def cli_json(corpus: Path) -> dict:
    """Real-CLI JSON scan of the corpus (the canonical subprocess path)."""
    out = _cli(["scan", str(corpus), "--format", "json", "--no-color"])
    return json.loads(out)


# ------------------------------------------------------------- tests --------


def test_corpus_is_complete(corpus: Path):
    files = sorted(p.relative_to(corpus).as_posix() for p in corpus.rglob("*") if p.is_file())
    assert MIN_FILES <= len(files) <= MAX_FILES, files
    # every documented family is present
    for prefix in ("media/", "unicode/", "hooks/", "text/"):
        assert any(f.startswith(prefix) for f in files), prefix


def test_engine_and_cli_findings_agree(corpus: Path, engine_scan, cli_json: dict):
    """Cross-validate the engine against the real CLI layer.

    The (rule_id, rel_path, line, severity) multisets must be identical:
    no finding may be lost, duplicated or altered between the two paths.
    """
    result, cwd = engine_scan
    engine_rows = [
        (f.rule_id, f.path, f.line, f.severity.value, f.confidence.value)
        for f in result.findings
    ]
    cli_rows = [
        (f["rule_id"], f["path"], f.get("line"), f["severity"], f["confidence"])
        for f in cli_json["findings"]
    ]
    eng = collections.Counter(tuple(t) for t in _normalize(engine_rows, cwd, corpus))
    cli = collections.Counter(tuple(t) for t in _normalize(cli_rows, PROJECT_ROOT, corpus))
    assert eng == cli, (
        f"engine-only={sorted((eng - cli).elements())}\n"
        f"cli-only={sorted((cli - eng).elements())}"
    )
    # and the identical set is non-empty (the corpus is deliberately dirty)
    assert sum(eng.values()) > 0


def test_golden_findings(corpus: Path, engine_scan):
    """Exact-equality golden check over (rule_id, rel_path, line, severity, confidence)."""
    result, cwd = engine_scan
    actual = _normalize(
        [(f.rule_id, f.path, f.line, f.severity.value, f.confidence.value)
         for f in result.findings],
        cwd,
        corpus,
    )

    if os.environ.get(UPDATE_ENV) == "1":
        GOLDEN_PATH.parent.mkdir(parents=True, exist_ok=True)
        GOLDEN_PATH.write_text(
            json.dumps(actual, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )

    assert GOLDEN_PATH.is_file(), (
        "golden snapshot missing; generate it explicitly with:\n"
        f"  {UPDATE_ENV}=1 python3 -m pytest -q tests/test_e2e.py"
    )
    expected = json.loads(GOLDEN_PATH.read_text(encoding="utf-8"))
    if os.environ.get(UPDATE_ENV) == "1":
        assert expected == actual, "golden rewrite did not round-trip"
    else:
        assert actual == expected, (
            "findings drifted from the golden snapshot.\n"
            f"unexpected (in scan, not in golden): {sorted(set(map(tuple, actual)) - set(map(tuple, expected)))}\n"
            f"missing    (in golden, not in scan): {sorted(set(map(tuple, expected)) - set(map(tuple, actual)))}\n"
            f"if this change is intentional, refresh with {UPDATE_ENV}=1"
        )


def test_cli_json_format_smoke(cli_json: dict, engine_scan):
    """JSON output: schema_version=1, finding count matches the engine."""
    result, _ = engine_scan
    assert cli_json["schema_version"] == "1"
    assert cli_json["tool"]["name"] == "veilscan"
    assert cli_json["summary"]["finding_count"] == len(cli_json["findings"])
    assert cli_json["summary"]["finding_count"] == len(result.findings)
    for f in cli_json["findings"]:
        for key in ("rule_id", "path", "severity", "confidence"):
            assert key in f


def test_cli_sarif_format_smoke(corpus: Path, engine_scan):
    """SARIF output: version 2.1.0, one result per finding."""
    result, _ = engine_scan
    doc = json.loads(_cli(["scan", str(corpus), "--format", "sarif", "--no-color"]))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "veilscan"
    assert len(run["results"]) == len(result.findings)
    assert len(run["results"]) > 0


def test_cli_pretty_format_smoke(corpus: Path):
    """Pretty output: summary line with 'finding(s)', no ANSI when --no-color."""
    out = _cli(["scan", str(corpus), "--format", "pretty", "--no-color"])
    assert "finding(s)" in out
    assert "\x1b[" not in out
