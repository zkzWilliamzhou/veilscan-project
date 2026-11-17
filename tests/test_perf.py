"""Loose performance-regression guard for the scan pipeline.

Measured locally (see scripts/bench.py, 1500 text + 30 PNG deterministic
corpus, single core):

  * text-only: ~1.4s CPU (~1.5-2.0s wall on an idle machine)
  * mixed:     ~1.5s CPU (~1.6-2.1s wall on an idle machine)
  * the pre-optimization pipeline needed ~4.0s / ~5.0s CPU

Assertions use ``time.process_time()`` (CPU time) so heavily loaded CI hosts
cannot flake the test through scheduling delays; the limits are ~2.4x the
measured cost yet still below the old pipeline's CPU time, i.e. a regression
back to the old speed fails.  Wall time is reported for information only.
"""
from __future__ import annotations

import importlib.util
import time
from pathlib import Path

import pytest

_BENCH = Path(__file__).resolve().parent.parent / "scripts" / "bench.py"
_spec = importlib.util.spec_from_file_location("veilscan_bench", _BENCH)
bench = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(bench)

from veilscan.engine import scan_paths  # noqa: E402

N_TEXT = 1500
N_IMAGES = 30
SEED = 20261108

TEXT_CPU_LIMIT_S = 3.5   # measured ~1.4s; old pipeline ~4.0s -> catches regressions
MIXED_CPU_LIMIT_S = 4.5  # measured ~1.5s; old pipeline ~5.0s


@pytest.fixture(scope="module")
def text_corpus(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("perf-text")
    bench.generate_corpus(root, N_TEXT, 0, seed=SEED)
    return root


@pytest.fixture(scope="module")
def mixed_corpus(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("perf-mixed")
    bench.generate_corpus(root, N_TEXT, N_IMAGES, seed=SEED)
    return root


def _timed_scan(root: Path) -> tuple[float, float, int]:
    t0w, t0c = time.perf_counter(), time.process_time()
    result = scan_paths([root])
    wall = time.perf_counter() - t0w
    cpu = time.process_time() - t0c
    assert result.files_scanned > 0
    assert not result.errors
    return wall, cpu, result.files_scanned


def test_text_throughput(text_corpus: Path):
    wall, cpu, scanned = _timed_scan(text_corpus)
    assert scanned == N_TEXT
    assert cpu <= TEXT_CPU_LIMIT_S, (
        f"scanning {N_TEXT} text files took {cpu:.2f}s CPU "
        f"({scanned / cpu:,.0f} files/s CPU), limit {TEXT_CPU_LIMIT_S}s "
        f"(wall {wall:.2f}s)"
    )


def test_mixed_corpus_throughput(mixed_corpus: Path):
    wall, cpu, scanned = _timed_scan(mixed_corpus)
    assert scanned == N_TEXT + N_IMAGES
    assert cpu <= MIXED_CPU_LIMIT_S, (
        f"scanning {scanned} mixed files took {cpu:.2f}s CPU "
        f"({scanned / cpu:,.0f} files/s CPU), limit {MIXED_CPU_LIMIT_S}s "
        f"(wall {wall:.2f}s)"
    )
