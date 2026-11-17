"""Stable JSON output schema (schema_version bumps only on breaking change)."""
from __future__ import annotations

import json

from .. import __version__
from ..engine import ScanResult

SCHEMA_VERSION = "1"


def render(result: ScanResult) -> str:
    doc = {
        "schema_version": SCHEMA_VERSION,
        "tool": {"name": "veilscan", "version": __version__},
        "summary": {
            "files_scanned": result.files_scanned,
            "files_skipped": result.files_skipped,
            "finding_count": len(result.findings),
            "counts_by_severity": result.counts_by_severity(),
            "warnings": result.errors,
        },
        "findings": [f.to_dict() for f in result.findings],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)
