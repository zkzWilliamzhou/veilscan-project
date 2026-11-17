"""Report rendering dispatch."""
from __future__ import annotations

from ..engine import ScanResult


def render(result: ScanResult, fmt: str = "pretty", use_color: bool = True) -> str:
    if fmt == "pretty":
        from . import pretty

        return pretty.render(result, use_color=use_color)
    if fmt == "json":
        from . import json_out

        return json_out.render(result)
    if fmt == "sarif":
        from . import sarif

        return sarif.render(result)
    raise ValueError(f"unknown format: {fmt}")
