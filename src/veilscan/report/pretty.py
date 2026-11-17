"""Human-friendly terminal report."""
from __future__ import annotations

from ..engine import ScanResult

_ANSI = {
    "critical": "\033[1;91m",
    "high": "\033[31m",
    "medium": "\033[33m",
    "low": "\033[36m",
    "info": "\033[90m",
    "reset": "\033[0m",
    "bold": "\033[1m",
}

_GLYPH = {"critical": "✖", "high": "✖", "medium": "⚠", "low": "ℹ", "info": "·"}


def render(result: ScanResult, use_color: bool = True) -> str:
    def paint(text: str, key: str) -> str:
        return f"{_ANSI[key]}{text}{_ANSI['reset']}" if use_color else text

    lines: list[str] = []
    for f in result.findings:
        loc = f"{f.path}:{f.line}" if f.line else f.path
        sev = f.severity.value
        lines.append(
            f"{paint(_GLYPH.get(sev, '·'), sev)} {paint(sev.upper(), sev)} "
            f"{paint(f.rule_id, 'bold')}  {loc}"
        )
        lines.append(f"    {f.message}")
        if f.snippet:
            lines.append(f"    evidence: {f.snippet}")
        if f.remediation:
            lines.append(f"    fix: {f.remediation}")
        lines.append("")
    if not result.findings:
        lines.append("no findings ✅")
    counts = result.counts_by_severity()
    summary = " | ".join(f"{k}={v}" for k, v in sorted(counts.items())) or "clean"
    lines.append(
        f"scanned {result.files_scanned} file(s), "
        f"{len(result.findings)} finding(s) [{summary}]"
    )
    if result.errors:
        lines.append(f"warnings: {len(result.errors)} internal warning(s) (see json output)")
    return "\n".join(lines)
