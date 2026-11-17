"""veilscan command line interface."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from . import report as report_mod
from .engine import scan_paths
from .model import Severity
from .rules import all_rules


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="veilscan",
        description=(
            "See what your agent is really installing. Local, defensive scanner for "
            "hidden instructions, steganographic media, install hooks and injection patterns."
        ),
    )
    parser.add_argument("--version", action="version", version=f"veilscan {__version__}")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_scan = sub.add_parser("scan", help="scan files/directories")
    p_scan.add_argument("paths", nargs="+", help="files or directories to scan")
    p_scan.add_argument("--format", choices=["pretty", "json", "sarif"], default="pretty")
    p_scan.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default="high",
        help="exit 1 when findings at/above this severity exist (default: high)",
    )
    p_scan.add_argument("--only", help="comma-separated rule ids to run")
    p_scan.add_argument("--exclude", action="append", default=[], help="glob to exclude (repeatable)")
    p_scan.add_argument("--no-color", action="store_true")
    p_scan.set_defaults(func=_cmd_scan)

    p_rules = sub.add_parser("rules", help="list available rules")
    p_rules.add_argument("--format", choices=["pretty", "json"], default="pretty")
    p_rules.set_defaults(func=_cmd_rules)
    return parser


def _cmd_rules(args: argparse.Namespace) -> int:
    rules = all_rules()
    if args.format == "json":
        doc = [
            {
                "id": r.meta.id,
                "name": r.meta.name,
                "description": r.meta.description,
                "applies_to": sorted(r.meta.applies_to),
            }
            for r in rules
        ]
        print(json.dumps(doc, ensure_ascii=False, indent=2))
        return 0
    for r in rules:
        targets = ",".join(sorted(r.meta.applies_to))
        print(f"{r.meta.id:24} [{targets}]  {r.meta.name} — {r.meta.description}")
    return 0


def _cmd_scan(args: argparse.Namespace) -> int:
    paths = [Path(p) for p in args.paths]
    only = set(s.strip() for s in args.only.split(",")) if args.only else None
    missing = [str(p) for p in paths if not p.exists()]
    if missing:
        print(f"veilscan: path not found: {', '.join(missing)}", file=sys.stderr)
        return 2
    result = scan_paths(paths, only=only, exclude_globs=tuple(args.exclude))
    use_color = not args.no_color and sys.stdout.isatty()
    print(report_mod.render(result, fmt=args.format, use_color=use_color))
    threshold = Severity(args.fail_on)
    if any(f.severity.rank >= threshold.rank for f in result.findings):
        return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except Exception as exc:  # internal error -> stable exit code 2
        print(f"veilscan: internal error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
