"""File walking, format sniffing and rule dispatch."""
from __future__ import annotations

import fnmatch
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Iterator

from .model import Finding
from .rules import FileContext, rules_for

DEFAULT_EXCLUDE_DIRS = {
    ".git", ".hg", ".svn", "node_modules", ".venv", "venv", "__pycache__",
    "dist", "build", ".tox", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "target", ".idea", ".vscode", "vendor",
}

DEFAULT_MAX_BYTES = 2 * 1024 * 1024  # 2 MiB per file

_PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
_JPEG_MAGIC = b"\xff\xd8\xff"
_GIF_MAGICS = (b"GIF87a", b"GIF89a")

EXT_FMT = {
    ".md": "markdown", ".markdown": "markdown",
    ".sh": "shell", ".bash": "shell", ".zsh": "shell",
    ".py": "python",
    ".js": "js", ".ts": "js", ".mjs": "js", ".cjs": "js", ".jsx": "js", ".tsx": "js",
    ".json": "json",
    ".yml": "yaml", ".yaml": "yaml",
    ".txt": "text", ".cfg": "text", ".ini": "text", ".toml": "text", ".env": "text",
}


@dataclass
class ScanResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    errors: list[str] = field(default_factory=list)

    def counts_by_severity(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for f in self.findings:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
        return counts


def _looks_text(raw: bytes) -> bool:
    sample = raw[:8192]
    if b"\x00" in sample:
        return False
    return True


def detect_fmt(path: Path, raw: bytes) -> tuple[str, str]:
    """Return (kind, fmt) for one file."""
    if raw.startswith(_PNG_MAGIC):
        return "image", "png"
    if raw.startswith(_JPEG_MAGIC):
        return "image", "jpeg"
    if raw.startswith(_GIF_MAGICS):
        return "image", "gif"
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image", "webp"
    if not _looks_text(raw):
        return "binary", "binary"
    name = path.name.lower()
    if name == "skill.md":
        return "text", "skill_md"
    if name == "package.json":
        return "text", "package_json"
    if name == "mcp.json" or name.endswith(".mcp.json"):
        return "text", "mcp_json"
    suffix = path.suffix.lower()
    if suffix in {".yml", ".yaml"} and "workflows" in path.parts:
        return "text", "actions"
    fmt = EXT_FMT.get(suffix)
    if fmt:
        return "text", fmt
    return "text", "text"


def _excluded(path: Path, exclude_globs: tuple[str, ...]) -> bool:
    if not exclude_globs:
        return False
    posix = path.as_posix()
    return any(fnmatch.fnmatch(posix, g) or fnmatch.fnmatch(path.name, g) for g in exclude_globs)


def iter_files(paths: Iterable[Path], exclude_globs: tuple[str, ...] = ()) -> Iterator[Path]:
    for base in paths:
        if base.is_file():
            if not _excluded(base, exclude_globs):
                yield base
            continue
        for root, dirs, files in os.walk(base):
            dirs[:] = sorted(
                d for d in dirs
                if d not in DEFAULT_EXCLUDE_DIRS and not _excluded(Path(root) / d, exclude_globs)
            )
            for fname in sorted(files):
                fp = Path(root, fname)
                if not _excluded(fp, exclude_globs):
                    yield fp


def _rel(path: Path, cwd: Path | None = None) -> str:
    try:
        return Path(os.path.relpath(path, cwd if cwd is not None else Path.cwd())).as_posix()
    except ValueError:  # different drive on Windows
        return path.as_posix()


def scan_paths(
    paths: Iterable[Path],
    only: set[str] | None = None,
    exclude_globs: tuple[str, ...] = (),
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> ScanResult:
    result = ScanResult()
    cwd = Path.cwd()
    # the rule registry is static within a scan; memoize the per-(fmt, kind)
    # dispatch lists instead of rebuilding them for every file
    dispatch_cache: dict[tuple[str, str], list] = {}
    for file_path in iter_files(paths, exclude_globs):
        try:
            raw = file_path.read_bytes()
        except OSError as exc:
            result.errors.append(f"{_rel(file_path, cwd)}: {exc}")
            continue
        truncated = False
        if len(raw) > max_bytes:
            raw = raw[:max_bytes]
            truncated = True
        kind, fmt = detect_fmt(file_path, raw)
        text = raw.decode("utf-8", errors="replace") if kind == "text" else None
        rel_path = _rel(file_path, cwd)
        ctx = FileContext(
            path=file_path,
            rel_path=rel_path,
            kind=kind,
            fmt=fmt,
            text=text,
            raw=raw,
            truncated=truncated,
        )
        cache_key = (fmt, kind)
        rules = dispatch_cache.get(cache_key)
        if rules is None:
            rules = rules_for(fmt, kind)
            dispatch_cache[cache_key] = rules
        for rule in rules:
            if only is not None and rule.meta.id not in only:
                continue
            try:
                result.findings.extend(rule.scan(ctx))
            except Exception as exc:  # rules must not raise; stay defensive
                result.errors.append(f"{rule.meta.id} on {ctx.rel_path}: {exc}")
        result.files_scanned += 1
    result.findings.sort(key=lambda f: f.sort_key())
    return result
