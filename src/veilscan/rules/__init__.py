"""Rule protocol and registry.

Implementer contract:
  * subclass Rule, set ``meta`` to a RuleMeta, decorate class with ``@register``
  * implement ``scan(self, ctx: FileContext) -> list[Finding]``
  * never raise from scan(); return findings only
  * one rule module per file under veilscan/rules/ (file ownership is per-task)
  * heuristic rules must use Confidence.MEDIUM/LOW; only deterministic
    evidence (e.g. exact byte patterns) may use HIGH/CONFIRMED
"""
from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from ..model import Finding


@dataclass
class FileContext:
    """Everything a rule may look at for one file."""

    path: Path  # absolute path
    rel_path: str  # POSIX relative path (also used in findings)
    kind: str  # "text" | "image" | "binary"
    fmt: str  # format token: skill_md/markdown/shell/python/js/json/yaml/actions/package_json/mcp_json/png/text/...
    text: str | None  # decoded text (kind == "text"), else None
    raw: bytes  # raw bytes; truncated to engine max_bytes when truncated=True
    truncated: bool = False


@dataclass(frozen=True)
class RuleMeta:
    id: str  # "namespace.name", unique
    name: str
    description: str
    applies_to: frozenset[str]  # fmt tokens this rule handles, or {"*"}
    docs_url: str | None = None


class Rule:
    """Base class for rules. Subclasses must set ``meta``."""

    meta: RuleMeta

    def scan(self, ctx: FileContext) -> list[Finding]:  # pragma: no cover
        raise NotImplementedError


REGISTRY: dict[str, Rule] = {}


def register(cls):  # noqa: ANN001 - class decorator
    instance = cls()
    if instance.meta.id in REGISTRY:
        raise ValueError(f"duplicate rule id: {instance.meta.id}")
    REGISTRY[instance.meta.id] = instance
    return cls


def _ensure_builtin_rules_loaded() -> None:
    """Import built-in rule modules so their @register decorators run."""
    if getattr(_ensure_builtin_rules_loaded, "_done", False):
        return
    from . import (  # noqa: F401
        entropy_blob,
        exfil_probe,
        hidden_media,
        injection_text,
        install_hooks,
        unicode_tricks,
    )

    _ensure_builtin_rules_loaded._done = True


def all_rules() -> list[Rule]:
    _ensure_builtin_rules_loaded()
    return sorted(REGISTRY.values(), key=lambda r: r.meta.id)


def rules_for(fmt: str, kind: str) -> list[Rule]:
    out = []
    for rule in all_rules():
        if "*" in rule.meta.applies_to or fmt in rule.meta.applies_to:
            out.append(rule)
    return out
