"""Core data model: findings, severities, confidence."""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return _SEVERITY_RANK[self]


_SEVERITY_RANK = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


class Confidence(str, Enum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Finding:
    """One scanner finding.

    contract (frozen across all rules):
      rule_id:      dotted rule id, e.g. "hidden_media.alpha_layer"
      severity:     Severity enum
      confidence:   Confidence enum -- heuristic rules must not use CONFIRMED
      message:      one line, what was found, human readable
      path:         POSIX-style path relative to scan root
      line:         1-based line for text findings, None for binary/media
      column:       1-based column or None
      snippet:      single-line sanitized evidence (<=200 chars, control chars escaped)
      remediation:  short actionable advice
      extra:        rule-specific structured data (JSON-serializable)
    """

    rule_id: str
    severity: Severity
    confidence: Confidence
    message: str
    path: str
    line: int | None = None
    column: int | None = None
    snippet: str | None = None
    remediation: str | None = None
    extra: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["severity"] = self.severity.value
        d["confidence"] = self.confidence.value
        return d

    def sort_key(self) -> tuple:
        return (-self.severity.rank, self.path, self.line or 0, self.rule_id)
