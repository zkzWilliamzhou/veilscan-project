"""SARIF 2.1.0 output (minimal compliant structure).

The $schema URI is a document constant (a well-known identifier), never
fetched at runtime. Output is deterministic: fixed field order, stable
rule ordering (registry rules sorted by id, then synthesized rules for
finding rule ids unknown to the registry, in first-seen order).
"""
from __future__ import annotations

import json

from .. import __version__
from ..engine import ScanResult
from ..model import Finding

SCHEMA_URI = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
INFORMATION_URI = "https://github.com/veilscan/veilscan"

_LEVEL_BY_SEVERITY = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
    "low": "note",
    "info": "note",
}


def _registry_metas() -> list:
    """RuleMeta list from the registry; empty if rule modules fail to load."""
    try:
        from ..rules import all_rules

        return [rule.meta for rule in all_rules()]
    except Exception:
        return []


def _rule_entry(rule_id: str, name: str | None, description: str | None) -> dict:
    name = name or rule_id
    description = description or rule_id
    return {
        "id": rule_id,
        "fullName": name,
        "shortDescription": {"text": name},
        "description": {"text": description},
    }


def _finding_result(finding: Finding, rule_index: int) -> dict:
    severity = getattr(finding.severity, "value", finding.severity)
    confidence = getattr(finding.confidence, "value", finding.confidence)
    physical: dict = {
        "artifactLocation": {"uri": str(finding.path).replace("\\", "/")},
    }
    if finding.line is not None:
        region: dict = {"startLine": finding.line}
        if finding.column is not None:
            region["startColumn"] = finding.column
        physical["region"] = region
    return {
        "ruleId": finding.rule_id,
        "ruleIndex": rule_index,
        "level": _LEVEL_BY_SEVERITY.get(severity, "warning"),
        "message": {"text": finding.message},
        "locations": [{"physicalLocation": physical}],
        "properties": {
            "confidence": confidence,
            "severity": severity,
            "snippet": finding.snippet,
            "remediation": finding.remediation,
            "extra": finding.extra,
        },
    }


def render(result: ScanResult) -> str:
    rules = [
        _rule_entry(meta.id, meta.name, meta.description)
        for meta in _registry_metas()
    ]
    index_by_id = {entry["id"]: i for i, entry in enumerate(rules)}

    results = []
    for finding in result.findings:
        rule_index = index_by_id.get(finding.rule_id)
        if rule_index is None:
            rules.append(_rule_entry(finding.rule_id, None, None))
            rule_index = len(rules) - 1
            index_by_id[finding.rule_id] = rule_index
        results.append(_finding_result(finding, rule_index))

    doc = {
        "$schema": SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "veilscan",
                        "version": __version__,
                        "informationUri": INFORMATION_URI,
                        "rules": rules,
                    },
                },
                "results": results,
            },
        ],
    }
    return json.dumps(doc, ensure_ascii=False, indent=2)
