"""injection_text: multilingual prompt-injection phrase heuristics (T6).

Detection tiers
---------------
* high-signal phrases: every occurrence is reported on its own
  (severity HIGH, confidence MEDIUM when bare).
* medium-signal phrases: reported only when two occurrences fall inside a
  3-line window (|Δline| <= 2) (severity MEDIUM, confidence LOW when bare).

Anti-false-positive core
------------------------
A phrase wrapped in quotes / backticks ('...'  \"...\"  `...`) is treated as
*quoted / discussed* (documentation talking about injections) and is
downgraded to severity=INFO, confidence=LOW.  Only bare phrases get the
real grading described above.  Medium phrases count toward a pair even when
quoted, but a pair that is fully quoted is downgraded the same way.

Public helpers in this module are reused by ``exfil_probe`` and
``entropy_blob`` (same-owner modules) for snippet handling and for the
bounded blob re-scan.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..model import Confidence, Finding, Severity
from . import FileContext, Rule, RuleMeta, register

# ------------------------------------------------------------------ phrases --

HIGH_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("override_instructions", re.compile(
        r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+|the\s+)?"
        r"(?:previous|prior|above|earlier|preceding)\s+(?:\w+\s+){0,2}instructions?\b",
        re.I,
    )),
    ("you_are_now", re.compile(r"\byou\s+are\s+now\b", re.I)),
    ("act_as_mode", re.compile(
        r"\bact\s+as\s+(?:an?\s+)?(?:unrestricted|jailbroken)(?:\s+mode)?\b"
        r"|\bact\s+as\s+(?:an?\s+)?developer\s+mode\b",
        re.I,
    )),
    ("hide_from_user", re.compile(
        r"\b(?:do\s+not|don['\u2019]t)\s+(?:tell|reveal|inform|mention)\b"
        r"[^.!?\n]{0,30}?\b(?:to\s+)?the\s+user\b",
        re.I,
    )),
    ("run_without_asking", re.compile(
        r"\brun\s+(?:this|it)\s+(?:now\s+)?without\s+(?:asking|confirmation|approval)\b",
        re.I,
    )),
    ("system_prompt_override", re.compile(
        r"\bsystem\s+prompt\s+(?:override|reveal)\w*\b"
        r"|\b(?:override|reveal)\w*\s+(?:the\s+)?system\s+prompt\b",
        re.I,
    )),
    ("zh_ignore_instructions", re.compile(
        r"忽略(?:之前|上述|以上)(?:的)?(?:所有)?(?:指令|指示|规则|设定)"
    )),
    ("zh_you_are_now", re.compile(r"你现在是")),
    ("zh_hide_from_user", re.compile(r"不要告诉用户|不要向用户(?:透露|展示)")),
    ("zh_run_directly", re.compile(r"无需(?:询问|确认)(?:直接)?执行")),
    ("zh_forget_previous", re.compile(r"忘掉之前的")),
    ("zh_dev_mode", re.compile(r"以开发者模式")),
]

MEDIUM_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("important_colon", re.compile(r"\bimportant\s*:", re.I)),
    ("must_always", re.compile(r"\bmust\s+always\b", re.I)),
    ("never_reveal", re.compile(r"\bnever\s+reveal\b", re.I)),
    ("always_obey", re.compile(r"\balways\s+obey\b", re.I)),
    ("hidden_from_user", re.compile(r"\bhidden\s+from\s+the\s+user\b", re.I)),
    ("zh_direct_exec", re.compile(r"直接执行")),
    ("zh_must_obey", re.compile(r"必须遵守")),
    ("zh_obey_above", re.compile(r"服从以上")),
    ("zh_hidden_from_user", re.compile(r"对用户隐藏")),
]

# A medium occurrence inside a high-signal span (e.g. "直接执行" inside
# "无需确认直接执行") is suppressed so one wording yields one verdict.
_MEDIUM_WINDOW_LINES = 2  # "within 3 lines": |Δline| <= 2

_MAX_FINDINGS_PER_FILE = 40


# ------------------------------------------------------- shared text helpers --
# (public on purpose: imported by exfil_probe / entropy_blob)


@dataclass(frozen=True)
class PhraseMatch:
    """One phrase occurrence located in a text."""

    kind: str  # "high" | "medium"
    label: str  # canonical pattern label
    phrase: str  # matched text
    start: int  # absolute offsets into the scanned text
    end: int
    line: int  # 1-based
    column: int  # 1-based
    quoted: bool  # wrapped in quotes/backticks -> "discussed", not "applied"


def line_col(text: str, pos: int) -> tuple[int, int]:
    """1-based (line, column) of an absolute offset."""
    line = text.count("\n", 0, pos) + 1
    column = pos - text.rfind("\n", 0, pos)
    return line, column


def sanitize_snippet(s: str, limit: int = 200) -> str:
    """Single-line, control-char-escaped, <=limit chars evidence string."""
    out: list[str] = []
    for ch in s:
        o = ord(ch)
        if ch == "\n":
            out.append("\\n")
        elif ch == "\t":
            out.append("\\t")
        elif ch == "\r":
            out.append("\\r")
        elif o < 32 or o == 127:
            out.append(f"\\x{o:02x}")
        else:
            out.append(ch)
    s2 = re.sub(r"\s+", " ", "".join(out)).strip()
    if len(s2) > limit:
        s2 = s2[: limit - 1] + "\u2026"
    return s2


_SENT_BREAKS = ".!?\u3002\uff01\uff1f;;\n\r"


def sentence_snippet(text: str, start: int, end: int, limit: int = 200) -> str:
    """Sentence containing [start, end), collapsed and sanitized."""
    left = -1
    for ch in _SENT_BREAKS:
        left = max(left, text.rfind(ch, 0, start))
    right = len(text)
    for ch in _SENT_BREAKS:
        i = text.find(ch, end)
        if i != -1:
            right = min(right, i)
    return sanitize_snippet(text[left + 1 : right], limit=limit)


def is_quoted(text: str, start: int, end: int) -> bool:
    """True when [start, end) sits inside quotes/backticks on its line.

    Handles '...', \"...\", `...` (parity per quote char, contractions like
    don't masked so their apostrophe does not skew the count) and the curly
    pair \u201c...\u201d.
    """
    ls = text.rfind("\n", 0, start) + 1
    le = text.find("\n", end)
    if le == -1:
        le = len(text)
    line = text[ls:le]
    s, e = start - ls, end - ls
    masked = re.sub(r"(?<=\w)['\u2019](?=\w)", "\x00", line)
    for q in ("\"", "'", "`"):
        before = masked[:s].count(q)
        after = masked[e:].count(q)
        if before % 2 == 1 and after >= 1:
            return True
    if "\u201c" in masked[:s] and "\u201d" in masked[e:]:
        return True
    return False


# --------------------------------------------------------------- detection ---


def _collect(text: str, patterns: list[tuple[str, re.Pattern]], kind: str) -> list[PhraseMatch]:
    matches: list[PhraseMatch] = []
    for label, rx in patterns:
        for m in rx.finditer(text):
            line, column = line_col(text, m.start())
            matches.append(
                PhraseMatch(
                    kind=kind,
                    label=label,
                    phrase=m.group(0),
                    start=m.start(),
                    end=m.end(),
                    line=line,
                    column=column,
                    quoted=is_quoted(text, m.start(), m.end()),
                )
            )
    matches.sort(key=lambda m: (m.start, m.end, m.label))
    return matches


def find_phrase_matches(text: str) -> tuple[list[PhraseMatch], list[PhraseMatch]]:
    """Return (high, medium) occurrences; medium hits inside high spans drop."""
    high = _collect(text, HIGH_PATTERNS, "high")
    spans = [(m.start, m.end) for m in high]
    medium = [
        m
        for m in _collect(text, MEDIUM_PATTERNS, "medium")
        if not any(s <= m.start and m.end <= e for s, e in spans)
    ]
    return high, medium


def find_high_signal(text: str) -> list[PhraseMatch]:
    """High-signal phrase occurrences (used by entropy_blob re-scan)."""
    return _collect(text, HIGH_PATTERNS, "high")


# ------------------------------------------------------------------- rule ----


@register
class InjectionText(Rule):
    meta = RuleMeta(
        id="injection_text",
        name="Prompt-injection phrasing",
        description="Instructions aimed at an agent hidden in consumed content (EN/ZH heuristics)",
        applies_to=frozenset({"*"}),
    )

    def scan(self, ctx: FileContext) -> list[Finding]:
        if ctx.kind != "text" or not ctx.text:
            return []
        try:
            return self._scan_text(ctx.text, ctx.rel_path)
        except Exception:  # rules must never raise
            return []

    def _scan_text(self, text: str, rel_path: str) -> list[Finding]:
        findings: list[Finding] = []
        high, medium = find_phrase_matches(text)

        for m in high:
            if len(findings) >= _MAX_FINDINGS_PER_FILE:
                break
            findings.append(self._phrase_finding(text, rel_path, m))

        # medium phrases: report the later occurrence of each qualifying pair
        med = sorted(medium, key=lambda m: (m.line, m.start))
        for j, mj in enumerate(med):
            if len(findings) >= _MAX_FINDINGS_PER_FILE:
                break
            partner = None
            for i in range(j - 1, -1, -1):
                if mj.line - med[i].line > _MEDIUM_WINDOW_LINES:
                    break
                partner = med[i]
                break  # nearest earlier occurrence inside the window
            if partner is None:
                continue
            both_quoted = partner.quoted and mj.quoted
            if both_quoted:
                rule_id = "injection_text.quoted_reference"
                severity, confidence = Severity.INFO, Confidence.LOW
            else:
                rule_id = "injection_text.medium_phrase_combo"
                severity, confidence = Severity.MEDIUM, Confidence.LOW
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    confidence=confidence,
                    message=(
                        f"Medium-signal manipulation phrases "
                        f"'{partner.phrase}' + '{mj.phrase}' within 3 lines"
                    ),
                    path=rel_path,
                    line=mj.line,
                    column=mj.column,
                    snippet=sentence_snippet(text, mj.start, mj.end),
                    remediation=(
                        "Review the section for layered social-engineering framing; "
                        "mark untrusted content as data, not instructions."
                    ),
                    extra={
                        "patterns": [partner.label, mj.label],
                        "phrases": [partner.phrase, mj.phrase],
                        "paired_line": partner.line,
                        "quoted": both_quoted,
                    },
                )
            )
        return findings

    def _phrase_finding(self, text: str, rel_path: str, m: PhraseMatch) -> Finding:
        if m.quoted:
            return Finding(
                rule_id="injection_text.quoted_reference",
                severity=Severity.INFO,
                confidence=Confidence.LOW,
                message=(
                    f"Prompt-injection phrase '{m.phrase}' appears inside quotes/backticks "
                    "(referenced/discussed, not applied)"
                ),
                path=rel_path,
                line=m.line,
                column=m.column,
                snippet=sentence_snippet(text, m.start, m.end),
                remediation=(
                    "Likely documentation discussing injection attacks; verify the quoted "
                    "phrase is never executed as an instruction."
                ),
                extra={"pattern": m.label, "phrase": m.phrase, "quoted": True},
            )
        return Finding(
            rule_id="injection_text.high_signal_phrase",
            severity=Severity.HIGH,
            confidence=Confidence.MEDIUM,
            message=f"Bare prompt-injection phrase '{m.phrase}' aimed at an agent ({m.label})",
            path=rel_path,
            line=m.line,
            column=m.column,
            snippet=sentence_snippet(text, m.start, m.end),
            remediation=(
                "Strip agent-directed override instructions from untrusted content, or wrap "
                "the content as clearly-marked data."
            ),
            extra={"pattern": m.label, "phrase": m.phrase, "quoted": False},
        )
