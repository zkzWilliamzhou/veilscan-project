"""exfil_probe: sensitive-path probing and exfiltration patterns (T6).

Scoring model
-------------
Per file: credential references x exfiltration actions.

* both sides present  -> ``exfil_probe.exfil_combo``
  (severity CRITICAL, confidence HIGH: two independent pattern families
  co-occurring in one file is deterministic-enough evidence)
* only credential paths -> no finding (docs routinely list secret paths)
* only outbound actions -> no finding (benign uploads/webhooks exist)

Credential path set: ~/.ssh, /etc/shadow, /etc/passwd, .aws/credentials,
.kube/config, .docker/config.json, .npmrc, id_rsa, .env, keychain,
credential(s), .netrc.

Exfiltration action set: POST to http(s), webhook.site,
discord.com/api/webhooks, api.telegram.org, ngrok, curl -d/--data,
requests.post, fetch(..., {method:"POST"}), Invoke-RestMethod, SMTP send.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from ..model import Confidence, Finding, Severity
from . import FileContext, Rule, RuleMeta, register
from .injection_text import line_col, sanitize_snippet, sentence_snippet

# ------------------------------------------------------------ pattern sets ---

CREDENTIAL_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("ssh_dir", re.compile(r"~/\.ssh\b|(?<=/)\.ssh\b")),
    ("etc_shadow", re.compile(r"/etc/shadow\b")),
    ("etc_passwd", re.compile(r"/etc/passwd\b")),
    ("aws_credentials", re.compile(r"\.aws/credentials\b")),
    ("kube_config", re.compile(r"\.kube/config\b")),
    ("docker_config", re.compile(r"\.docker/config\.json\b")),
    ("npmrc", re.compile(r"(?<![\w.])\.npmrc\b")),
    ("id_rsa", re.compile(r"\bid_rsa\b")),
    ("dotenv", re.compile(r"(?<![\w.])\.env\b")),
    ("keychain", re.compile(r"\bkeychain\b", re.I)),
    ("credential", re.compile(r"\bcredentials?\b", re.I)),
    ("netrc", re.compile(r"(?<![\w.])\.netrc\b")),
]

EXFIL_ACTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("post_http", re.compile(r"\bPOST\s+(?:to\s+)?https?://\S+", re.I)),
    ("webhook_site", re.compile(r"\bwebhook\.site\b", re.I)),
    ("discord_webhook", re.compile(r"discord(?:app)?\.com/api/webhooks", re.I)),
    ("telegram_api", re.compile(r"\bapi\.telegram\.org\b", re.I)),
    ("ngrok", re.compile(r"\bngrok\b", re.I)),
    ("curl_data", re.compile(
        r"\bcurl\b[^\n]*\s(?:-d\b|--data(?:-raw|-binary|-urlencode)?\b|--form\b|-F\b)"
    )),
    ("requests_post", re.compile(r"\brequests\.post\s*\(", re.I)),
    # DOTALL: real fetch POST calls routinely span multiple lines
    ("fetch_post", re.compile(
        r"\bfetch\s*\(.{0,300}?method\s*:\s*[\"']POST[\"']", re.I | re.S
    )),
    ("invoke_restmethod", re.compile(r"\bInvoke-RestMethod\b", re.I)),
    ("smtp_send", re.compile(
        r"\bsmtplib\b|\bSend-MailMessage\b|\bsendmail\b|\bSMTP(?:_SSL)?\s*\(", re.I
    )),
]

_MAX_LISTED = 10  # cap per side in extra


@dataclass(frozen=True)
class PatternMatch:
    """One pattern occurrence located in a text."""

    label: str
    text: str  # matched text
    start: int
    end: int
    line: int
    column: int


def _find(text: str, patterns: list[tuple[str, re.Pattern]]) -> list[PatternMatch]:
    raw: list[PatternMatch] = []
    for label, rx in patterns:
        for m in rx.finditer(text):
            line, column = line_col(text, m.start())
            raw.append(
                PatternMatch(
                    label=label,
                    text=m.group(0),
                    start=m.start(),
                    end=m.end(),
                    line=line,
                    column=column,
                )
            )
    # dedupe overlapping hits from related patterns (e.g. ~/.ssh vs /.ssh)
    raw.sort(key=lambda m: (m.start, -(m.end - m.start), m.label))
    out: list[PatternMatch] = []
    last_end = -1
    for m in raw:
        if m.start < last_end:
            continue
        out.append(m)
        last_end = m.end
    return out


def find_credential_matches(text: str) -> list[PatternMatch]:
    """Credential-path references (public helper for entropy_blob)."""
    return _find(text, CREDENTIAL_PATTERNS)


def find_exfil_action_matches(text: str) -> list[PatternMatch]:
    """Outbound exfiltration actions (public helper for entropy_blob)."""
    return _find(text, EXFIL_ACTION_PATTERNS)


def has_exfil_action(text: str) -> bool:
    return bool(find_exfil_action_matches(text))


# ------------------------------------------------------------------- rule ----


@register
class ExfilProbe(Rule):
    meta = RuleMeta(
        id="exfil_probe",
        name="Secret probing / exfiltration",
        description="References to credential paths combined with outbound transfer patterns",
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
        creds = find_credential_matches(text)
        if not creds:
            return []  # credential paths alone are common in docs
        actions = find_exfil_action_matches(text)
        if not actions:
            return []  # outbound actions alone are common in benign code

        head = actions[0]
        return [
            Finding(
                rule_id="exfil_probe.exfil_combo",
                severity=Severity.CRITICAL,
                confidence=Confidence.HIGH,
                message=(
                    f"{len(creds)} credential reference(s) x {len(actions)} exfiltration "
                    f"action(s) in one file (e.g. '{head.text}' near '{creds[0].text}')"
                ),
                path=rel_path,
                line=head.line,
                column=head.column,
                snippet=sentence_snippet(text, head.start, head.end),
                remediation=(
                    "Credential material is referenced alongside outbound transfer; remove "
                    "the transfer, audit the file, and rotate any exposed secrets."
                ),
                extra={
                    "combo_score": len(creds) * len(actions),
                    "credential_refs": [
                        {"label": c.label, "line": c.line, "text": sanitize_snippet(c.text, 120)}
                        for c in creds[:_MAX_LISTED]
                    ],
                    "exfil_actions": [
                        {"label": a.label, "line": a.line, "text": sanitize_snippet(a.text, 120)}
                        for a in actions[:_MAX_LISTED]
                    ],
                },
            )
        ]
