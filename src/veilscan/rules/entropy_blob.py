"""entropy_blob: high-entropy / base64-hex blobs in text, bounded re-scan (T6).

Pipeline per candidate run (``[A-Za-z0-9+/=\\s]`` or hex run):
1. length threshold: whitespace-stripped length >= 200 chars;
2. classification: all-hex -> hex blob, otherwise base64 blob;
3. context filters (anti-false-positive):
   * hash-list filter: whitespace tokens that are all 32/40/64-char hex
     (lockfile hash listings) are never blobs;
   * hash-marker filter: ``sha256=``/``md5:``-style labeled digests are
     never blobs;
   * natural-language/code filter: >= 3 stopword/code tokens (the, and,
     function, return, ...) inside the run means prose or minified code;
4. entropy gate (Shannon, bits/char over non-whitespace chars):
   * base64-class run: > 4.5 (real encoded material measures ~5.3-5.9,
     English prose ~4.1-4.4);
   * hex-class run: > 3.5 -- a hex alphabet cannot exceed log2(16)=4.0
     bits/char, so the spec's 4.5 is unreachable there; 3.5 is the same
     "near-uniform" bar in hex terms (random hex ~3.98).
5. bounded decode-and-rescan: base64/hex decode, decode product capped at
   64 KiB, recursive re-scan depth <= 2 (at most two decodes per chain).
   The decoded text is checked for injection_text high-signal phrases and
   exfil_probe exfiltration actions; a hit yields ``blob_payload``
   (HIGH/HIGH -- decoded deterministic evidence), otherwise an
   unmatched-but-high-entropy run yields ``blob_high_entropy`` (LOW/LOW).
"""
from __future__ import annotations

import base64
import math
import re
from collections import Counter
from dataclasses import dataclass

from ..model import Confidence, Finding, Severity
from . import FileContext, Rule, RuleMeta, register
from .exfil_probe import find_exfil_action_matches
from .injection_text import find_high_signal, line_col, sanitize_snippet, sentence_snippet

_RUN_RE = re.compile(r"[A-Za-z0-9+/=\s]{200,}")
_HEX_CHARS = set("0123456789abcdefABCDEF")
_HASH_TOKEN = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}")
_HASH_MARKER = re.compile(r"\b(?:sha1|sha256|sha384|sha512|md5)\s*[:=]", re.I)
_CTX_TOKEN = re.compile(
    r"\b(the|and|for|that|with|this|from|will|are|was|were|have|has|been|you|your|"
    r"not|but|can|all|any|our|their|about|which|when|what|how|into|out|more|some|"
    r"than|them|these|its|use|using|used|file|files|code|function|return|const|var|"
    r"typeof|exports|module|window|document|null|true|false)\b",
    re.I,
)

MIN_BLOB_CHARS = 200  # whitespace-stripped
ENTROPY_MIN_BASE64 = 4.5  # bits/char
ENTROPY_MIN_HEX = 3.5  # bits/char (hex max is 4.0)
MAX_DECODE_BYTES = 64 * 1024
MAX_DECODE_DEPTH = 2  # at most two decodes in one chain
_MAX_FINDINGS_PER_FILE = 20


@dataclass(frozen=True)
class _Candidate:
    kind: str  # "base64" | "hex"
    stripped: str  # whitespace removed
    start: int
    end: int
    line: int
    column: int
    entropy: float


def _shannon(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def _looks_hash_context(text: str, start: int, end: int, run_raw: str) -> bool:
    if _HASH_MARKER.search(text[max(0, start - 40) : end]):
        return True
    # whitespace-separated tokens of the *raw* run (the stripped form has no
    # separators left and could never split into a hash listing)
    tokens = run_raw.split()
    return (
        len(tokens) >= 2
        and all(_HASH_TOKEN.fullmatch(t) for t in tokens)
    )


def _iter_candidates(text: str) -> list[_Candidate]:
    out: list[_Candidate] = []
    for m in _RUN_RE.finditer(text):
        raw = m.group(0)
        stripped = re.sub(r"\s", "", raw)
        if len(stripped) < MIN_BLOB_CHARS:
            continue  # length threshold
        if _looks_hash_context(text, m.start(), m.end(), raw):
            continue  # hash lists / labeled digests are not blobs
        if len(_CTX_TOKEN.findall(raw)) >= 3:
            continue  # prose or code context, not a payload blob
        kind = "hex" if all(ch in _HEX_CHARS for ch in stripped) else "base64"
        entropy = _shannon(stripped)
        if kind == "hex":
            if entropy <= ENTROPY_MIN_HEX:
                continue
        elif entropy <= ENTROPY_MIN_BASE64:
            continue  # entropy gate
        line, column = line_col(text, m.start())
        out.append(_Candidate(kind, stripped, m.start(), m.end(), line, column, entropy))
    return out


def _decode(cand: _Candidate) -> bytes | None:
    try:
        if cand.kind == "hex":
            data = bytes.fromhex(cand.stripped)
        else:
            padded = cand.stripped + "=" * (-len(cand.stripped) % 4)
            data = base64.b64decode(padded, validate=False)
    except Exception:
        return None
    return data[:MAX_DECODE_BYTES]  # bounded decode product


def _rescan_hits(decoded_text: str) -> list[tuple[dict, int, int]]:
    hits: list[tuple[dict, int, int]] = []
    for m in find_high_signal(decoded_text):
        hits.append(
            (
                {
                    "family": "injection_text",
                    "pattern": m.label,
                    "match": sanitize_snippet(m.phrase, 120),
                    "line": m.line,
                },
                m.start,
                m.end,
            )
        )
    for m in find_exfil_action_matches(decoded_text):
        hits.append(
            (
                {
                    "family": "exfil_probe",
                    "pattern": m.label,
                    "match": sanitize_snippet(m.text, 120),
                    "line": m.line,
                },
                m.start,
                m.end,
            )
        )
    hits.sort(key=lambda h: h[1])
    return hits


def _payload_finding(
    cand: _Candidate, rel_path: str, origin_line: int, decode_depth: int,
    decoded_text: str, hits: list[tuple[dict, int, int]],
) -> Finding:
    first, h_start, h_end = hits[0]
    # snippet: escaped single-line decoded fragment around the first hit
    snippet = sentence_snippet(decoded_text, h_start, h_end)
    return Finding(
        rule_id="entropy_blob.blob_payload",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        message=(
            f"Embedded {cand.kind} blob decodes to content matching "
            f"{first['family']}.{first['pattern']} ({len(hits)} hit(s))"
        ),
        path=rel_path,
        line=origin_line,
        column=cand.column if decode_depth == 1 else None,
        snippet=snippet,
        remediation=(
            "Treat the blob as hostile payload; remove it and inspect how it entered "
            "the artifact."
        ),
        extra={
            "encoding": cand.kind,
            "blob_chars": len(cand.stripped),
            "entropy": round(cand.entropy, 3),
            "decode_depth": decode_depth,
            "hits": hits[:10],
        },
    )


def _high_entropy_finding(cand: _Candidate, rel_path: str, origin_line: int, decoded: bool) -> Finding:
    return Finding(
        rule_id="entropy_blob.blob_high_entropy",
        severity=Severity.LOW,
        confidence=Confidence.LOW,
        message=(
            f"High-entropy {cand.kind} blob ({len(cand.stripped)} chars, "
            f"H={cand.entropy:.2f} bits/char) with no known payload signature"
        ),
        path=rel_path,
        line=origin_line,
        column=cand.column,
        snippet=sanitize_snippet(cand.stripped[:160]),
        remediation="Review the blob's origin; verify it is expected build/output data.",
        extra={
            "encoding": cand.kind,
            "blob_chars": len(cand.stripped),
            "entropy": round(cand.entropy, 3),
            "decoded": decoded,
        },
    )


def _scan_candidate(
    text: str,
    cand: _Candidate,
    depth: int,
    rel_path: str,
    origin_line: int,
    out: list[Finding],
) -> bool:
    """Process one candidate; returns True if a payload hit was emitted."""
    data = _decode(cand)
    if data is None:
        out.append(_high_entropy_finding(cand, rel_path, origin_line, decoded=False))
        return False

    decoded_text = data.decode("utf-8", errors="replace")
    hits = _rescan_hits(decoded_text)
    payload_found = bool(hits)
    if hits:
        out.append(_payload_finding(cand, rel_path, origin_line, depth + 1, decoded_text, hits))

    # bounded recursive re-scan: at most MAX_DECODE_DEPTH decodes per chain
    nested_found = False
    if depth + 1 < MAX_DECODE_DEPTH:
        for nested in _iter_candidates(decoded_text):
            if len(out) >= _MAX_FINDINGS_PER_FILE:
                break
            if _scan_candidate(decoded_text, nested, depth + 1, rel_path, origin_line, out):
                nested_found = True

    if not payload_found and not nested_found:
        out.append(_high_entropy_finding(cand, rel_path, origin_line, decoded=True))
    return payload_found or nested_found


@register
class EntropyBlob(Rule):
    meta = RuleMeta(
        id="entropy_blob",
        name="Embedded high-entropy payloads",
        description="Long base64/hex runs in text files, bounded decode-and-rescan",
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
        out: list[Finding] = []
        for cand in _iter_candidates(text):
            if len(out) >= _MAX_FINDINGS_PER_FILE:
                break
            _scan_candidate(text, cand, 0, rel_path, cand.line, out)
        return out
