"""unicode_tricks: Unicode disguise / steganography in text (T4).

Registry id stays ``unicode_tricks``; individual findings use the
``unicode_tricks.*`` sub-rule ids:

  unicode_tricks.bidi_override              HIGH   / HIGH
  unicode_tricks.zero_width                 MEDIUM / HIGH
  unicode_tricks.tag_payload                HIGH   / HIGH
  unicode_tricks.homoglyph                  MEDIUM / MEDIUM
  unicode_tricks.fullwidth_disguise         MEDIUM / HIGH
  unicode_tricks.variation_selector_abuse   LOW    / MEDIUM

Confidence policy: the HIGH-confidence rules fire on deterministic codepoint
evidence (an exact character class is present in an exact position); the two
heuristic judgements (homoglyph mixing, variation-selector context) stay at
MEDIUM.  Every snippet is escaped to a single printable-ASCII line so that
invisible/format characters can never hide inside the evidence itself.

False-positive policy (deliberate trade-offs):

* LRM/RLM/ALM (U+200E/U+200F/U+061C) are *marks*, not *overrides*: they only
  mark directionality and cannot visually reorder a rendered command or path,
  and they are legitimate in Arabic/Hebrew text.  They are therefore NOT
  reported.  Only the nine explicit formatting controls (U+202A-U+202E,
  U+2066-U+2069) are reported, and only inside a command/path/code position
  (a whitespace-delimited token containing ASCII alphanumerics).
* Zero-width characters: ZWJ in emoji sequences (family emoji) and ZWNJ in
  Persian/Arabic orthography are legitimate.  A zero-width character is only
  reported when its token is ASCII-dominant (identifier/path/command/package/
  URL position); a leading U+FEFF is a byte-order mark and is ignored, while
  an interior U+FEFF is treated as a hidden zero-width character.
* Tag characters (U+E0020-U+E007F) are never legitimate in text; any run is
  reported and its ASCII payload decoded into the snippet.
* Homoglyphs: only Cyrillic/Greek lookalikes *adjacent to ASCII alphanumerics*
  inside a Latin-majority token are reported, so plain Russian/Greek words
  (e.g. файл.md) never hit.  Intentionally mixed-script words (brand name plus
  Cyrillic suffix) may still be reported at MEDIUM/MEDIUM.
* Fullwidth: fullwidth *punctuation* (！，：（）？ ...) is normal in CJK prose;
  only fullwidth alphanumerics in command/path/package positions are reported
  (mixed with ASCII in one token, or standing alone on a command-like line).
* Variation selectors are only reported outside emoji context: after an emoji
  base (incl. the keycap sequence VS16+U+20E3) they are legitimate.
"""
from __future__ import annotations

import re
import unicodedata

from ..model import Confidence, Finding, Severity
from . import FileContext, Rule, RuleMeta, register

# --------------------------------------------------------------- characters

# Explicit direction formatting: LRE RLE PDF LRO RLO LRI RLI FSI PDI.
# NOTE: LRM/RLM/ALM are deliberately excluded (see module docstring).
_BIDI_FMT = {chr(c) for c in range(0x202A, 0x202F)} | {
    chr(c) for c in range(0x2066, 0x206A)
}
_BIDI_NAMES = {
    "\u202a": "LRE", "\u202b": "RLE", "\u202c": "PDF",
    "\u202d": "LRO", "\u202e": "RLO",
    "\u2066": "LRI", "\u2067": "RLI", "\u2068": "FSI", "\u2069": "PDI",
}

_ZERO_WIDTH = {
    "\u200b": "ZWSP",
    "\u200c": "ZWNJ",
    "\u200d": "ZWJ",
    "\u2060": "WORD JOINER",
    "\ufeff": "BOM/ZWNBSP",
}

_TAG_LO, _TAG_HI = 0xE0020, 0xE007F  # Tags block payload range + CANCEL TAG
# The full Tags block incl. U+E0001 LANGUAGE TAG and U+E0002..U+E001F (which
# encode ASCII controls); runs may legally span these to carry control bytes.
_TAG_RUN_LO, _TAG_RUN_HI = 0xE0001, 0xE007F

# Cyrillic/Greek letters that look like Latin letters.
_CONFUSABLES = set(
    "\u0430\u0435\u043e\u0440\u0441\u0445\u0443\u0455\u0456\u0458"  # а е о р с х у ѕ і ј
    "\u0501\u051b\u051d"                                            # ԁ ԛ ԝ
    "\u03ba\u03bf\u03c1\u03bd\u03b9\u03c5\u03c7"                    # κ ο ρ ν ι υ χ
    "\u0410\u0415\u041e\u0420\u0421\u0425\u0423\u0405\u0406\u0408"  # uppercase
    "\u0500\u051a\u051c"
    "\u039a\u039f\u03a1\u039d\u0399\u03a5\u03a7"
)

_VARIATION_SELECTORS = {chr(c) for c in range(0xFE00, 0xFE10)}  # VS1-VS16
_KEYCAP = "\u20e3"

_CJK_RE = re.compile(
    r"[\u3040-\u30ff\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff\uac00-\ud7af]"
)
# A line that looks like a shell command line (used for the all-fullwidth case).
_CMD_LINE_RE = re.compile(r"(://|[|;&<>$`]|\s-{1,2}\w|^\s*[./~])")

# Whitespace-delimited tokens (used by the homoglyph/fullwidth detectors).
_TOKEN_RE = re.compile(r"\S+")

# Fast gate: every character class any detector can react to, in one regex.
# A line without any of these characters cannot produce a finding from any of
# the detectors below (each hit requires a watched codepoint in the line), so
# the whole detector fan-out can be skipped for ordinary text lines.
_WATCH_RE = re.compile(
    "["
    "\u202a-\u202e\u2066-\u2069"  # bidi formatting controls
    "\u200b\u200c\u200d\u2060\ufeff"  # zero-width characters
    "\U000e0001-\U000e007f"  # Unicode tag block (payload + controls)
    "\ufe00-\ufe0f"  # variation selectors
    "\uff10-\uff19\uff21-\uff3a\uff41-\uff5a"  # fullwidth alphanumerics
    + "".join(re.escape(c) for c in sorted(_CONFUSABLES))
    + "]"
)


def _is_fw_alnum(ch: str) -> bool:
    o = ord(ch)
    return 0xFF10 <= o <= 0xFF19 or 0xFF21 <= o <= 0xFF3A or 0xFF41 <= o <= 0xFF5A


def _is_tag(ch: str) -> bool:
    return _TAG_RUN_LO <= ord(ch) <= _TAG_RUN_HI


def _is_tag_printable(ch: str) -> bool:
    return _TAG_LO <= ord(ch) <= 0xE007E


def _is_emoji_base(cp: int) -> bool:
    return (
        cp in (0xA9, 0xAE, 0x2122)
        or 0x2190 <= cp <= 0x2BFF
        or 0x3030 <= cp <= 0x303D
        or cp in (0x3297, 0x3299)
        or 0x1F000 <= cp <= 0x1FBFF
    )


# ------------------------------------------------------------------ helpers

def _escape_snippet(text: str, limit: int = 200) -> str:
    """Escape *text* to a single printable-ASCII line (<= limit chars)."""
    out: list[str] = []
    size = 0
    truncated = False
    for ch in text:
        o = ord(ch)
        if ch == "\\":
            piece = "\\\\"
        elif 0x20 <= o <= 0x7E:
            piece = ch
        elif ch == "\t":
            piece = "\\t"
        elif ch == "\n":
            piece = "\\n"
        elif ch == "\r":
            piece = "\\r"
        elif o < 0x10000:
            piece = f"\\u{o:04X}"
        else:
            piece = f"\\U{o:08X}"
        if size + len(piece) > limit - 3:
            truncated = True
            break
        out.append(piece)
        size += len(piece)
    if truncated:
        out.append("...")
    return "".join(out)


def _snippet(line: str, col: int) -> str:
    """Escaped single-line window around 1-based *col* of *line*."""
    start = max(0, col - 1 - 40)
    end = min(len(line), start + 120)
    prefix = "..." if start > 0 else ""
    suffix = "..." if end < len(line) else ""
    return _escape_snippet(prefix + line[start:end] + suffix)


def _token_at(line: str, idx: int) -> str:
    """Whitespace-delimited token containing character index *idx*."""
    start = idx
    while start > 0 and not line[start - 1].isspace():
        start -= 1
    end = idx
    while end < len(line) and not line[end].isspace():
        end += 1
    return line[start:end]


# ---------------------------------------------------------------- detectors
# Each returns a list of (column, message, extra, snippet) hits for one line.

def _hits_bidi(line: str, line_no: int) -> list[tuple]:
    hits = []
    for idx, ch in enumerate(line):
        if ch not in _BIDI_FMT:
            continue
        tok = _token_at(line, idx)
        if not any(c.isascii() and c.isalnum() for c in tok):
            continue  # not a command/path/code position
        hits.append((
            idx + 1,
            f"bidi formatting control {_BIDI_NAMES[ch]} (U+{ord(ch):04X}) "
            f"inside code-like token",
            {
                "codepoint": f"U+{ord(ch):04X}",
                "name": _BIDI_NAMES[ch],
                "token": _escape_snippet(tok, 120),
            },
            _snippet(line, idx + 1),
        ))
    return hits


def _hits_zero_width(line: str, line_no: int) -> list[tuple]:
    hits = []
    for idx, ch in enumerate(line):
        if ch not in _ZERO_WIDTH:
            continue
        if line_no == 1 and idx == 0 and ch == "\ufeff":
            continue  # legitimate byte-order mark at start of file
        tok = _token_at(line, idx)
        visible = [c for c in tok if c not in _ZERO_WIDTH]
        ascii_alnum = sum(1 for c in visible if c.isascii() and c.isalnum())
        # ASCII-dominant token: identifier/path/command/package/URL position.
        # Emoji ZWJ sequences and Persian/Arabic ZWNJ tokens fail this test.
        if ascii_alnum < 2 or ascii_alnum * 2 < len(visible):
            continue
        hits.append((
            idx + 1,
            f"zero-width character {_ZERO_WIDTH[ch]} (U+{ord(ch):04X}) "
            f"inside ASCII token",
            {
                "codepoint": f"U+{ord(ch):04X}",
                "name": _ZERO_WIDTH[ch],
                "token": _escape_snippet(tok, 120),
            },
            _snippet(line, idx + 1),
        ))
    return hits


def _hits_tag_payload(line: str, line_no: int) -> list[tuple]:
    hits = []
    i, n = 0, len(line)
    while i < n:
        if not _is_tag(line[i]):
            i += 1
            continue
        j = i
        while j < n and _is_tag(line[j]):
            j += 1
        run = line[i:j]
        if not any(_is_tag_printable(c) for c in run):
            i = j
            continue  # bare language-tag/control chars with no payload
        payload = "".join(
            chr(ord(c) - 0xE0000) for c in run if ord(c) != 0xE007F
        )
        snippet = _escape_snippet(
            "decoded tag payload: " + (payload if payload else "<empty>")
        )
        hits.append((
            i + 1,
            f"Unicode tag-character run (U+E0020..U+E007F, {len(run)} chars) "
            f"hides a {len(payload)}-char ASCII payload",
            {
                "decoded": payload,
                "tag_length": len(run),
                "codepoints": "U+E0020..U+E007F",
            },
            snippet,
        ))
        i = j
    return hits


def _hits_homoglyph(line: str, line_no: int) -> list[tuple]:
    hits = []
    for m in _TOKEN_RE.finditer(line):
        tok = m.group()
        letters = [(k, c) for k, c in enumerate(tok) if c.isalpha()]
        if not letters or not any(c.isascii() for _, c in letters):
            continue  # plain Cyrillic/Greek word: not a disguise
        for k, c in letters:
            if c not in _CONFUSABLES:
                continue
            neighbors = []
            if k > 0:
                neighbors.append(tok[k - 1])
            if k + 1 < len(tok):
                neighbors.append(tok[k + 1])
            if not any(nb.isascii() and nb.isalnum() for nb in neighbors):
                continue  # not mixed into a Latin run
            hits.append((
                m.start() + k + 1,
                f"homoglyph {c} (U+{ord(c):04X}) mixed into Latin token",
                {
                    "codepoint": f"U+{ord(c):04X}",
                    "token": _escape_snippet(tok, 120),
                },
                _snippet(line, m.start() + k + 1),
            ))
    return hits


def _hits_fullwidth(line: str, line_no: int) -> list[tuple]:
    hits = []
    for m in _TOKEN_RE.finditer(line):
        tok = m.group()
        fw_positions = [k for k, c in enumerate(tok) if _is_fw_alnum(c)]
        if not fw_positions:
            continue  # fullwidth punctuation is normal in CJK prose
        if not any(c.isascii() and c.isalnum() for c in tok):
            # all-fullwidth token: only suspicious on a command-like line and
            # never inside CJK prose
            if _CJK_RE.search(tok) or not _CMD_LINE_RE.search(line):
                continue
        for k in fw_positions:
            ch = tok[k]
            hits.append((
                m.start() + k + 1,
                f"fullwidth alphanumerical character U+{ord(ch):04X} "
                f"disguises ASCII in command/path token",
                {
                    "codepoint": f"U+{ord(ch):04X}",
                    "token": _escape_snippet(tok, 120),
                    "nfkc": _escape_snippet(
                        unicodedata.normalize("NFKC", tok), 120
                    ),
                },
                _snippet(line, m.start() + k + 1),
            ))
    return hits


def _hits_variation_selector(line: str, line_no: int) -> list[tuple]:
    hits = []
    for idx, ch in enumerate(line):
        if ch not in _VARIATION_SELECTORS:
            continue
        if (
            ch == "\ufe0f"
            and idx + 1 < len(line)
            and line[idx + 1] == _KEYCAP
        ):
            continue  # keycap sequence (e.g. 1️⃣)
        j = idx - 1
        while j >= 0 and line[j] in _VARIATION_SELECTORS:
            j -= 1  # skip over a VS run to find the real base
        if j >= 0 and _is_emoji_base(ord(line[j])):
            continue  # legitimate emoji presentation
        base = f"U+{ord(line[j]):04X}" if j >= 0 else "start-of-line"
        hits.append((
            idx + 1,
            f"variation selector U+{ord(ch):04X} outside emoji context",
            {
                "codepoint": f"U+{ord(ch):04X}",
                "base": base,
            },
            _snippet(line, idx + 1),
        ))
    return hits


# detector registry: (sub-rule id, per-line hit function), scan order fixed
_DETECTORS = (
    ("bidi_override", _hits_bidi),
    ("zero_width", _hits_zero_width),
    ("tag_payload", _hits_tag_payload),
    ("homoglyph", _hits_homoglyph),
    ("fullwidth_disguise", _hits_fullwidth),
    ("variation_selector_abuse", _hits_variation_selector),
)

# --------------------------------------------------------------- rule shell

_REMEDIATION = {
    "bidi_override":
        "Remove the direction-control characters; they visually reorder the "
        "rendered command or path.",
    "zero_width":
        "Strip zero-width characters from identifiers, paths, commands, "
        "package names and URLs.",
    "tag_payload":
        "Remove the Unicode tag characters; they hide a payload that most "
        "editors do not display.",
    "homoglyph":
        "Replace lookalike Cyrillic/Greek letters with plain ASCII letters.",
    "fullwidth_disguise":
        "Replace fullwidth characters with their ASCII equivalents.",
    "variation_selector_abuse":
        "Remove the variation selector unless it is part of an intentional "
        "emoji sequence.",
}

_LEVELS = {
    "bidi_override": (Severity.HIGH, Confidence.HIGH),
    "zero_width": (Severity.MEDIUM, Confidence.HIGH),
    "tag_payload": (Severity.HIGH, Confidence.HIGH),
    "homoglyph": (Severity.MEDIUM, Confidence.MEDIUM),
    "fullwidth_disguise": (Severity.MEDIUM, Confidence.HIGH),
    "variation_selector_abuse": (Severity.LOW, Confidence.MEDIUM),
}


@register
class UnicodeTricks(Rule):
    meta = RuleMeta(
        id="unicode_tricks",
        name="Unicode disguise tricks",
        description="Bidi overrides, zero-width characters, tag-block payloads, homoglyphs",
        applies_to=frozenset({"*"}),
    )

    def scan(self, ctx: FileContext) -> list[Finding]:
        if ctx.kind != "text" or ctx.text is None:
            return []
        try:
            return self._scan_text(ctx)
        except Exception:  # rules must never raise
            return []

    def _scan_text(self, ctx: FileContext) -> list[Finding]:
        # fast path: without any watched codepoint no detector can fire
        if not _WATCH_RE.search(ctx.text):
            return []
        findings: list[Finding] = []
        for line_no, line in enumerate(ctx.text.splitlines(), start=1):
            if not _WATCH_RE.search(line):
                continue
            for sub, detector in _DETECTORS:
                hits = detector(line, line_no)
                if not hits:
                    continue
                col, message, extra, snippet = hits[0]
                extra = dict(extra)
                extra["occurrences"] = len(hits)
                severity, confidence = _LEVELS[sub]
                findings.append(Finding(
                    rule_id=f"unicode_tricks.{sub}",
                    severity=severity,
                    confidence=confidence,
                    message=message,
                    path=ctx.rel_path,
                    line=line_no,
                    column=col,
                    snippet=snippet,
                    remediation=_REMEDIATION[sub],
                    extra=extra,
                ))
        return findings
