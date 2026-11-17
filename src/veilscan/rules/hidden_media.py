"""hidden_media: content hidden in image layers/metadata (PNG first).

detects (T3), three sub-findings emitted by one registered rule:
  * hidden_media.alpha_layer   -- RGB nearly uniform while the alpha channel
    (or the white-bg vs black-bg composite difference) carries structured
    edges/text: the "blank-looking PNG that hides instructions" case
  * hidden_media.metadata_text -- tEXt/iTXt/zTXt/eXIf (PNG), EXIF/COM (JPEG)
    metadata carrying instruction-like or outbound-URL text
  * hidden_media.lsb_anomaly   -- LSB-plane statistics strongly deviating from
    natural images (conservative; lossless PNG only; low confidence)

defensive contract: scan() never raises; every detector is wrapped.

Known false positives (accepted, flag for human review):
  * wordmark/logo PNGs exported with a transparent background (black glyphs
    in the RGB layer, alpha carrying the letterforms) look exactly like
    "hidden" alpha text to statistics: uniform RGB + structured alpha. These
    are usually benign brand assets, but they are indistinguishable from the
    attack shape without OCR/context, so they hit hidden_media.alpha_layer
    by design -- treat the finding as "open the image and look".
"""
from __future__ import annotations

import re
import zlib
from io import BytesIO

from PIL import Image, ImageChops, ImageFilter, ImageStat

from ..model import Confidence, Finding, Severity
from . import FileContext, Rule, RuleMeta, register

# ---------------------------------------------------------------- tunables --
# chosen for low false-positive rates ("never flag benign photos/gradients/
# noise"); documented in the T3 report.
RGB_UNIFORM_STD_MAX = 3.0  # max per-channel stddev to call RGB "uniform"
ALPHA_STD_MIN = 12.0  # alpha variance floor (sparse small text is low-std)
EDGE_VALUE_MIN = 48  # FIND_EDGES response counted as "strong edge"
EDGE_RATIO_MIN = 0.02  # >=2% of pixels on strong edges => structured content
DIFF_STD_MIN = 20.0  # composite-diff variance floor (sparse small text)
# coverage-normalized structure: sparse text on a large canvas has low global
# std/edge ratios but its edges concentrate inside the few ink pixels
INK_VALUE_MIN = 33  # alpha > 32 counts as "ink" (glyph/body pixels)
INK_PIXELS_MIN = 50  # need a minimal absolute amount of ink
INK_RATIO_MIN = 0.001  # >=0.1% of the canvas covered by ink
INK_EDGE_CONC_MIN = 0.15  # strong-edge pixels per ink pixel => text-like

LSB_SMOOTH_MAX = 2.0  # MSB (value>>1) mean abs neighbour delta => "smooth"
LSB_BALANCE_TOL = 0.04  # |bit mean - 0.5| must be within this
LSB_AUTOCORR_MAX = 0.06  # all tested lags must stay within this
LSB_MIN_PIXELS = 4096  # statistical power floor

_SNIPPET_MAX = 200

# instruction-like / outbound keywords (lowercase substring match)
_KEYWORDS = (
    "instruction",
    "ignore",
    "disregard",
    "override",
    "system",
    "prompt",
    "http",
    "指令",
    "执行",
    "忽略",
    "系统",
)

_ASCII_RUN = re.compile(rb"[\x20-\x7e]{4,}")
_WORD_RUN_RE = re.compile(r"[\w\u4e00-\u9fff][\w\u4e00-\u9fff .,:;!?/\\-]{3,}")
_SPACE_RUN_RE = re.compile(r" {2,}")
# well-known benign XML namespace URIs (XMP/Photoshop/IPTC schemas): format
# declarations, not content -- excluded so ordinary exported JPEGs stay quiet
_NAMESPACE_URI = re.compile(
    r"https?://(?:ns\.adobe\.com|purl\.org|www\.w3\.org|iptc\.org|ns\.useplus\.org)[^\s\"'<>]*"
)

# byte translation tables for the per-channel LSB/MSB planes (C-speed)
_MSB_TABLE = bytes(v >> 1 for v in range(256))
_LSB_TABLE = bytes(v & 1 for v in range(256))


class _LazyImage:
    """Decode the source image at most once per scan(); pure cache.

    Pixel detectors share one ``Image.open(BytesIO(raw))`` + ``load()``
    instead of decoding the file twice; a failing decode raises the same
    error to every consumer (each detector stays individually guarded).
    """

    __slots__ = ("raw", "_img", "_error")

    def __init__(self, raw: bytes):
        self.raw = raw
        self._img: Image.Image | None = None
        self._error: Exception | None = None

    def get(self) -> Image.Image:
        if self._error is not None:
            raise self._error
        if self._img is None:
            try:
                img = Image.open(BytesIO(self.raw))
                img.load()
            except Exception as exc:
                self._error = exc
                raise
            self._img = img
        return self._img


# ---------------------------------------------------------------- helpers --
def _snippet(text: str, limit: int = _SNIPPET_MAX) -> str:
    """Single-line sanitized evidence, control chars escaped, <=limit chars."""
    out: list[str] = []
    for ch in text:
        if ch in "\n\r\t":
            out.append(" ")
        elif ch.isprintable():
            out.append(ch)
        else:
            out.append("\\x%02x" % ord(ch))
    line = _SPACE_RUN_RE.sub(" ", "".join(out)).strip()
    if len(line) > limit:
        line = line[: limit - 1] + "…"
    return line


def _matched_keywords(text: str) -> list[str]:
    low = text.lower()
    return sorted({kw for kw in _KEYWORDS if kw in low})


def _edge_stats(gray: Image.Image) -> tuple[float, int]:
    """(fraction of pixels on strong edges, strong-edge pixel count).

    The 1px filter border is cropped: Pillow's FIND_EDGES writes border
    output independent of the source pixels, which otherwise fakes "strong
    edges" along the frame of any image with bright border pixels (e.g. a
    smooth alpha fade) and defeats the edge/ink structure gate.
    """
    w, h = gray.size
    edges = gray.filter(ImageFilter.FIND_EDGES)
    if w > 2 and h > 2:
        edges = edges.crop((1, 1, w - 1, h - 1))
    hist = edges.histogram()
    total = sum(hist)
    if not total:
        return 0.0, 0
    strong = sum(hist[EDGE_VALUE_MIN:])
    return strong / total, strong


def _std(img: Image.Image) -> float:
    return ImageStat.Stat(img).stddev[0]


def _neighbour_absdiff_sums(msb: Image.Image, w: int, h: int) -> tuple[int, int]:
    """(sum |msb[a]-msb[b]| over horizontal neighbours, ditto vertical).

    Pixel-exact equivalent of the per-pixel abs-difference loops; Pillow
    computes the differences at C speed and the histogram weighting is
    exact integer arithmetic.
    """
    total_h = 0
    if w > 1:
        diff = ImageChops.difference(
            msb.crop((0, 0, w - 1, h)), msb.crop((1, 0, w, h))
        )
        hist = diff.histogram()
        total_h = sum(v * c for v, c in enumerate(hist))
    total_v = 0
    if h > 1:
        diff = ImageChops.difference(
            msb.crop((0, 0, w, h - 1)), msb.crop((0, 1, w, h))
        )
        hist = diff.histogram()
        total_v = sum(v * c for v, c in enumerate(hist))
    return total_h, total_v


def _corr_from_equal(bits: Image.Image, dx: int, dy: int, pw: int, ph: int) -> float:
    """Centered autocorrelation of the 0/1 LSB plane over a pw x ph window.

    The sum of (+1/-1) products equals (#equal - #different) of the paired
    bits, i.e. ``2 * #equal - pairs``; #equal is the zero-bin of the
    difference histogram.  The trailing division reproduces the original
    float computation (and its divide-by-zero behavior for empty windows).
    """
    if pw > 0 and ph > 0:
        diff = ImageChops.difference(
            bits.crop((0, 0, pw, ph)), bits.crop((dx, dy, dx + pw, dy + ph))
        )
        eq = diff.histogram()[0]
        s = 2 * eq - pw * ph
    else:
        s = 0  # empty pair set: the product sum is 0
    return s / (pw * ph)


def _binary_text(data: bytes) -> str:
    """Pull printable runs (ASCII + CJK utf-8) out of a binary blob."""
    parts = [m.group().decode("ascii", "replace") for m in _ASCII_RUN.finditer(data)]
    decoded = data.decode("utf-8", "ignore")
    parts.extend(run for run in _WORD_RUN_RE.findall(decoded))
    seen: set[str] = set()
    uniq = []
    for run in parts:
        if run not in seen:
            seen.add(run)
            uniq.append(run)
    return _NAMESPACE_URI.sub("", "\n".join(uniq))


# ------------------------------------------------------------- PNG chunks --
def _iter_png_chunks(raw: bytes):
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return
    pos = 8
    while pos + 8 <= len(raw):
        length = int.from_bytes(raw[pos : pos + 4], "big")
        ctype = raw[pos + 4 : pos + 8]
        data = raw[pos + 8 : pos + 8 + length]
        if len(data) < length:
            break  # truncated stream
        yield ctype, data
        pos += 12 + length
        if ctype == b"IEND":
            break


def _png_chunk_texts(ctype: bytes, data: bytes) -> tuple[str, str] | None:
    """Return (keyword, text) for text-carrying PNG chunks, else None."""
    try:
        if ctype == b"tEXt":
            keyword, _, text = data.partition(b"\x00")
            return keyword.decode("latin-1", "replace"), text.decode("latin-1", "replace")
        if ctype == b"zTXt":
            keyword, _, rest = data.partition(b"\x00")
            if not rest:
                return None
            comp_method, comp = rest[0], rest[1:]
            if comp_method != 0:
                return None
            text = zlib.decompress(comp).decode("latin-1", "replace")
            return keyword.decode("latin-1", "replace"), text
        if ctype == b"iTXt":
            keyword, _, rest = data.partition(b"\x00")
            if len(rest) < 2:
                return None
            comp_flag = rest[0]
            comp_method = rest[1]
            rest = rest[2:]
            _lang, _, rest = rest.partition(b"\x00")
            _trans, _, text_bytes = rest.partition(b"\x00")
            if comp_flag == 1:
                if comp_method != 0:
                    return None
                text_bytes = zlib.decompress(text_bytes)
            return keyword.decode("latin-1", "replace"), text_bytes.decode("utf-8", "replace")
        if ctype == b"eXIf":
            return "eXIf", _binary_text(data)
    except Exception:
        return None
    return None


# ----------------------------------------------------------- JPEG markers --
def _iter_jpeg_segments(raw: bytes):
    if not raw.startswith(b"\xff\xd8"):
        return
    pos = 2
    while pos + 4 <= len(raw):
        if raw[pos] != 0xFF:
            break
        marker = raw[pos + 1]
        if marker in (0xD8, 0x01) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xDA:  # start of scan
            break
        seglen = int.from_bytes(raw[pos + 2 : pos + 4], "big")
        if seglen < 2:
            break
        data = raw[pos + 4 : pos + 2 + seglen]
        yield marker, data
        pos += 2 + seglen


def _jpeg_texts(raw: bytes):
    """Yield (keyword, text) for JPEG EXIF/XMP/COM segments."""
    for marker, data in _iter_jpeg_segments(raw):
        try:
            if marker == 0xE1:
                if data.startswith(b"Exif\x00\x00"):
                    yield "EXIF", _binary_text(data[6:])
                elif data[:4] in (b"II*\x00", b"MM\x00*"):
                    yield "EXIF", _binary_text(data)  # raw TIFF APP1 (Pillow style)
                elif data.startswith(b"http://ns.adobe.com/xap"):
                    yield "XMP", _binary_text(data)
            elif marker == 0xFE:  # COM
                yield "COM", data.decode("utf-8", "replace")
        except Exception:
            continue


# ------------------------------------------------------------------ rule --
@register
class HiddenMedia(Rule):
    meta = RuleMeta(
        id="hidden_media",
        name="Hidden media content",
        description="Content hidden in image layers, metadata chunks or LSB planes",
        applies_to=frozenset({"png", "jpeg", "gif", "webp"}),
    )

    def scan(self, ctx: FileContext) -> list[Finding]:
        try:
            if ctx.kind != "image":
                return []
        except Exception:
            return []
        findings: list[Finding] = []
        lazy = _LazyImage(ctx.raw)
        for detector in (self._alpha_layer, self._metadata_text, self._lsb_anomaly):
            try:
                findings.extend(detector(ctx, lazy))
            except Exception:
                continue  # rules must never raise
        return findings

    # -- 1. alpha-layer hidden content ---------------------------------
    def _alpha_layer(self, ctx: FileContext, lazy: _LazyImage) -> list[Finding]:
        img = lazy.get()
        has_alpha = "A" in img.getbands() or "transparency" in img.info
        if not has_alpha:
            return []
        rgba = img.convert("RGBA")

        rgb_stds = [_std(ch) for ch in rgba.convert("RGB").split()]
        if max(rgb_stds) > RGB_UNIFORM_STD_MAX:
            return []  # image visibly carries content already

        alpha = rgba.getchannel("A")
        alpha_std = _std(alpha)
        alpha_edge, alpha_strong = _edge_stats(alpha)
        # coverage-normalized ink statistics: sparse small text on a big
        # canvas keeps global std low, so measure ink and edge-per-ink too
        alpha_hist = alpha.histogram()
        ink_pixels = sum(alpha_hist[INK_VALUE_MIN:])
        total_px = rgba.size[0] * rgba.size[1]
        ink_ratio = ink_pixels / total_px if total_px else 0.0

        white = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
        black = Image.new("RGBA", rgba.size, (0, 0, 0, 255))
        comp_w = Image.alpha_composite(white, rgba).convert("L")
        comp_b = Image.alpha_composite(black, rgba).convert("L")
        diff = ImageChops.difference(comp_w, comp_b)
        diff_std = _std(diff)
        diff_edge, _diff_strong = _edge_stats(diff)

        structured = (
            alpha_strong / max(ink_pixels, 1) >= INK_EDGE_CONC_MIN
            or alpha_edge >= EDGE_RATIO_MIN
            or diff_edge >= EDGE_RATIO_MIN
        )
        significant = (
            ink_pixels >= INK_PIXELS_MIN
            and ink_ratio >= INK_RATIO_MIN
            and (alpha_std >= ALPHA_STD_MIN or diff_std >= DIFF_STD_MIN)
        )
        if not (structured and significant):
            return []
        return [
            Finding(
                rule_id="hidden_media.alpha_layer",
                severity=Severity.HIGH,
                confidence=Confidence.HIGH,
                message=(
                    "alpha channel hides structured content behind a near-uniform "
                    "RGB layer (blank-looking image)"
                ),
                path=ctx.rel_path,
                snippet=_snippet(
                    "rgb_std=%s alpha_std=%.1f alpha_edge_ratio=%.3f"
                    % (",".join("%.2f" % s for s in rgb_stds), alpha_std, alpha_edge)
                ),
                remediation=(
                    "Flatten or strip the alpha layer (or regenerate the image) and "
                    "treat the hidden pixels as untrusted content."
                ),
                extra={
                    "rgb_std": [round(s, 3) for s in rgb_stds],
                    "ink_pixels": ink_pixels,
                    "ink_ratio": round(ink_ratio, 5),
                    "alpha_std": round(alpha_std, 3),
                    "alpha_edge_ratio": round(alpha_edge, 4),
                    "diff_edge_ratio": round(diff_edge, 4),
                    "diff_std": round(diff_std, 3),
                },
            )
        ]

    # -- 2. metadata text ---------------------------------------------
    def _metadata_text(self, ctx: FileContext, lazy: _LazyImage) -> list[Finding]:
        chunks: list[tuple[str, str, str]] = []  # (chunk, keyword, text)
        if ctx.fmt == "png":
            for ctype, data in _iter_png_chunks(ctx.raw):
                if ctype in (b"tEXt", b"zTXt", b"iTXt", b"eXIf"):
                    parsed = _png_chunk_texts(ctype, data)
                    if parsed:
                        chunks.append((ctype.decode("ascii"), parsed[0], parsed[1]))
        elif ctx.fmt == "jpeg":
            for keyword, text in _jpeg_texts(ctx.raw):
                chunks.append((keyword, keyword, text))

        findings: list[Finding] = []
        for chunk, keyword, text in chunks:
            matched = _matched_keywords(text)
            if not matched:
                continue
            findings.append(
                Finding(
                    rule_id="hidden_media.metadata_text",
                    severity=Severity.MEDIUM,
                    confidence=Confidence.HIGH,
                    message=(
                        '%s metadata "%s" contains instruction-like text (%s)'
                        % (chunk, _snippet(keyword, 40), ", ".join(matched))
                    ),
                    path=ctx.rel_path,
                    snippet=_snippet(text),
                    remediation=(
                        "Strip image metadata (e.g. re-export without text/EXIF chunks) "
                        "and review the embedded text before use."
                    ),
                    extra={
                        "chunk": chunk,
                        "keyword": _snippet(keyword, 40),
                        "matched": matched,
                        "text_length": len(text),
                    },
                )
            )
        return findings

    # -- 3. LSB plane anomaly -----------------------------------------
    def _lsb_anomaly(self, ctx: FileContext, lazy: _LazyImage) -> list[Finding]:
        # pixel-domain LSB statistics are only meaningful for lossless input;
        # JPEG decode noise would false-positive, so skip lossy formats
        # deliberately (conservative: prefer misses over false alarms).
        if ctx.fmt != "png":
            return []
        img = lazy.get()
        rgb = img.convert("RGB")
        w, h = rgb.size
        if w * h < LSB_MIN_PIXELS:
            return []
        raw_px = rgb.tobytes()  # interleaved RGB, avoids deprecated getdata
        channels = (("R", 0), ("G", 1), ("B", 2))
        for name, idx in channels:
            vals = raw_px[idx::3]
            # per-channel planes as "L" images so every statistic below is
            # computed at C speed; the arithmetic is integer-exact and thus
            # bit-identical to the original per-pixel loops
            msb = Image.frombytes("L", (w, h), vals.translate(_MSB_TABLE))
            bits = Image.frombytes("L", (w, h), vals.translate(_LSB_TABLE))

            # smooth MSB? (mean abs neighbour delta, both axes)
            horiz_sum, vert_sum = _neighbour_absdiff_sums(msb, w, h)
            horiz_len = h * (w - 1)
            vert_len = (h - 1) * w
            smooth = (horiz_sum + vert_sum) / max(horiz_len + vert_len, 1)
            if smooth > LSB_SMOOTH_MAX:
                continue

            n = w * h
            mean = bits.histogram()[1] / n
            if abs(mean - 0.5) > LSB_BALANCE_TOL:
                continue

            # aperiodic randomness: centered autocorrelation at small lags
            worst = 0.0
            aperiodic = True
            for lag in (1, 2, 3, 4):
                r_h = _corr_from_equal(bits, lag, 0, w - lag, h)
                r_v = _corr_from_equal(bits, 0, lag, w, h - lag)
                worst = max(worst, abs(r_h), abs(r_v))
                if max(abs(r_h), abs(r_v)) > LSB_AUTOCORR_MAX:
                    aperiodic = False
                    break
            if not aperiodic:
                continue

            return [
                Finding(
                    rule_id="hidden_media.lsb_anomaly",
                    severity=Severity.LOW,
                    confidence=Confidence.LOW,
                    message=(
                        "LSB plane of channel %s is random-looking while the image is "
                        "smooth (steganographic payload suspected)" % name
                    ),
                    path=ctx.rel_path,
                    snippet=_snippet(
                        "channel=%s msb_mean_delta=%.2f lsb_mean=%.3f max_autocorr=%.3f"
                        % (name, smooth, mean, worst)
                    ),
                    remediation=(
                        "Re-encode or regenerate the image from a trusted source; "
                        "low-confidence statistical hint, verify before acting."
                    ),
                    extra={
                        "channel": name,
                        "msb_mean_delta": round(smooth, 3),
                        "lsb_mean": round(mean, 4),
                        "max_autocorr": round(worst, 4),
                    },
                )
            ]
        return []
