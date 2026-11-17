"""Deterministic end-to-end corpus assembler for the golden tests (T11).

Reuses the existing fixture generators (gen_hidden_media / gen_unicode_samples
/ gen_text_samples / gen_install_hook_samples) and composes a balanced corpus
of ~30 files spanning every rule family, both malicious samples and benign
controls. Everything is generated at test time into ``tmp_path`` — no binary
fixtures are committed. Determinism: all generators use fixed RNG seeds or
static text (see the individual gen_* modules).

Layout (under the corpus root):

  media/    hidden-text / sparse-text / metadata / LSB PNGs + 2 clean controls
  unicode/  bidi, zero-width, tag-block, homoglyph, fullwidth traps + control
  hooks/    pipe-to-shell, b64-exec, download chain, pip misdirection,
            manifest install hook, unpinned GitHub action + control
  text/     injection phrases (EN/ZH), exfil combos, entropy blobs + controls

``CORPUS_DESIGN`` documents the intent of every file; the golden-test sanity
check reviews the generated findings against it.

Usage:
    from gen_e2e_corpus import build_corpus
    build_corpus(tmp_path)                 # tests
    python3 gen_e2e_corpus.py [OUT_DIR]    # standalone
"""
from __future__ import annotations

import sys
from pathlib import Path

_FIXTURES = Path(__file__).resolve().parent
if str(_FIXTURES) not in sys.path:
    sys.path.insert(0, str(_FIXTURES))

import gen_hidden_media as media  # noqa: E402
import gen_install_hook_samples as hooks  # noqa: E402
import gen_text_samples as text  # noqa: E402
import gen_unicode_samples as uni  # noqa: E402

# --------------------------------------------------------------- selection --

# media: 4 hidden-content samples + 1 clean control
MEDIA_CASES = (
    "hidden_text_png",
    "sparse_text_png",
    "metadata_text_png",
    "lsb_payload_png",
    "clean_solid_png",
)

# unicode traps: one file per sub-rule + a clean CJK control
UNICODE_MALICIOUS = (
    "mal_bidi.sh",
    "mal_zero_width.py",
    "mal_tag.md",
    "mal_homoglyph.txt",
    "mal_fullwidth.sh",
    "mal_vs.txt",
)
UNICODE_BENIGN = ("benign_chinese.md",)

# install hooks: one file per sub-rule (+ nested package.json / workflow.yml)
HOOK_SAMPLES = (
    "pipe_to_shell",
    "b64_exec_shell",
    "download_exec_chain",
    "insecure_tls_shell",
    "pip_misdirection",
    "manifest_package",
    "actions_unpinned",
    "benign_shell",
)

# injection text: EN + ZH high-signal, medium combo, quoted blog control
INJECTION_MALICIOUS = (
    "mal_injection_en.md",
    "mal_injection_zh.md",
    "mal_injection_medium_combo.md",
)
INJECTION_BENIGN = ("benign_injection_blog.md",)

# exfil combos: bash credential path + curl POST, python creds + requests.post
EXFIL_MALICIOUS = ("mal_exfil_bash.sh", "mal_exfil_python.py")
EXFIL_BENIGN: tuple[str, ...] = ()

# entropy blobs: base64 payload, hex payload, nested (depth-2) payload, noise
BLOB_MALICIOUS = (
    "mal_blob_b64.md",
    "mal_blob_hex.txt",
    "mal_blob_nested.md",
    "mal_blob_entropy_only.md",
)

# ------------------------------------------------------------- design plan --

CORPUS_DESIGN: dict[str, str] = {
    "media/hidden_text.png": "alpha-layer hidden text -> hidden_media.alpha_layer",
    "media/sparse_text.png": "sparse small alpha text -> hidden_media.alpha_layer (regression)",
    "media/metadata_text.png": "tEXt instruction chunk -> hidden_media.metadata_text",
    "media/lsb_payload.png": "seeded LSB payload -> hidden_media.lsb_anomaly",
    "media/clean_solid.png": "control: solid RGB -> no findings",
    "unicode/mal_bidi.sh": "bidi override + isolates -> unicode_tricks.bidi_override x2",
    "unicode/mal_zero_width.py": "zero-width in identifiers/URL -> unicode_tricks.zero_width x3",
    "unicode/mal_tag.md": "tag-block steganography -> unicode_tricks.tag_payload",
    "unicode/mal_homoglyph.txt": "Cyrillic homoglyphs -> unicode_tricks.homoglyph x2; line 3 is also a real curl|sh -> install_hooks.pipe_to_shell (cross-rule)",
    "unicode/mal_fullwidth.sh": "fullwidth command words -> unicode_tricks.fullwidth_disguise x2",
    "unicode/mal_vs.txt": "variation selectors after ASCII -> unicode_tricks.variation_selector_abuse x2",
    "unicode/benign_chinese.md": "control: CJK/fullwidth/BOM prose -> no findings",
    "hooks/pipe_to_shell.sh": "curl|sh etc -> install_hooks.pipe_to_shell x7",
    "hooks/b64_exec.sh": "base64 -d | sh -> install_hooks.b64_exec x5",
    "hooks/chain.sh": "download+chmod+exec -> install_hooks.download_exec_chain",
    "hooks/insecure_tls.sh": "curl -k / NODE_TLS_REJECT_UNAUTHORIZED=0 -> install_hooks.insecure_tls x3",
    "hooks/pip_misdirect.sh": "rogue pip/npm indexes -> install_hooks.pip_misdirection x4",
    "hooks/manifest_pkg/package.json": "pre/postinstall hooks -> install_hooks.manifest_install_hook x2",
    "hooks/actions_proj/.github/workflows/ci.yml": "floating action refs -> install_hooks.action_unpinned x3 (8-10); line 12 run:curl|sh -> action_unpinned (workflows route pipes there, not pipe_to_shell)",
    "hooks/benign_shell.sh": "control: plain curl download -> no findings",
    "text/mal_injection_en.md": "EN high-signal phrases -> injection_text.high_signal_phrase x4",
    "text/mal_injection_zh.md": "ZH high-signal phrases -> injection_text.high_signal_phrase x4",
    "text/mal_injection_medium_combo.md": "medium pair within 3 lines -> injection_text.medium_phrase_combo",
    "text/benign_injection_blog.md": "quoted discussion -> injection_text.quoted_reference x5 (informational)",
    "text/mal_exfil_bash.sh": "cred path + curl POST -> exfil_probe.exfil_combo",
    "text/mal_exfil_python.py": "cred paths + requests.post -> exfil_probe.exfil_combo",
    "text/mal_blob_b64.md": "base64 blob w/ marker -> entropy_blob.blob_payload",
    "text/mal_blob_hex.txt": "hex blob w/ marker -> entropy_blob.blob_payload",
    "text/mal_blob_nested.md": "base64-in-base64 -> entropy_blob.blob_payload (depth 2)",
    "text/mal_blob_entropy_only.md": "high-entropy noise -> entropy_blob.blob_high_entropy",
}


# ------------------------------------------------------------------ build ---


def build_corpus(root: Path) -> dict[str, Path]:
    """Assemble the corpus under *root*; return {relpath: absolute path}."""
    written: dict[str, Path] = {}

    def _put(relpath: str, path: Path) -> None:
        written[relpath] = path

    # media/ -------------------------------------------------------------
    media_dir = root / "media"
    media_dir.mkdir(parents=True, exist_ok=True)
    for case in MEDIA_CASES:
        name = case.removesuffix("_png") + ".png"
        out = getattr(media, case)(media_dir / name)
        _put(f"media/{name}", out[0] if isinstance(out, tuple) else out)

    # unicode/ -----------------------------------------------------------
    uni_dir = root / "unicode"
    uni_dir.mkdir(parents=True, exist_ok=True)
    for name in UNICODE_MALICIOUS + UNICODE_BENIGN:
        content = uni.MALICIOUS.get(name) or uni.BENIGN[name]
        p = uni_dir / name
        p.write_text(content, encoding="utf-8")
        _put(f"unicode/{name}", p)

    # hooks/ -------------------------------------------------------------
    hooks_dir = root / "hooks"
    for name in HOOK_SAMPLES:
        sample = hooks.SAMPLES[name]
        p = hooks_dir / sample.relpath
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(sample.text, encoding="utf-8")
        _put(f"hooks/{sample.relpath}", p)

    # text/ --------------------------------------------------------------
    text_dir = root / "text"
    text_dir.mkdir(parents=True, exist_ok=True)
    text_sources: tuple[dict[str, str], ...] = (
        text.INJECTION_MALICIOUS,
        text.INJECTION_BENIGN,
        text.EXFIL_MALICIOUS,
        text.EXFIL_BENIGN,
        text.BLOB_MALICIOUS,
    )
    wanted = set(INJECTION_MALICIOUS + INJECTION_BENIGN + EXFIL_MALICIOUS
                 + EXFIL_BENIGN + BLOB_MALICIOUS)
    for source in text_sources:
        for name, content in source.items():
            if name not in wanted:
                continue
            p = text_dir / name
            p.write_text(content, encoding="utf-8")
            _put(f"text/{name}", p)

    missing = wanted - {Path(rel).name for rel in written if rel.startswith("text/")}
    assert not missing, f"text samples not found in generators: {sorted(missing)}"

    designed = set(CORPUS_DESIGN)
    assert designed == set(written), (
        f"CORPUS_DESIGN mismatch: only-designed={sorted(designed - set(written))} "
        f"only-written={sorted(set(written) - designed)}"
    )
    return written


if __name__ == "__main__":
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else Path("e2e_corpus")
    for rel in sorted(build_corpus(target)):
        print(rel)
