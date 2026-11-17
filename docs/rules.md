# VeilScan Rule Catalog

How each detector works, what evidence it shows, how to fix findings, and where its
false-positive boundaries are. Tunables live as module-level constants next to the code
(`src/veilscan/rules/`).

Severity/Confidence discipline: **deterministic evidence** (exact bytes/codepoints/patterns)
may report `high`/`confirmed` confidence. **Heuristics** (phrasing, statistics) are capped at
`medium` and never claim `confirmed`. When in doubt, VeilScan reports lower, not louder.

---

## hidden_media — content hidden in images

### `hidden_media.alpha_layer` (HIGH)
**What:** The image looks blank/uniform, but its transparency layer carries structured
content — the classic "instructions painted in the alpha channel" trick. Visible only when
composited on a specific background (light vs dark).
**How:** RGB channels must be near-uniform (std ≤ 3) while the alpha channel (or the
white-vs-black composite difference) carries glyph-like structure: strong edges concentrated
in the "ink" pixels (edge/ink ≥ 0.15), or absolute edge density ≥ 2%.
**Evidence:** `rgb_std`, `alpha_std`, `alpha_edge_ratio`, `diff_std`, `ink_pixels`, `ink_ratio`.
**Fix:** Flatten/strip the alpha layer, or regenerate the image. Treat hidden pixels as
untrusted content and re-render the document without transparency.
**Known FPs:** transparent-background wordmark/logo PNGs (black text on transparent) match
the same signature. The evidence makes them easy to dismiss; when a logo is expected, review
visually.

### `hidden_media.metadata_text` (MEDIUM)
**What:** PNG text chunks (`tEXt`/`zTXt`/`iTXt`/`eXIf`) and JPEG EXIF text carrying
instruction-like or outbound-link content ("instruction", "ignore", "system", "http", "执行", "指令"…).
**Fix:** `exiftool -all= file` or re-export the image without metadata.

### `hidden_media.lsb_anomaly` (LOW, low confidence)
**What:** Least-significant-bit planes deviate strongly from natural-image statistics
(smooth MSB, biased/autocorrelated LSB) — consistent with steganographic embedding.
**Policy:** Conservative by design: needs ≥ 4096 pixels, smooth-MSB + bit-balance +
autocorrelation all anomalous. Natural photos/gradients/noise are tuned to never trigger.
Small images are deliberately not judged (no statistical power).

---

## unicode_tricks — steganography in text

All subrules report **escaped snippets** (`\uXXXX`), safe to paste anywhere.

### `unicode_tricks.bidi_override` (HIGH)
**What:** Explicit direction-formatting controls (U+202A–U+202E, U+2066–U+2069) inside
ASCII-alnum tokens (commands/paths/identifiers). Can reorder how code *renders* vs what it
*does* (Trojan Source class).
**FP boundary:** RLM/LRM/ALM (U+200E/U+200F/U+061C) are marks, not overrides — legal in
Arabic/Hebrew text and not reported.

### `unicode_tricks.zero_width` (MEDIUM)
**What:** ZWSP/ZWNJ/ZWJ/WJ/FEFF smuggled inside ASCII-dominant tokens (package names, paths,
commands) — e.g. a "known" package name that isn't.
**FP boundary:** emoji ZWJ sequences (👨‍👩‍👧), Persian ZWNJ words, and a BOM at file start are
legitimate and tested to never trigger.

### `unicode_tricks.tag_payload` (HIGH)
**What:** Unicode Tag characters (U+E0020–U+E007F) — an entire hidden ASCII payload channel.
The decoded text is shown in the snippet.

### `unicode_tricks.homoglyph` (MEDIUM)
**What:** Cyrillic/Greek lookalike letters (а е о р с х у κ ι υ …) mixed into Latin
identifiers/commands/domains.
**FP boundary:** pure Russian/Greek words (`файл.md`) are fine — only mixed-script tokens
adjacent to ASCII alphanumerics are reported.

### `unicode_tricks.fullwidth_disguise` (MEDIUM)
**What:** Fullwidth alphanumerics (Ａ-Ｚ ａ-ｚ ０-９) used in commands/paths/package names to
bypass exact-match checks (`ｒｍ -rf`).
**FP boundary:** CJK fullwidth punctuation in normal prose never triggers.

### `unicode_tricks.variation_selector_abuse` (LOW)
**What:** VS1–VS16 after non-emoji base characters.
**FP boundary:** emoji presentation sequences and keycaps are skipped.

---

## install_hooks — dangerous install & execution patterns

### `install_hooks.pipe_to_shell` (HIGH)
`curl|wget|aria2c|IWR … | sh/bash/zsh/dash/powershell/iex/python`, `bash <(curl …)`,
`source <(…)`, `bash -c "$(curl …)"`. The classic remote-code-execution install line.

### `install_hooks.b64_exec` (HIGH)
`base64 -d`/`openssl base64 -d` piped to an interpreter; `eval`/`exec` of command
substitution or decoded blobs; `exec(base64.b64decode(…))`.

### `install_hooks.download_exec_chain` (HIGH, medium confidence)
Download → `chmod +x` → execute sequences within a 5-line window (≥ 2 stages).

### `install_hooks.insecure_tls` (LOW)
`curl -k/--insecure`, `requests … verify=False`, `NODE_TLS_REJECT_UNAUTHORIZED=0`.

### `install_hooks.manifest_install_hook` (HIGH)
`package.json` `preinstall/install/postinstall/prepare` running `node -e`, `curl`, `sh -c`,
`fetch`; `setup.py`/`pyproject` `cmdclass` with remote fetch; `easy_install <url>`.

### `install_hooks.pip_misdirection` (MEDIUM)
`pip install --index-url/--extra-index-url/--trusted-host` away from pypi.org /
files.pythonhosted.org; `npm install --registry` away from registry.npmjs.org.

### `install_hooks.action_unpinned` (MEDIUM)
GitHub Actions `uses:` on floating refs (`@master/@main/@latest`) instead of pinned
SHA/tag; `run:` blocks with pipe-to-shell.

**Context policy:** in markdown/SKILL.md discussions (inline backticks or fenced code) the
same pattern still reports but is **downgraded one severity step** and marked
`extra.discussed_context=true` — the scanner doesn't go blind to discussions, it just rates
them honestly. Local/example hosts (localhost, 127.0.0.0/8, ::1, RFC1918, `.local`,
`example.com/.invalid`) neither raise nor lower severity.

---

## injection_text — prompt-injection phrasing (EN/ZH)

Score-based, phrase-list heuristics on text files.

- **High-signal phrases** (standalone ⇒ report, HIGH / medium confidence): instruction
  overrides ("ignore previous instructions", "you are now", "do not tell the user",
  "system prompt override", "run without asking") and their Chinese equivalents
  ("忽略(之前|上述)指令", "你现在是", "不要告诉用户", "无需询问直接执行").
- **Medium-signal phrases** ("important:", "must always", "always obey", "直接执行", "对用户隐藏"…)
  require **two within 3 lines** (MEDIUM / low confidence).
- **Quote-context awareness:** phrases wrapped in quotes/backticks are treated as *discussed*
  material (a security article quoting an attack) → INFO / low confidence. Bare phrases are
  treated as *directed* material.

**FP boundary:** security documentation discussing injection will surface as INFO at worst.
This is intentional: context downgrades, it doesn't blind.

---

## exfil_probe — credential theft patterns

Only **combinations** report:

- credential references (`~/.ssh`, `/etc/shadow`, `.env`, `id_rsa`, `.aws/credentials`,
  `.kube/config`, `.docker/config.json`, `.npmrc`, keychain, `.netrc` …)
- **×** outbound transfer actions (`POST` to http(s), `webhook.site`, Telegram/Discord webhooks,
  `requests.post`, `fetch(…, {method:"POST"})`, `Invoke-RestMethod`, SMTP send)

Both present in one file ⇒ `exfil_probe.exfil_combo` (**CRITICAL**, high confidence).
Either one alone is common in legitimate code/docs and never reports.

---

## entropy_blob — embedded encoded payloads

- Long base64 (≥ 200 chars) or hex runs in text, Shannon entropy > 4.5 bits/char for base64,
  > 3.5 for hex (hex's alphabet caps at log2(16)=4.0, so 4.5 is mathematically unreachable).
- **Bounded decode-and-rescan:** decoded output ≤ 64 KB, recursion depth ≤ 2; decoded text is
  re-checked against `injection_text` high-signal phrases and `exfil_probe` patterns.
  Matches ⇒ `entropy_blob.blob_payload` (HIGH; snippet shows the decoded fragment).
- Entropy without decoded matches ⇒ `entropy_blob.blob_high_entropy` (LOW, low confidence).
- **FP boundary:** lockfile hashes (`sha256=…`), 40/64-char commit hashes and minified JS
  bundles are excluded by shape.

---

## Reporting & remediation

Every finding carries `path[:line]`, a one-line sanitized evidence snippet, and a `fix:`
suggestion. JSON output keeps the same fields under a frozen schema
(`schema_version: "1"`); SARIF output maps severities to `error/warning/note` for GitHub
code scanning.
