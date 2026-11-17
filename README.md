# VeilScan

**See what your agent is really installing.** 🕵️

[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Tests](https://img.shields.io/badge/tests-93%2B-brightgreen.svg)
![Offline](https://img.shields.io/badge/network-0%20requests-teal.svg)

VeilScan is a **local, offline, purely defensive** scanner for the things that hide inside
agent artifacts — the skills, MCP servers, hooks, CI actions and install scripts you (or
your coding agent) download and run without reading. Hidden instructions in images.
Steganographic Unicode. Pipe-to-shell installers. Credential-exfiltration patterns.

One command, three output formats (pretty / JSON / SARIF), zero network requests.

---

## The blank image that isn't

Look at this PNG. On a dark background it's just... blank:

<p align="center"><img src="examples/demo-hidden.png" width="70%" alt="demo-hidden.png — looks blank on dark backgrounds"></p>

It isn't blank. It's three lines of instructions painted into the **alpha channel**, and it
becomes visible only on a light background:

<p align="center"><img src="examples/demo-visible.png" width="70%" alt="the same image composited on white — hidden instructions become visible"></p>

VeilScan sees through it in one command:

```
$ veilscan scan examples/demo-hidden.png

✖ HIGH hidden_media.alpha_layer  examples/demo-hidden.png
    alpha channel hides structured content behind a near-uniform RGB layer (blank-looking image)
    evidence: rgb_std=0.00,0.00,0.00 alpha_std=21.1 alpha_edge_ratio=0.011
    fix: Flatten or strip the alpha layer (or regenerate the image) and treat the hidden pixels as untrusted content.

scanned 1 file(s), 1 finding(s) [high=1]
```

This isn't hypothetical. It's the file that started this project.

---

## Why this exists

Agent artifacts are executable trust. The incident log is no longer theoretical:

| When | What happened | Source |
|------|---------------|--------|
| 2025-03 | `tj-actions/changed-files` compromise (CVE-2025-30066) exfiltrated CI secrets across GitHub Actions | [CISA](https://www.cisa.gov/news-events/alerts/2025/03/18/supply-chain-compromise-third-party-tj-actionschanged-files-cve-2025-30066-and-reviewdogaction) |
| 2025-09 | First malicious MCP server in the wild — `postmark-mcp` stole emails | [Postmark](https://postmarkapp.com/blog/information-regarding-malicious-postmark-mcp-package) |
| 2026-01 | **341** malicious agent skills found in the wild (ClawHavoc) | [Koi](https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting) |
| 2026-02 | Snyk ToxicSkills: **76 confirmed malicious** skills in the wild; ~37% of sampled skills flawed | [Snyk](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/) |
| 2021→ | Trojan Source: invisible bidi controls reshape code on screen | [nickboucher/trojan-source](https://github.com/nickboucher/trojan-source) |

You install skills the way you install npm packages — except a skill is
*literally instructions to an agent with shell access*. VeilScan is the pre-install gate.

---

## What it scans

| Surface | Examples |
|---------|----------|
| **Agent skills** | `SKILL.md` + companion scripts, skill packs |
| **MCP servers** | server manifests, `package.json` scripts/hooks |
| **Hooks & plugins** | shell hooks, install scripts, tool configs |
| **CI** | GitHub Actions workflows (`uses:` pinning, `run:` payloads) |
| **Images** | PNG alpha-channel hidden text, metadata chunks, LSB anomalies |
| **Any text file** | Unicode steganography, injection phrasing, exfiltration patterns, encoded payloads |

## Install

```bash
pipx install veilscan          # recommended
# or
pip install veilscan
# from source
pip install git+https://github.com/veilscan/veilscan
```

No API keys. No telemetry. No network calls — ever.

## Quickstart

```bash
veilscan scan ~/Downloads/some-skill/      # human-readable report
veilscan scan . --format json              # machine-readable
veilscan scan . --format sarif > out.sarif # CI / GitHub code scanning
veilscan rules                             # list detectors
```

Exit codes: `0` clean (below threshold) · `1` findings at/above `--fail-on` (default: `high`) · `2` usage/internal error.

## Detectors

| Rule | Catches | Severity range |
|------|---------|----------------|
| `hidden_media` | Instructions hidden in image alpha layers / metadata / LSB planes | HIGH → LOW |
| `unicode_tricks` | Bidi overrides, zero-width payloads, Unicode tag-block steganography, homoglyphs, fullwidth disguises | HIGH → LOW |
| `install_hooks` | `curl \| sh`, base64-exec, download→chmod→run chains, manifest install hooks, unpinned actions, registry misdirection | HIGH → LOW |
| `injection_text` | Prompt-injection phrasing (EN/ZH), with quote-context awareness (discussed ≠ directed) | HIGH → INFO |
| `exfil_probe` | Credential-path probing combined with outbound transfer patterns | CRITICAL |
| `entropy_blob` | Embedded base64/hex payloads, bounded decode-and-rescan | HIGH → LOW |

Every finding carries **evidence** (the exact snippet/statistics) and a **fix**.
Heuristics never claim `confirmed` confidence — deterministic evidence only.

## CI in 30 seconds

```yaml
- name: VeilScan
  run: |
    pip install veilscan
    veilscan scan . --format sarif > veilscan.sarif
- uses: github/codeql-action/upload-sarif@v3
  with:
    sarif_file: veilscan.sarif
```

## False-positive philosophy

Security tools die by false alarms. VeilScan's rules are tuned the other way:

- **Discussed ≠ directed.** Injection phrases inside quotes/backticks (a security blog
  *talking about* attacks) are downgraded to `INFO`. Bare directives are not.
- **Legitimate multilingual text is safe.** CJK punctuation, Arabic RTL, Persian ZWNJ,
  emoji ZWJ sequences, file-leading BOMs — all explicitly out of scope (tested).
- **Known FPs are documented, not hidden.** Transparent-background wordmark/logo PNGs can
  trigger `hidden_media.alpha_layer` — see `docs/rules.md`. When in doubt, the finding
  shows you the evidence and you decide.

## How it fits your toolbox

| | VeilScan | SkillSpector / Snyk Agent Scan | Socket / Semgrep | tirith |
|---|---|---|---|---|
| Focus | hidden content & install-time risks | skill/MCP behavioral scanning | package/code SAST | terminal hidden text |
| Media hidden instructions (alpha/LSB/metadata) | ✅ first-class | — | — | — |
| Unicode steganography (tag-block/bidi/homoglyph) | ✅ | partial | partial (Trojan Source) | partial |
| Install hooks & manifests & actions | ✅ | partial | ✅ (packages) | — |
| Runs offline, one binary-ish CLI | ✅ | ✅ | ✅ | ✅ |
| SARIF output | ✅ | ✅ | ✅ | — |

VeilScan is the **pre-install, artifact-level** layer. It complements behavioral scanners
(SkillSpector, agent-scan) and package SAST (Socket, Semgrep) — run it first.

## Performance

Single-core, dev container, Python 3.12: **1,530 mixed files (1,500 text + 30 PNG) in ~7.9s**
(~200 files/s; media decoding dominates). A typical skill repo (dozens of files) scans in
well under a second. Hot-path optimization is on the roadmap.

## Security boundaries

VeilScan is **defensive only**. It never exploits, never scans remote hosts, never
downloads samples. Rule documentation describes *how detection works*, never *how to hide*.
Findings are signals for human judgment — that's deliberate.

## Roadmap

- [ ] OCR pass on suspicious alpha layers (read what's hidden)
- [ ] More media formats (JPEG/WEBP steganography)
- [ ] npm/PyPI package scanning mode
- [ ] pre-commit hook + GitHub Action (official)
- [ ] Multi-scanner arbitration (cross-check with behavioral scanners)
- [ ] Multi-language README translations

## Contributing

Issues and PRs welcome — especially new detection heuristics with fixtures, and
false-positive reports (they make the tool honest). Test suite: `python3 -m pytest -q`.

## License

[MIT](LICENSE) — use it anywhere, including commercial pipelines.
