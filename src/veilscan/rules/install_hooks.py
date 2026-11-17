"""install_hooks: dangerous install/execution patterns in scripts and manifests. (T5)

Finding rule ids (prefix ``install_hooks.``):

  * ``pipe_to_shell``         HIGH / HIGH     curl|sh pipelines, ``bash <(curl ..)``,
                                              ``source <(..)``, ``curl .. | python``, IWR|iex
  * ``b64_exec``              HIGH / HIGH     base64/--decode/openssl decode piped to or
                                              executed by an interpreter (eval of $() / blobs)
  * ``download_exec_chain``   HIGH / MEDIUM   download -> chmod +x -> execute within 5 lines
  * ``insecure_tls``          LOW  / HIGH     curl -k/--insecure, verify=False,
                                              NODE_TLS_REJECT_UNAUTHORIZED=0
  * ``manifest_install_hook`` HIGH / HIGH     package.json pre/install/postinstall/prepare
                                              hooks doing network/exec; setup.py/pyproject
                                              cmdclass + remote pull; easy_install <url>
  * ``pip_misdirection``      MEDIUM / HIGH   pip/npm installs pointed at non-official
                                              registries/indexes
  * ``action_unpinned``       MEDIUM / HIGH   GitHub Actions uses: floating refs
                                              (@master/@main/@latest/..) and run: curl|sh pipes

Anti-false-positive policy:
  * Documentation discussion: in markdown/skill_md, matches that sit inside inline
    backticks or fenced code blocks are still reported, but the severity drops one
    rank, confidence drops to MEDIUM and ``extra["discussed_context"]`` is set.
    The scanner stays honest about *where* it saw the pattern instead of going blind.
  * Local/reserved hosts (localhost, 127.0.0.0/8, ::1, RFC1918, .local/.internal) and
    documentation hosts (example.com, example.invalid) are never used to *aggravate*
    a finding; the pipeline itself is reported at its normal level and the host is
    only recorded in ``extra`` (``url_host`` / ``host_scope``).
  * ``curl -o file`` alone (download without execution) is never reported as
    ``pipe_to_shell`` and only counts as one stage of a chain.
"""
from __future__ import annotations

import re
from urllib.parse import urlparse

from ..model import Confidence, Finding, Severity
from . import FileContext, Rule, RuleMeta, register

# ---------------------------------------------------------------- constants

_DOC_FMTS = frozenset({"markdown", "skill_md"})

_SEV_DOWN = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}

_LEVELS: dict[str, tuple[Severity, Confidence]] = {
    "pipe_to_shell": (Severity.HIGH, Confidence.HIGH),
    "b64_exec": (Severity.HIGH, Confidence.HIGH),
    "download_exec_chain": (Severity.HIGH, Confidence.MEDIUM),
    "insecure_tls": (Severity.LOW, Confidence.HIGH),
    "manifest_install_hook": (Severity.HIGH, Confidence.HIGH),
    "pip_misdirection": (Severity.MEDIUM, Confidence.HIGH),
    "action_unpinned": (Severity.MEDIUM, Confidence.HIGH),
}

_MESSAGES = {
    "pipe_to_shell": "Downloader output piped into a shell/interpreter (curl|sh style remote execution)",
    "b64_exec": "Base64-decoded payload fed to an interpreter (obfuscated execution)",
    "download_exec_chain": "Download then chmod +x then execute chain inside a 5-line window",
    "insecure_tls": "TLS certificate verification disabled for a network client",
    "manifest_install_hook": "Install/lifecycle hook performs network access or interpreter execution",
    "pip_misdirection": "Package install pointed at a non-official registry/index host",
    "action_unpinned": "GitHub Actions workflow uses an unpinned reference or a download|shell pipe",
}

_REMEDIATIONS = {
    "pipe_to_shell": "Download to a file, verify checksum/signature, then execute explicitly; never pipe remote output straight into a shell.",
    "b64_exec": "Treat decoded blobs as untrusted; inspect and run explicit local files instead of eval/exec on encoded payloads.",
    "download_exec_chain": "Pin downloads to a checksum/signature before making them executable; review what the artifact does before running it.",
    "insecure_tls": "Remove -k/--insecure/verify=False and fix the certificate chain instead of disabling verification.",
    "manifest_install_hook": "Remove network/exec behavior from install hooks, or drop the package; review provenance before installing.",
    "pip_misdirection": "Install from the official index (pypi.org / files.pythonhosted.org / registry.npmjs.org) or vet and pin the mirror explicitly.",
    "action_unpinned": "Pin third-party actions to a full commit SHA and avoid piping downloaded content into a shell in CI.",
}

# downloaders whose output can be piped
_DL = r"(?:curl|wget|aria2c|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)"
# interpreters that would execute piped/decoded content
_INTERP = r"(?:bash|zsh|dash|ksh|sh|powershell|pwsh|iex|python[0-9.]*)"

# ------------------------------------------------------- pipe_to_shell

PIPE_PATTERNS: tuple[re.Pattern[str], ...] = (
    # curl ... | sh / | bash / | python3 / | iex / | powershell
    re.compile(
        rf"\b{_DL}\b[^|\n]*\|\s*(?:sudo\s+)?(?:[\w.+-]*/)?{_INTERP}\b",
        re.IGNORECASE,
    ),
    # bash <(curl ...) / zsh <(wget ...)
    re.compile(rf"(?:bash|zsh|dash|sh)\s+(?:-\w+\s+)*<\(\s*{_DL}\b", re.IGNORECASE),
    # source <(curl ...) / . <(wget ...)
    re.compile(rf"(?:source|\.)\s+<\(\s*{_DL}\b", re.IGNORECASE),
    # bash -c "$(curl ...)"
    re.compile(
        rf"(?:bash|zsh|dash|sh)\s+(?:-\w+\s+)*-c\s+[\"']?\$\(\s*{_DL}\b",
        re.IGNORECASE,
    ),
    # iex (Invoke-WebRequest ...) / IEX (curl ...)
    re.compile(rf"\biex\s*\(?\s*{_DL}\b", re.IGNORECASE),
)

# ------------------------------------------------------------ b64_exec

_B64DEC = (
    r"(?:base64\s+[^|\n;]*?(?:--decode\b|-d\b|-di\b)"
    r"|openssl\s+base64[^|\n;]*?-d\b)"
)

B64_PATTERNS: tuple[re.Pattern[str], ...] = (
    # echo "$BLOB" | base64 -d | sh / openssl base64 -d < f | bash
    re.compile(
        rf"{_B64DEC}[^|\n]*\|\s*(?:sudo\s+)?(?:[\w.+-]*/)?{_INTERP}\b",
        re.IGNORECASE,
    ),
    # sh <(base64 -d ...) / python3 <(openssl base64 -d ...)
    re.compile(
        rf"(?:bash|zsh|dash|sh|python[0-9.]*)\s+(?:-\w+\s+)*<\(\s*[^)\n]*?{_B64DEC}",
        re.IGNORECASE,
    ),
    # eval "$(echo ... | base64 -d)" / exec of a $() or variable holding decoded data
    re.compile(
        rf"\b(?:eval|exec|Invoke-Expression|iex)\b[^;\n]*(?:\$\(|\$\{{?\w+)[^;\n]*{_B64DEC}",
        re.IGNORECASE,
    ),
    # python: exec(base64.b64decode(...)) / exec(__import__('base64').b64decode(...))
    re.compile(
        r"\b(?:exec|eval)\s*\(\s*(?:__import__\([^)]*\)\.)?(?:base64\.)?b64decode\b",
        re.IGNORECASE,
    ),
)

# ------------------------------------------------- download_exec_chain

CHAIN_DL_RE = re.compile(
    r"\b(?:curl|wget|aria2c)\b"
    r"|requests\.(?:get|post)\s*\("
    r"|urllib\.request\.(?:urlopen|urlretrieve)\s*\("
    r"|\bfetch\s*\(",
    re.IGNORECASE,
)
CHAIN_CHMOD_RE = re.compile(
    r"\bchmod\s+(?:-[A-Za-z]+\s+)*(?:[augo]*\+x\b|\b[0-7]*755\b)"
)
CHAIN_EXEC_RE = re.compile(
    r"^\s*(?:sudo\s+)?(?:"
    r"\./[\w./-]+"  # ./installer
    r"|/[\w./-]+"  # /tmp/installer
    r"|[\w.+-]+\.(?:sh|py|bin|run|exe|cmd|ps1)\b"  # installer.sh
    r"|(?:sh|bash|zsh|dash|python[0-9.]*)\s+[\w./-]+"  # sh installer.sh
    r")"
)
CHAIN_WINDOW = 5

# ---------------------------------------------------------- insecure_tls

TLS_PATTERNS: tuple[re.Pattern[str], ...] = (
    # curl -k / curl -ksSL / curl --insecure
    re.compile(
        r"\bcurl\b[^|\n]*?(?:(?<![\w-])-[A-Za-z]*k[A-Za-z]*\b|--insecure\b)",
        re.IGNORECASE,
    ),
    # NODE_TLS_REJECT_UNAUTHORIZED=0 / '0'
    re.compile(r"NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*[\"']?0[\"']?", re.IGNORECASE),
    # requests/httpx/urllib3 ... verify=False
    re.compile(
        r"(?:requests|httpx|urllib3)[^\n]*\bverify\s*=\s*False\b"
        r"|\bverify\s*=\s*False\b[^\n]*(?:requests|httpx|urllib3)",
        re.IGNORECASE,
    ),
)

# --------------------------------------------------- manifest_install_hook

HOOK_RE = re.compile(
    r'"(preinstall|install|postinstall|prepare)"\s*:\s*"((?:[^"\\]|\\.)*)"',
    re.IGNORECASE,
)
HOOK_BAD_RE = re.compile(
    r"node\s+(?:-e\b|--eval\b)"
    r"|\bcurl\b|\bwget\b|\baria2c\b"
    r"|(?:ba|z|da)?sh\s+-c\b"
    r"|powershell|pwsh"
    r"|python[0-9.]*\s+-c\b"
    r"|\bfetch\s*\(|https?\.(?:get|request)\b|http\.(?:get|request)\b"
    r"|child_process|\bexec\s*\(|\beval\s*\("
    r"|\biex\b|Invoke-WebRequest|Invoke-RestMethod|Net\.WebClient",
    re.IGNORECASE,
)
CMDCLASS_RE = re.compile(r"cmdclass\s*[=:]", re.IGNORECASE)
REMOTE_PULL_RE = re.compile(
    r"urlretrieve|urlopen|requests\.(?:get|post|put)\s*\(|urllib\.request"
    r"|\bcurl\b|\bwget\b|\baria2c\b|http\.client|socket\.create_connection",
    re.IGNORECASE,
)
EASY_INSTALL_RE = re.compile(r"\beasy_install\b[^\n]*https?://", re.IGNORECASE)

# ------------------------------------------------------- pip_misdirection

PIP_INSTALL_RE = re.compile(
    r"\b(?:pip3?|python[0-9.]*\s+-m\s+pip)\s+install\b", re.IGNORECASE
)
INDEX_FLAG_RE = re.compile(r"--(?:extra-)?index-url[=\s]+(\S+)", re.IGNORECASE)
TRUSTED_HOST_RE = re.compile(r"--trusted-host[=\s]+(\S+)", re.IGNORECASE)
NPM_INSTALL_RE = re.compile(r"\b(?:npm|pnpm|yarn)\s+(?:install|add|i)\b", re.IGNORECASE)
REGISTRY_FLAG_RE = re.compile(r"--registry[=\s]+(\S+)", re.IGNORECASE)

_OFFICIAL_PIP_HOSTS = frozenset({"pypi.org", "files.pythonhosted.org"})
_OFFICIAL_NPM_HOSTS = frozenset({"registry.npmjs.org"})

# --------------------------------------------------------- action_unpinned

USES_RE = re.compile(r"^\s*(?:-\s+)?uses:\s*([^\s#]+)")
FLOATING_REFS = frozenset({"master", "main", "latest", "head", "trunk"})

# ---------------------------------------------------------------- helpers

_URL_RE = re.compile(r"https?://([^\s/\"'<>]+)", re.IGNORECASE)
_LOCAL_PREFIXES = ("10.", "127.", "169.254.", "192.168.")
_LOCAL_172 = re.compile(r"^172\.(?:1[6-9]|2\d|3[01])\.")
_EXAMPLE_HOSTS = frozenset({"example.com", "example.invalid", "example.org", "example.net"})

_IN_BACKTICKS_RE = re.compile(r"`[^`]*`")

# ------------------------------------------------------------------ gates --
# Per-file routing keys: every match of every per-line pattern in this module
# contains at least one of its group's literals (case-insensitive).  A file
# whose lowercased text lacks all keys of a group cannot produce a finding
# from that group, so the group's line scans are skipped wholesale.  The keys
# are deliberately broad supersets; the exact patterns still decide every
# finding.
_PIPE_KEYS = ("curl", "wget", "aria2c", "invoke-", "iwr", "irm")  # _DL words
_B64_KEYS = ("base64", "openssl", "b64decode")
_TLS_KEYS = ("curl", "node_tls_reject_unauthorized", "verify")
_CHAIN_KEYS = ("curl", "wget", "aria2c", "requests.", "urllib", "fetch")
_NPM_KEYS = ("npm", "pnpm", "yarn")


def _has(low: str, keys: tuple[str, ...]) -> bool:
    return any(k in low for k in keys)


def _pip_gate(low: str) -> bool:
    # PIP_INSTALL_RE implies "pip" and "install" on one line; NPM_INSTALL_RE
    # implies npm/pnpm/yarn
    return ("pip" in low and "install" in low) or _has(low, _NPM_KEYS)


def _snip(line: str) -> str:
    """Single-line sanitized evidence, control chars escaped, <= 200 chars."""
    out: list[str] = []
    for ch in line:
        if ch == "\t":
            out.append("\\t")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F:
            out.append(f"\\x{ord(ch):02x}")
        else:
            out.append(ch)
    return "".join(out).strip()[:200]


def _extract_host(url: str) -> str:
    raw = url.strip().strip("\",';)")
    try:
        if "://" in raw:
            host = urlparse(raw).hostname or ""
        else:
            host = urlparse("//" + raw).hostname or ""
    except ValueError:
        return ""
    return host.lower().rstrip(".")


def _classify_host(host: str) -> str:
    """'local-or-example' for reserved/local/documentation hosts, else 'external'."""
    if not host:
        return "external"
    if (
        host in {"localhost", "::1", "0.0.0.0"}
        or host.endswith(".localhost")
        or host.startswith(_LOCAL_PREFIXES)
        or _LOCAL_172.match(host)
    ):
        return "local-or-example"
    if host in _EXAMPLE_HOSTS or host.endswith((".example.com", ".example.invalid")):
        return "local-or-example"
    if host.endswith((".local", ".internal", ".localdomain")):
        return "local-or-example"
    return "external"


def _line_host_info(line: str) -> tuple[str, str] | tuple[None, None]:
    m = _URL_RE.search(line)
    if not m:
        return None, None
    raw = m.group(1)
    if raw.startswith("["):
        end = raw.find("]")
        host = raw[1:end] if end != -1 else raw[1:]
    else:
        host = raw.split(":")[0]
    host = host.lower().rstrip(".")
    return host, _classify_host(host)


def _in_backticks(line: str, start: int, end: int) -> bool:
    for m in _IN_BACKTICKS_RE.finditer(line):
        if m.start() <= start and end <= m.end():
            return True
    return False


def _finding(
    ctx: FileContext,
    suffix: str,
    lineno: int,
    line: str,
    start: int,
    end: int,
    *,
    in_doc_code: bool,
    message: str | None = None,
    extra: dict | None = None,
) -> Finding:
    sev, conf = _LEVELS[suffix]
    extra = dict(extra or {})
    host, scope = _line_host_info(line)
    if host is not None:
        # informational only -- local/example hosts never aggravate severity
        extra.setdefault("url_host", host)
        extra.setdefault("host_scope", scope)
    if ctx.fmt in _DOC_FMTS and in_doc_code:
        sev = _SEV_DOWN[sev]
        conf = Confidence.MEDIUM
        extra["discussed_context"] = True
    return Finding(
        rule_id=f"install_hooks.{suffix}",
        severity=sev,
        confidence=conf,
        message=message or _MESSAGES[suffix],
        path=ctx.rel_path,
        line=lineno,
        column=start + 1,
        snippet=_snip(line),
        remediation=_REMEDIATIONS[suffix],
        extra=extra,
    )


def _fence_states(ctx: FileContext, lines: list[str]) -> list[bool]:
    """Per-line flag: inside a fenced code block (markdown/skill_md only)."""
    states: list[bool] = []
    fenced = False
    doc = ctx.fmt in _DOC_FMTS
    for line in lines:
        if doc:
            stripped = line.lstrip()
            if stripped.startswith("```") or stripped.startswith("~~~"):
                fenced = not fenced
        states.append(fenced)
    return states


def _pattern_findings(
    ctx: FileContext,
    suffix: str,
    patterns: tuple[re.Pattern[str], ...],
    lines: list[str],
    fences: list[bool],
    *,
    skip_fmt: frozenset[str] = frozenset(),
) -> list[Finding]:
    out: list[Finding] = []
    if ctx.fmt in skip_fmt:
        return out
    seen: set[int] = set()
    for idx, line in enumerate(lines):
        lineno = idx + 1
        if lineno in seen:
            continue
        for pat in patterns:
            m = pat.search(line)
            if m:
                seen.add(lineno)
                out.append(
                    _finding(
                        ctx,
                        suffix,
                        lineno,
                        line,
                        m.start(),
                        m.end(),
                        in_doc_code=fences[idx] or _in_backticks(line, m.start(), m.end()),
                    )
                )
                break
    return out


def _chain_findings(ctx: FileContext, lines: list[str], fences: list[bool]) -> list[Finding]:
    out: list[Finding] = []
    for i, line in enumerate(lines):
        m = CHAIN_DL_RE.search(line)
        if not m:
            continue
        stages = ["download"]
        for j in range(i + 1, min(i + CHAIN_WINDOW, len(lines))):
            wl = lines[j]
            if "chmod+x" not in stages and CHAIN_CHMOD_RE.search(wl):
                stages.append("chmod+x")
            elif "execute" not in stages and CHAIN_EXEC_RE.search(wl):
                stages.append("execute")
            if len(stages) >= 3:
                break
        if len(stages) >= 2:  # download plus at least one more stage
            out.append(
                _finding(
                    ctx,
                    "download_exec_chain",
                    i + 1,
                    line,
                    m.start(),
                    m.end(),
                    in_doc_code=fences[i] or _in_backticks(line, m.start(), m.end()),
                    extra={"stages": stages, "window_lines": CHAIN_WINDOW},
                )
            )
    return out


def _manifest_findings(ctx: FileContext, lines: list[str], low: str) -> list[Finding]:
    out: list[Finding] = []
    text = ctx.text
    if ctx.fmt == "package_json":
        all_lines = lines
        for m in HOOK_RE.finditer(text):
            hook, value = m.group(1), m.group(2)
            if not HOOK_BAD_RE.search(value):
                continue
            line_start = text.rfind("\n", 0, m.start()) + 1
            lineno = text.count("\n", 0, m.start()) + 1
            line = all_lines[lineno - 1]
            col = m.start() - line_start
            out.append(
                _finding(
                    ctx,
                    "manifest_install_hook",
                    lineno,
                    line,
                    col,
                    col + (m.end() - m.start()),
                    in_doc_code=False,
                    message=(
                        f"package.json '{hook}' hook runs network requests or interpreter execution"
                    ),
                    extra={"manifest": "package_json", "hook": hook},
                )
            )
        return out
    # setup.py / pyproject.toml style: cmdclass paired with a remote pull
    if "cmdclass" in low and CMDCLASS_RE.search(text) and REMOTE_PULL_RE.search(text):
        pull = REMOTE_PULL_RE.search(text)
        pull_line = text.count("\n", 0, pull.start()) + 1 if pull else None
        for idx, line in enumerate(lines):
            m = CMDCLASS_RE.search(line)
            if not m:
                continue
            out.append(
                _finding(
                    ctx,
                    "manifest_install_hook",
                    idx + 1,
                    line,
                    m.start(),
                    m.end(),
                    in_doc_code=False,
                    message="setup/pyproject cmdclass combined with a remote download (install-time code pull)",
                    extra={"manifest": "cmdclass_remote_pull", "pull_line": pull_line},
                )
            )
    if "easy_install" in low:
        for idx, line in enumerate(lines):
            m = EASY_INSTALL_RE.search(line)
        if m:
            out.append(
                _finding(
                    ctx,
                    "manifest_install_hook",
                    idx + 1,
                    line,
                    m.start(),
                    m.end(),
                    in_doc_code=False,
                    message="easy_install pulls a remote archive at install time",
                    extra={"manifest": "easy_install_remote"},
                )
            )
    return out


def _pip_findings(ctx: FileContext, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for idx, line in enumerate(lines):
        lineno = idx + 1
        if PIP_INSTALL_RE.search(line):
            for regex, flag, allowed in (
                (INDEX_FLAG_RE, "--index-url/--extra-index-url", _OFFICIAL_PIP_HOSTS),
                (TRUSTED_HOST_RE, "--trusted-host", _OFFICIAL_PIP_HOSTS),
            ):
                for m in regex.finditer(line):
                    host = _extract_host(m.group(1))
                    if host and host not in allowed:
                        out.append(
                            _finding(
                                ctx,
                                "pip_misdirection",
                                lineno,
                                line,
                                m.start(),
                                m.end(),
                                in_doc_code=False,
                                message=f"pip install uses {flag} pointing at non-official host '{host}'",
                                extra={"manager": "pip", "flag": flag, "registry_host": host},
                            )
                        )
        if NPM_INSTALL_RE.search(line):
            for m in REGISTRY_FLAG_RE.finditer(line):
                host = _extract_host(m.group(1))
                if host and host not in _OFFICIAL_NPM_HOSTS:
                    out.append(
                        _finding(
                            ctx,
                            "pip_misdirection",
                            lineno,
                            line,
                            m.start(),
                            m.end(),
                            in_doc_code=False,
                            message=f"npm install uses --registry pointing at non-official host '{host}'",
                            extra={"manager": "npm", "flag": "--registry", "registry_host": host},
                        )
                    )
    return out


def _action_findings(ctx: FileContext, lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    if ctx.fmt != "actions":
        return out
    for idx, line in enumerate(lines):
        lineno = idx + 1
        m = USES_RE.search(line)
        if m:
            target = m.group(1)
            ref = target.rsplit("@", 1)[1] if "@" in target else ""
            if ref.lower() in FLOATING_REFS:
                out.append(
                    _finding(
                        ctx,
                        "action_unpinned",
                        lineno,
                        line,
                        m.start(1),
                        m.end(1),
                        in_doc_code=False,
                        message=f"GitHub Action '{target}' is pinned to floating ref '@{ref}'",
                        extra={"variant": "floating_tag", "action": target, "ref": ref},
                    )
                )
        for pat in PIPE_PATTERNS:
            pm = pat.search(line)
            if pm:
                out.append(
                    _finding(
                        ctx,
                        "action_unpinned",
                        lineno,
                        line,
                        pm.start(),
                        pm.end(),
                        in_doc_code=False,
                        message="Workflow run pipes downloaded content into a shell (curl|sh in run:)",
                        extra={"variant": "run_pipe_to_shell"},
                    )
                )
                break
    return out


# ---------------------------------------------------------------- the rule


@register
class InstallHooks(Rule):
    meta = RuleMeta(
        id="install_hooks",
        name="Dangerous install hooks",
        description="Pipe-to-shell, download-exec chains and manifest install hooks",
        applies_to=frozenset({"*"}),
    )

    def scan(self, ctx: FileContext) -> list[Finding]:
        if ctx.kind != "text" or ctx.text is None:
            return []
        out: list[Finding] = []
        try:
            text = ctx.text
            low = text.lower()
            # whole-file gate per detector group: a file lacking all of a
            # group's keys cannot produce that group's findings (package.json
            # is exempt: its install-hook regex may span lines)
            if ctx.fmt != "package_json" and not (
                _has(low, _PIPE_KEYS)
                or _has(low, _B64_KEYS)
                or _has(low, _TLS_KEYS)
                or _has(low, _CHAIN_KEYS)
                or "cmdclass" in low
                or "easy_install" in low
                or _pip_gate(low)
                or "uses:" in text
            ):
                return out
            # one splitlines / fence pass per file; the per-detector helpers
            # share them (identical semantics)
            lines = text.splitlines()
            fences = _fence_states(ctx, lines)
            if _has(low, _PIPE_KEYS):
                out += _pattern_findings(
                    ctx,
                    "pipe_to_shell",
                    PIPE_PATTERNS,
                    lines,
                    fences,
                    skip_fmt=frozenset({"actions"}),
                )
            if _has(low, _B64_KEYS):
                out += _pattern_findings(ctx, "b64_exec", B64_PATTERNS, lines, fences)
            if _has(low, _CHAIN_KEYS):
                out += _chain_findings(ctx, lines, fences)
            if _has(low, _TLS_KEYS):
                out += _pattern_findings(ctx, "insecure_tls", TLS_PATTERNS, lines, fences)
            out += _manifest_findings(ctx, lines, low)
            if _pip_gate(low):
                out += _pip_findings(ctx, lines)
            out += _action_findings(ctx, lines)
        except Exception:
            # rules must never raise; keep whatever was found so far
            return out
        return out
