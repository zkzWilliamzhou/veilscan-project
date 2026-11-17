# R2 Security / Dual-Use Review — veilscan

- Reviewer: R2 subagent (resume; predecessor killed by gateway fault)
- Date: 2026-11-09
- Scope: `src/` all, `tests/fixtures/` sample hygiene, `README.md`, `docs/rules.md`
- Method: read-only review + reuse of predecessor probes in `.openclaw/tmp/r2/` (ansi/, ansi2/, bomb/, img/, fs/, html/ experiments)
- Status: IN PROGRESS — findings appended as verified

## Findings

### [MAJOR] `src/veilscan/report/pretty.py:29-34` (render) + rule `message` fields — 终端注入（内容+文件名）— CONFIRMED

- **威胁**: `render()` 直接插值 `f.path`、`f.message`、`f.snippet`、`f.remediation`，无控制字符过滤。扫描内容里的 ANSI/OSC 序列与含转义序列的**文件名**原样流入终端。攻击者改终端标题、写剪贴板（OSC 52）、伪装超链接（paste-jacking / 钓鱼链接）。对一个「扫描不可信内容」的安全工具这是输出端信任边界 violation。
- **复现**（前任工件 `veilscan/.openclaw/tmp/r2/pretty.txt`、`pretty2.txt`）：扫描含 `\x1b]0;PWNED-MSG\x07` 的 markdown，pretty 输出的 message 行出现裸 `^[]0;PWNED-MSG^G`；文件名 `doc-\x1b]0;PWNED-FILENAME\x07.md` 的转义序列在 loc 行原样输出。snippet 已被各规则 escape（`\x1b` 字面量），但 message/path 未处理。
- **建议修法**: 在 `pretty.render`（或 model 层，见 #6）对 path/message/snippet/remediation 统一做控制字符转义（`str.isprintable()` / `encode('unicode_escape')` 风格），保留 severity 上色即可。

### [MAJOR] `src/veilscan/report/sarif.py:_finding_result` + `json_out.py` — JSON/SARIF 输出注入面 — CONFIRMED

- **威胁**: `message.text`、`artifactLocation.uri`、`extra` 携带原始 ESC/控制字符（JSON 序列化成 `\u001b` 字节，解析后还原为裸 ESC）。SARIF 消费端（CI 面板、GitHub code scanning、终端查看器、HTML 渲染器）拿到即注入。`uri` 还含 `<>` 等字符（前任 `html/<img src=x onerror=alert>.md` 样本）——SARIF 规范要求 uri 为 URI 编码，未编码的文件名在 web 型 SARIF viewer 是 XSS 面。
- **复现**: 前任工件 `out.sarif`/`out.json`：解析后 `message.text` 含裸 `\u001b]0;PWNED-URL\u0007`，`uri` 为 `doc-\u001b]0;PWNED-FILENAME\u0007.md`（python 验证 `'\u001b' in json.dumps(...)` 的解析结果为 True）。
- **建议修法**: `message.text` 控制字符转义；`uri` 用 `urllib.parse.quote(path, safe='/')` 编码（SARIF 规范一致性）；`extra` 值沿用 `sanitize_snippet`。

### [MAJOR] `src/veilscan/engine.py:scan_paths` — `read_bytes()` 全量读入后才截断 — 资源耗尽 CONFIRMED

- **威胁**: `raw = file_path.read_bytes()` 先整文件进内存，之后才 `raw[:max_bytes]`（2MiB 上限形同虚设）。① 1GiB 稀疏文件（前任 `fs/sparse_only/sparse_1g.txt`）→ 白读 1GiB RAM/IO；② symlink → `/dev/zero` → 无限读 → MemoryError（前任 `devzero2.err` = `veilscan: internal error: `，MemoryError 的 str 为空，吻合）；③ FIFO（前任 `fs2/fifo.pipe`）→ `open()` 无写端时永久阻塞（无超时）。
- **复现**: 见上述工件；代码路径 `engine.py` `scan_paths` 中 `file_path.read_bytes()` 在 `if len(raw) > max_bytes` 之前。
- **建议修法**: 先 `os.lstat` 跳过非普通文件（`stat.S_ISREG`），拒绝/跳过 symlink 或显式 `--follow-symlinks`；读取改为流式 `f.read(max_bytes + 1)`。

### [MAJOR] `src/veilscan/rules/hidden_media.py:246,260` — `zlib.decompress` 无输出上限 — 解压炸弹 CONFIRMED

- **威胁**: zTXt/iTXt 文本块 `zlib.decompress(comp)` 无 `max_length`/解压预算。zlib 压缩比 ~1032:1，2MiB 输入上限内可解出 ~2GiB bytes，再 `.decode('latin-1')` 变 str 再翻倍 → ~4GB，单文件 OOM/卡死。
- **复现**: 本次探针 `.openclaw/tmp/r2/r2b_probe_ztxt.png`（130KB，zTXt 块内 128MiB 零字节）：veilscan 扫描成功但 **child_maxrss=279MB**（1.1s）。按比例 2MiB 输入 → ~2-4GB。前任 `bomb/ztxt_bomb_big.png`（1.5MB）同路径。
- **建议修法**: `zlib.decompressobj().decompress(comp, max_length=预算)`（如 1MiB），超限截断并打 warning；或 `decompress` 前用 chunk 长度 × 保守膨胀系数预判。

### [MINOR] `src/veilscan/rules/hidden_media.py` `_LazyImage` — Pillow 解压炸弹仅靠默认阈值

- **威胁**: `Image.open(BytesIO(raw)).load()` 用 Pillow 默认 `MAX_IMAGE_PIXELS`（89Mpx 告警 / 178Mpx 抛错）。前任 `img/big_120mp.png`（120MP）落在告警区仍可 `load()` → ~480MB RGBA RAM；`huge_200mp.png` 依赖 `DecompressionBombError` 被 engine 的 blanket `except Exception` 吞掉转 warning（可接受但不显式）。多图并发扫描时叠加。
- **复现**: 前任工件 `img/big_120mp.png`、`img/huge_200mp.png`；bomb_out.json 显示扫描完成、异常被吞。
- **建议修法**: 进程内 `Image.MAX_IMAGE_PIXELS` 调低（如 32Mpx，扫描场景足够）；显式 `except Image.DecompressionBombError` 转为 `files_skipped`/warning 语义。

### [MINOR] `src/veilscan/model.py` Finding 契约 — message 未要求清洗（根因）

- **威胁**: 契约只对 `snippet` 要求「control chars escaped」，`message`/`path` 无此约束。各规则把命中原文（攻击者可控）拼进 message（`injection_text` 短语、`exfil_probe` 命中 URL、`install_hooks` action 名），导致 #1/#2 的注入面在规则层无法穷举防堵。
- **建议修法**: 契约补一句「所有字符串字段出站前控制字符转义」，并在 `Finding.__post_init__` 或各 renderer 统一执行（单一 choke point）。

### [NIT] `tests/fixtures/gen_install_hook_samples.py:203` — 真实域名样本卫生

- **威胁**: fixture 用 `https://api.telegram.org/bot1234/sendMessage`（真实 API 域名 + 占位 token）。字符串惰性、不联网，风险极低；但若有人复制样本实测会打到真实服务。`pypi.org`/`registry.npmjs.org` 字符串同理（纯规则匹配目标，惰性）。
- **建议修法**: 换 `api.telegram.example.invalid`；或保留并在注释注明「inert string, token is placeholder」。

### 已核实通过（无发现）

- **零网络零子进程**：`src/` 全部 import 仅 stdlib（re/zlib/base64/math/json/os/sys/argparse/fnmatch/unicodedata/dataclasses/enum/collections/io/typing/pathlib）+ `urllib.parse`（仅 `urlparse` 解析，无 `urlopen`）+ `PIL`。无 `subprocess`/`socket`/`requests`/`os.system`/`eval`/`exec` 调用。SARIF `$schema` URI 是文档常量、运行时不抓取（sarif.py docstring 已声明）。逐文件核实 ✔
- **symlink 目录环**：`os.walk` 默认 `followlinks=False`，前任 `fs/loopdir/self -> .` 实测不进入、不挂起 ✔（仅文件型 symlink 是问题，已计入 #3）。
- **FIFO 挂起已证实**：扫描 `fs2/`（含 `fifo.pipe`）10s 无响应，外层 subprocess timeout 杀掉（本次实测）——计入 #3 的复现证据。
- **双用途（文档侧）**：README:159 明确承诺「Rule documentation describes *how detection works*, never *how to hide*」，实际核查一致：`docs/rules.md` 只写检测原理/证据/修复/FP 边界，无隐藏手法教学；阈值常量披露属于防御工具透明度，可接受。`install_hooks`/`exfil_probe` 的正则均为识别攻击特征（如 `curl|sh`、`b64decode+exec`），不含可用载荷生成接口 ✔
- **fixture 惰性核验**：`gen_*.py` 生成的样本全部为 pattern sample——网络引用 `example.invalid`/`127.0.0.1`（不可解析/本地环回），`curl|sh`、`requests.post` 等行均为带惰性域名的字符串，不可直接 weaponize；`_b64_blob` 明确是 marker + 伪随机 padding，无可执行内容 ✔（唯一小瑕疵见 NIT）。

## 判定

### **PASS-WITH-FIXES**

理由：工具定位为纯防御、零网络零子进程已逐文件证实，无攻击载荷、文档不教隐藏（双用途面干净）。但作为「扫描不可信内容」的安全工具，输出端信任边界有实锤漏洞：

- **发布前必须修（建议 v1.0 gate）**：#1 终端注入、#2 SARIF/JSON 注入（攻击者控制被扫内容 → 控制审查者终端/看板）；#3 `read_bytes` 全量读、#4 zlib 解压炸弹（恶意仓库可 OOM/挂死扫描器）。四项均有精确修法，工作量不大。
- **可随后跟进**：#5 Pillow 阈值收紧、#6 契约层统一清洗、#7 fixture 域名卫生。

未见任何可被 weaponize 的攻击能力，不构成 REJECT。

---

*方法论注记：前任审查员的 `.openclaw/tmp/r2/` 工件（ansi/、ansi2/、bomb/、img/、fs*/、pretty*.txt、out.{json,sarif}、devzero*.err）全部被复用并计入证据；本次新增探针仅 `r2b_probe_ztxt.png`（惰性、无攻击载荷，130KB，同样本目录）。项目文件全程只读。*
