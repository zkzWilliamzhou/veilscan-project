# R1 正确性/边界审查 — veilscan

- 审查人：R1R（续作审查子代理）
- 日期：2026-11-09
- 范围：`src/`、`tests/`（只读）；探针复用 `veilscan/.openclaw/tmp/r1/p1..p9*.py`（前任审查员遗留 + 本次补充 `verify/`）
- 严重度：BLOCKER / MAJOR / MINOR / NIT
- 环境注：本工作区文件系统（FUSE）会把非法字节文件名预清洗为 `%FF` 形式，含非法字节/控制符的文件名类问题无法经真实文件名复现，改在渲染层复现（见 #7）。

## 发现清单

| # | 严重度 | 位置 | 描述 | 复现 | 建议修法 |
|---|--------|------|------|------|----------|
| 1 | BLOCKER | `engine.py:iter_files` / `scan_paths`（`file_path.read_bytes()`） | **扫描在 FIFO（命名管道）上永久挂起**。`os.walk` 会列出 FIFO，`read_bytes()` 无超时地阻塞。恶意软件包放一个 FIFO 即可无限期挂死扫描器/CI（DoS）。 | `.openclaw/tmp/r1/p9_misc.py` P11：`CONFIRMED: scan hangs on a named pipe (read_bytes blocks forever)` | `iter_files` 中 `stat` 过滤非常规文件（`stat.S_ISREG` 才读）；或读取前检查 `os.stat().st_mode`，FIFO/socket/device 计入 `files_skipped`。 |
| 2 | MAJOR | `rules/install_hooks.py:_manifest_findings`（easy_install 分支，约 L487-504） | **缩进 bug：`if m:` 在 for 循环体外**，只看最后一行的匹配结果。easy_install 不在最后一行时整条发现丢失；多条 easy_install 行至多报 1 条且仅当末行命中。静默漏报。 | `.openclaw/tmp/r1/p1_easy_install.py`：`CONFIRMED: easy_install on a non-final line is silently missed`（first_line.sh 漏报，two_lines.sh 只报 L2） | 把 `out.append(...)` 移进 for 循环体（与上方 cmdclass 分支同构）；补非末行/多行测试用例。 |
| 3 | MAJOR | `rules/hidden_media.py:_corr_from_equal`（L183-198，`return s / (pw * ph)`） | **除零**：`pw==0 or ph==0` 时 `s=0` 但仍除以 `pw*ph` → `ZeroDivisionError`。异常被 `engine.scan_paths` 兜底吞进 `errors`，该文件的全部 LSB 检测静默丢失。窄图（w=2..4）的同类 LSB 隐写漏报，而 w≥5 可检出。docstring 自述“reproduces ... divide-by-zero behavior”，属有意保留的缺陷。 | `.openclaw/tmp/r1/p2_lsb_zerodiv.py`：`CONFIRMED _corr_from_equal(pw=0, ph=8) raises ZeroDivisionError`；w=2/4 时 stego 检出 0 且 ZDE 被吞 | 空窗口直接 `return 0.0`（或 `if pw*ph == 0: return 0.0`）；补 w∈{1,2,3,4} 的 LSB 测试。 |
| 4 | MAJOR | `rules/hidden_media.py:_png_chunk_texts`（L246、L260 `zlib.decompress`） | **zTXt/iTXt 解压无上限**：约 2 MiB 的压缩 chunk 可解出 ~2 GiB 文本；构造 40KB→42MB 实测在扫描进程内完成，无 `max_length`/分块上限。配合文件 2MiB 上限，实际可放大到 ~2GiB，内存 DoS。 | `.openclaw/tmp/r1/p3_ztxt_bomb.py`：`compressed 40880 bytes -> expands to 42 MB ... decompression is unbounded` | `zlib.decompressobj().decompress(comp, max_length)`（如 1 MiB）后截断/放弃；或解压前检查 `len(comp)` 与合理膨胀比。 |
| 5 | MAJOR | `engine.py:detect_fmt`（`_looks_text`）+ `rules/hidden_media.py` 像素解码链 | **像素内存无放大限制**：263 KB 的合法 90MP PNG 解码后扫描峰值 RSS **1565 MiB**；RGBA 样本还会进 `_alpha_layer` 的 convert/alpha_composite 链（~4×360MB 临时量）。Pillow 默认 `MAX_IMAGE_PIXELS`(≈89MP) 只挡更大炸弹（如 30000×30000 头部炸弹可被 `DecompressionBombError` 挡住——这点是好的）。小文件→GB 级内存，DoS。 | `.openclaw/tmp/r1/p8_images.py` b 节：`valid 9500x9500 zero image ... peak RSS: 1565 MiB` | 打开图片前用 `Image.open` 的 `img.size` 估算像素/内存并设下限（如 >16MP 记 `files_skipped`/降级为仅元数据检测）；`_alpha_layer` 避免整图 RGBA 拷贝，逐行/降采样处理。 |
| 6 | MAJOR | `engine.py:_looks_text` / `scan_paths` 文本解码 | **常见编码/含 NUL 文本整体漏报**：含 NUL 的文本（如 UTF-16）判为 binary，注入短语、安装钩子等文本规则全部不跑；GBK/GB18030 中文注入短语经 UTF-8 `errors="replace"` 解码成乱码，正则不命中。攻击者用 UTF-16/GBK 存 payload 即全面绕过。 | `.openclaw/tmp/r1/p5_encoding_evasion.py`：`CONFIRMED GAP: utf16_* silent (classified binary); gbk_zh silent (mojibake)`；`.openclaw/tmp/r1/p9_misc.py` P10：`nul_mixed.txt is classified binary -> its phrase is invisible` | `_looks_text` 加 UTF-16/32 BOM 检测并按 BOM 解码；`errors="replace"` 前尝试 `chardet`/按 `mbcs`、`gb18030`、`latin-1` 兜底重解码；至少对 binary 命中的 UTF-16 文件补跑文本规则。 |
| 7 | MAJOR | `engine.py:_rel`（PEP 383 保留原始名字节）→ `report/pretty.py`、`report/json_out.py`（`ensure_ascii=False`） | **输出层不清洗路径**：文件名含非法 UTF-8（surrogate）时，`print()` 到严格编码 stdout（`LANG=C.UTF-8` 等常见环境）抛 `UnicodeEncodeError` → `cli.main` 兜底为 "internal error" 退出 2，**整个扫描结果丢失**；`--format=json` 同样崩，且即使写出也是含孤立代理项的非法 JSON。snippet/message 有 sanitizer（`injection_text.sanitize_snippet`、`hidden_media._snippet`）唯独 `path` 没有。（本环境文件系统预清洗文件名，故在渲染层复现。） | `.openclaw/tmp/r1/verify/p4_render.txt`：`surrogate pretty/json -> UnicodeEncodeError: surrogates not allowed`（构造 `Finding(path="evil_\udcff.txt")` 直接 `report.render` + 严格编码打印） | 统一在 `Finding`/report 层对 `path` 做与 snippet 相同的清洗（控制符转义、非 UTF-8 字节转 `%XX`）；`json_out` 用 `json.dumps(..., ensure_ascii=True)` 或先 sanitize。 |
| 8 | MINOR | `report/pretty.py:render`（`loc`/`message`/`evidence` 直出） | **终端转义注入**：文件名中的 ESC/OSC/响铃等控制字节原样打进终端（`bad\x1b]0;PWNED\x07name.txt` 实测原样输出）。审查者 `veilscan` 扫描恶意包时终端标题被改、可伪造输出。与 #7 同根（path 未清洗），snippet 已正确转义（实测为 `\x1b` 文本）。 | `.openclaw/tmp/r1/p7_terminal_esc.py`：`CONFIRMED: file-derived control bytes reach the terminal unescaped`（`raw ESC in pretty output: True`） | pretty 渲染前对 `f.path` 与 `f.message` 跑控制符转义（复用 `sanitize_snippet` 逻辑）。 |
| 9 | MINOR | `engine.py:scan_paths`（截断逻辑）+ `rules/hidden_media.py` | **`truncated` 标志无人消费**：文件 >2MiB 被截断后 `ctx.truncated=True` 但没有任何规则读它；图片规则拿截断字节当完整图解析，静默得到残缺结果/漏报（在截断前塞 2MiB 垃圾 chunk 即可把 payload 推出窗口），无任何"文件被截断"的提示发现。（前任探针的"垃圾 chunk 绕过"因基线样本本身未触发检测而未复现，但截断无视是代码事实。） | 代码核实：`grep truncated src/` 仅 engine 写入、无人读取；`.openclaw/tmp/r1/p8_images.py` a 节记录了截断后 `[]` | 图片/二进制规则在 `ctx.truncated` 时跳过像素检测并发一条 INFO "file truncated at 2MiB, analysis incomplete"；或加大上限+流式读。 |
| 10 | MINOR | `engine.py:detect_fmt`（`"workflows" in path.parts`） | **fmt 误路由**：判断用的是**绝对路径**的 `parts`，扫描任何含名为 `workflows` 目录的前缀（如 `/home/x/workflows/notes.yml`）都会被标成 `actions`，跑错规则集；反之非 `.yml` 后缀的工作流文件不受影响。 | 代码核实 + `.openclaw/tmp/r1/p9_misc.py` P12 注记：`any absolute scan prefix containing a 'workflows' dir component also trips this` | 只对**相对扫描根**的路径判断 `workflows`，或改为 `.github/workflows` 后缀匹配 + `.yml` 限定。 |
| 11 | MINOR | `cli.py:_cmd_scan`（`--only` 解析） | **`--only` 拼错/未知 rule id 静默全灭并报 clean**：`--only typo.rule` → 0 发现、`no findings ✅`、退出 0。用户以为扫过实际没跑任何规则，假阴性"干净"结论。 | `.openclaw/tmp/r1/p9_misc.py` P13：`unknown --only id silently disables everything and reports clean` | 解析后与 `all_rules()` 的 id 集合比对，未知 id 直接报错退出 2（或至少 stderr 警告 + 非 0 退出）。 |
| 12 | MINOR | `rules/injection_text.py:line_col`（L105-108）vs `rules/unicode_tricks.py`（L431 `splitlines()`） | **行号语义不一致**：`injection_text` 只数 `\n`，`unicode_tricks` 用 `splitlines()`（还按 `\r \v \f \x1c-\x1e \x85 \u2028/\u2029` 分行）。CR-only / 含 `\f`/`\x85` 的文件里，同一物理行在不同规则报告不同 line/col（实测 mixed 文件里注入短语与 curl\|sh 同一物理行却报 L2/L3）。跨规则对齐/跳转定位失准。 | `.openclaw/tmp/r1/p6_lineno_split.py`：`Expect disagreement: injection_text counts only \n; unicode_tricks counts \f too` | 统一换行切分函数（建议 `\n` 为准、`\r\n`/`\r` 归一），全部规则共用。 |
| 13 | NIT | `model.py:Finding.sort_key` / `engine.scan_paths` 排序 | **排序确定性通过**（in-process 与 CLI 两次输出逐字节一致），`sort_key` 含 rule_id 兜底、`os.walk` 的 dirs/files 均显式 sorted，规则列表按 id 排序。无问题，仅记录已验证。 | `.openclaw/tmp/r1/p9_misc.py` P9：`in-process x2 identical: True \| CLI x2 identical: True` | 无需修改。 |

### 排除的误报（前次探针结论修正）

- **p8c "CMYK → UNCAUGHT OSError: cannot write mode CMYK as PNG"**：探针自身造样本时 `img.save(buf, "PNG")`（`p8_images.py:116`）触发的 Pillow 限制，**不是 veilscan 缺陷**。实测真实 CMYK JPEG/TIFF 扫描正常、无错误（`.openclaw/tmp/r1/verify/`）。
- **p4 "坏文件名崩 CLI"**：本环境文件系统会把非法字节文件名预清洗（`evil_\xff.txt` → `evil_%FF.txt`），经文件名无法复现；但其担忧成立——渲染层不清洗路径，在常规 Linux 文件系统 + 严格编码 stdout 下确实崩（见 #7，已在渲染层给出最小复现）。

## 探针结果汇总

| 探针 | 疑点 | 结果 |
|------|------|------|
| p1_easy_install.py | easy_install 非末行漏报 | **CONFIRMED** → #2 |
| p2_lsb_zerodiv.py | LSB 检测除零被吞 | **CONFIRMED** → #3 |
| p3_ztxt_bomb.py | zTXt 解压炸弹 | **CONFIRMED** → #4 |
| p4_badname_crash.py | 坏文件名崩 CLI | 经文件名不复现（FS 预清洗）；渲染层 CONFIRMED → #7 |
| p5_encoding_evasion.py | UTF-16/GBK 绕过 | **CONFIRMED** → #6 |
| p6_lineno_split.py | CR/混合换行行号错位 | **CONFIRMED** → #12 |
| p7_terminal_esc.py | 文件名字节终端注入 | **CONFIRMED** → #8 |
| p8_images.py | 退化图/炸弹/截断 | 部分 CONFIRMED：像素内存 1.5GiB → #5；截断标志无视 → #9；CMYK 为探针误报；其余退化样本（1×1、0×0、截断 PNG、P/LA/I;16/1-bit、0/1 字节）均无崩溃 ✅ |
| p9_misc.py | 杂项 | FIFO 挂死 CONFIRMED → #1；NUL 文本漏报 → #6；--only 假 clean → #11；workflows 误路由 → #10；确定性 PASS → #13 |

## 测试基线

- `tests/` 覆盖各规则常规路径与 golden findings，但缺少上述边界用例（窄图 LSB、非末行 easy_install、FIFO、截断标志、编码变体、CR 换行、坏文件名）。建议每个已确认发现补一条回归测试。

## 判定

**PASS-WITH-FIXES**（条件：#1 必须修；#2–#5 应修）

理由：核心扫描流程整体稳健——大量退化输入（空文件、截断 PNG、各种像素模式、权限错误、异常图头）都能安全跳过并记录 warnings，输出排序确定，规则异常被兜底不外泄；但存在 1 个 BLOCKER（FIFO 挂死，恶意包可直接 DoS 扫描器）和一组静默漏报/资源放大问题（easy_install 漏报、除零吞异常、zTXt 无上限解压、GB 级像素内存、编码绕过、路径渲染崩溃）。以上均有最小复现与明确修法，修复面小、不涉及架构改动。若 #1、#2、#3、#4 在下轮未修复，应改判 REJECT。
