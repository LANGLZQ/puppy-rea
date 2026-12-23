# RESEARCH — puppy-rea 同类调研

> 仅分析自己开发或已获明确授权的文件。本项目不执行目标文件，不做破解/脱壳/绕过授权。
> 调研方式：browser.search 广搜（2026-12-23），以下列举实际搜到的竞品、抽取优点、做了什么、没做什么及原因。全部自研实现，未复制任何竞品代码；竞品名称仅作署名致谢式引用。

## 搜了谁、抽什么优点、做了什么

| 竞品 | 抽取的优点 | 本项目做了什么 |
|---|---|---|
| Ghidra（NSA，Apache-2.0） | 免费全功能 GUI、广架构、自动分析流水线、脚本化/headless | 借鉴“加载→识别→结构→报告”流水线与 headless CLI 思路，做轻量静态版 |
| radare2 / rizin（LGPL-3.0） | CLI 优先、可脚本管道、rabin2/rz-bin 快速看头/节/导入 | CLI 子命令 fingerprint/strings/hex/analyze/compare，可管道使用 |
| Cutter（GPL-3.0，rizin 的 Qt GUI） | GUI 把节表/字符串/十六进制分组呈现 | tkinter 中文分组布局：文件区+报告区+功能说明 |
| Binary Ninja（商业） | 现代 API、IL 分层视图、自动化友好 | 核心库 API（analyze_bytes/parse_pe/parse_elf）与 GUI/CLI 分离 |
| IDA / Hex-Rays（商业） | 成熟反编译、导入导出/交叉引用、数据库 | 只做导入/导出表基础解析，不做反编译（见下） |
| Hopper（商业，macOS 向） | Mach-O 专长、伪代码视图、买断制 | Mach-O 魔数识别+基础头解析；无会员/买断坑 |
| angr（BSD，Python 库） | Python 可编程分析、加载器 CLE 统一格式 | 纯 Python 标准库、统一 analyze 入口分发 PE/ELF/Mach-O |
| LIEF / Capstone（搜索中提及） | 跨格式解析抽象、反汇编引擎 | 自研 PE/ELF 解析抽象；不引入第三方依赖 |
| GitHub: owlsecx/OBinwalk | 魔数签名、熵、PE/ELF/Mach-O、IOC、授权声明、标准库 | 魔数表+熵+IOC 提取+界面/README 明示授权边界 |
| GitHub: artifact-inspector | 单文件零依赖 triage、熵分节、ASCII/UTF-16 字符串、IOC 正则、静态不执行 | 分节熵、双编码字符串、URL/IP/邮箱/路径过滤、静态不执行 |
| GitHub: PE-ELF_File_Analyzer_GUI | GUI 集成结构/字符串/十六进制/熵 | GUI 一站式：分析/十六进制/对比/导出 |
| GitHub: LIME1Star/Malhound | 指标≠结论、报告说明查了什么、每节熵 | 熵标签注明“不等于恶意”、报告含结构与指标 |
| GitHub: Ethos6/spectraprobe | 识别+哈希+检查统一 CLI、diff、本地无遥测 | compare 两文件 diff 摘要、无遥测无联网 |

## 没做什么、为什么

- **反汇编/反编译/CFG/符号执行**：Ghidra/IDA/Binary Ninja/angr 的核心，但需 Capstone 等引擎与巨大工程量，纯标准库 v1.0 做不好不如不做；定位是“自己软件的结构体检”，不是替代专业逆向平台。
- **破解/脱壳/绕过授权/改二进制过校验**：明确不做，违反授权边界。界面与 README 明示。
- **动态调试/运行目标**：安全与定位原因，静态只读。
- **YARA/恶意判定/威胁评分**：易误报；熵与指标只作提示，不下恶意结论。
- **Mach-O 深解析（load commands 逐项）**：v1.0 只做头字段，后续可加。
- **ARM 等架构指令级分析**：同反汇编原因。

## 合规
自研代码；竞品仅名称引用致谢，未复制代码/签名库。无广告、无 360 式捆绑弹窗、无会员坑。
