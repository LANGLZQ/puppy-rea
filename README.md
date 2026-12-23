# 小狗REA puppy-rea v1.0.0

> ⚠ **仅分析自己开发或已获明确授权的文件。** 本工具静态只读、不执行目标文件，**不提供破解、脱壳、绕过授权、修改二进制绕过校验**等功能。

自己软件的结构体检工具：文件指纹、格式识别、字符串与指标、PE/ELF 头解析、十六进制、两文件对比、报告导出。纯 Python 标准库 + tkinter，中文 UI，无广告、无 360 式捆绑弹窗、无会员坑。

## 功能
- 指纹：大小、MD5/SHA1/SHA256/CRC32、Shannon 熵与通俗标签（熵高≠恶意）
- 格式识别：PE/ELF/Mach-O/ZIP/PDF/PNG/JPEG/GIF/GZIP/7Z/SQLite/Wasm/DEX 等魔数
- 字符串：ASCII + UTF-16LE 提取，可过滤 URL/IP/邮箱/Windows 与 Unix 路径/域名
- PE 解析：机器类型、入口、镜像基址、节表（含每节熵）、导入 DLL 与函数、导出函数
- ELF 解析：32/64、大小端、类型/机器、节表（含熵）、DT_NEEDED、动态符号导入/导出
- Mach-O 基础头；十六进制查看；两文件对比（共同前缀、差异区间、字符串增减）
- 报告导出 JSON / Markdown；CLI 子命令；GUI 中文分组布局

## 用法
```bash
python puppy_rea.py                 # GUI
python puppy_rea.py analyze 自己的程序.exe --out report.md --format md
python puppy_rea.py fingerprint 自己的程序
python puppy_rea.py strings 自己的程序 --filter url
python puppy_rea.py hex 自己的程序 --length 512
python puppy_rea.py compare 旧版.exe 新版.exe
python puppy_rea.py demo
python -m unittest discover -s tests -v
```

## 不足（诚实）
无反汇编/反编译/CFG/符号执行（那是 Ghidra/IDA/angr 的领域）；Mach-O 只解析基础头；大文件全量读入内存；字符串上限 5000 条。详见 RESEARCH.md。
