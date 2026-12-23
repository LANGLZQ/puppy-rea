#!/usr/bin/env python3
"""入口：无参数开GUI，有参数走CLI。仅分析自己/授权文件。"""
import sys
if __name__=="__main__":
    if len(sys.argv)>1:
        from reacore.cli import main; raise SystemExit(main(sys.argv[1:]))
    from reacore.gui import main; raise SystemExit(main())
