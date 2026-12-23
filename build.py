#!/usr/bin/env python3
import subprocess, sys
cmd=[sys.executable,"-m","PyInstaller","--noconfirm","--onefile","--windowed","--name","puppy-rea","--collect-all","reacore","puppy_rea.py"]
print("Running:"," ".join(cmd)); raise SystemExit(subprocess.call(cmd))
