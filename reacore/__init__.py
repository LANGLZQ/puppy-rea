"""小狗REA puppy-rea：只分析自己/授权文件。"""
from .core import VERSION, AUTHORIZED_NOTICE, analyze_file, analyze_bytes, compare_files
__version__=VERSION
__all__=["VERSION","__version__","AUTHORIZED_NOTICE","analyze_file","analyze_bytes","compare_files"]
