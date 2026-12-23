"""小狗REA CLI。仅分析自己/授权文件。"""
import argparse, json, sys
from .core import *
def main(argv=None):
    p=argparse.ArgumentParser(prog="puppy-rea",description="小狗REA：静态分析自己/授权文件（不执行、不破解、不脱壳）")
    sub=p.add_subparsers(dest="cmd",required=True)
    a=sub.add_parser("analyze",help="完整分析并可选导出报告"); a.add_argument("file"); a.add_argument("--min-len",type=int,default=4); a.add_argument("--out",default=""); a.add_argument("--format",choices=["json","md"],default="json")
    f=sub.add_parser("fingerprint",help="指纹/格式/熵"); f.add_argument("file")
    s=sub.add_parser("strings",help="提取字符串"); s.add_argument("file"); s.add_argument("--min-len",type=int,default=4); s.add_argument("--filter",choices=["url","ipv4","email","windows_path","unix_path","domain"],default="")
    h=sub.add_parser("hex",help="十六进制查看"); h.add_argument("file"); h.add_argument("--offset",type=int,default=0); h.add_argument("--length",type=int,default=512)
    c=sub.add_parser("compare",help="两文件对比"); c.add_argument("a"); c.add_argument("b")
    sub.add_parser("demo",help="自带演示（分析自身源码片段）")
    args=p.parse_args(argv)
    try:
        if args.cmd=="demo":
            data=b"HELLO https://example.com a@b.com 192.168.1.1 C:\\test\\app.exe /usr/bin/demo "+bytes(range(256))
            print(json.dumps(analyze_bytes(data,"demo.bin"),ensure_ascii=False,indent=2)[:3000]); return 0
        if args.cmd=="analyze":
            r=analyze_file(args.file,args.min_len)
            if args.out: print("报告已导出："+export_report(r,args.out,args.format))
            print(report_to_markdown(r)); return 0
        if args.cmd=="fingerprint":
            data=open(args.file,"rb").read()
            print(json.dumps({"format":detect_format(data),**fingerprint(data)},ensure_ascii=False,indent=2)); return 0
        if args.cmd=="strings":
            data=open(args.file,"rb").read(); strs=extract_strings(data,args.min_len)
            if args.filter:
                for v in extract_indicators(strs)[args.filter]: print(v)
            else:
                for s in strs: print(f"{s['offset']:#x} [{s['encoding']}] {s['text']}")
            return 0
        if args.cmd=="hex":
            print(hexdump(open(args.file,"rb").read(),args.offset,args.length)); return 0
        if args.cmd=="compare":
            print(json.dumps(compare_files(args.a,args.b),ensure_ascii=False,indent=2)); return 0
    except Exception as e:
        print(f"错误：{e}",file=sys.stderr); return 1
    return 0
if __name__=="__main__": raise SystemExit(main())
