import os, struct, sys, tempfile, unittest
sys.path.insert(0, os.path.join(os.path.dirname(__file__),".."))
from reacore.core import *

def make_pe():
    # 最小PE32+：.text节 + 导入KERNEL32.dll!ExitProcess + 导出MyFunc
    data=bytearray(0x600)
    data[0:2]=b"MZ"; struct.pack_into("<I",data,0x3c,0x80)
    data[0x80:0x84]=b"PE\x00\x00"
    struct.pack_into("<HHIIIHH",data,0x84,0x8664,1,0,0,0,240,0x2022)
    opt=0x98; struct.pack_into("<H",data,opt,0x20b)
    struct.pack_into("<I",data,opt+16,0x1000); struct.pack_into("<Q",data,opt+24,0x140000000)
    dd=opt+112
    struct.pack_into("<II",data,dd,0x1100,40)      # export dir RVA
    struct.pack_into("<II",data,dd+8,0x1200,40)    # import dir RVA
    sec=opt+240; data[sec:sec+8]=b".text\x00\x00\x00"
    struct.pack_into("<IIII",data,sec+8,0x1000,0x1000,0x400,0x200)
    # raw base 0x200 对应 RVA 0x1000
    def off(rva): return 0x200+(rva-0x1000)
    # export directory at RVA 0x1100
    struct.pack_into("<IIHHIIIIII",data,off(0x1100),0,0,0,0,0x1150,1,1,1,0x1140,0x1148)
    struct.pack_into("<I",data,off(0x1140),0x1160)
    data[off(0x1150):off(0x1150)+9]=b"mydll.dll"
    data[off(0x1160):off(0x1160)+7]=b"MyFunc\x00"
    # import descriptor at 0x1200: OFT=0x1240 Name=0x1280 FT=0x1260
    struct.pack_into("<IIIII",data,off(0x1200),0x1240,0,0,0x1280,0x1260)
    struct.pack_into("<Q",data,off(0x1240),0x12a0); struct.pack_into("<Q",data,off(0x1260),0x12a0)
    data[off(0x1280):off(0x1280)+13]=b"KERNEL32.dll\x00"
    struct.pack_into("<H",data,off(0x12a0),0); data[off(0x12a0)+2:off(0x12a0)+14]=b"ExitProcess\x00"
    return bytes(data)

def make_elf():
    # 最小ELF64 LE，含 .dynstr/.dynsym/.dynamic/.shstrtab
    shstr=b"\x00.dynstr\x00.dynsym\x00.dynamic\x00.shstrtab\x00"
    dynstr=b"\x00printf\x00myfunc\x00libc.so.6\x00"
    # offsets
    eh=64; dynstr_off=eh; dynsym_off=dynstr_off+len(dynstr)
    dynsym=struct.pack("<IBBHQQ",0,0,0,0,0,0)+struct.pack("<IBBHQQ",1,0x12,0,0,0,0)+struct.pack("<IBBHQQ",8,0x12,0,1,0x1000,0)
    dynamic_off=dynsym_off+len(dynsym)
    dynamic=struct.pack("<qQ",1,15)+struct.pack("<qQ",0,0)
    shstr_off=dynamic_off+len(dynamic)
    shoff=shstr_off+len(shstr)
    data=bytearray(shoff+5*64)
    data[0:4]=b"\x7fELF"; data[4]=2; data[5]=1; data[6]=1
    struct.pack_into("<HHI",data,16,3,62,1)
    struct.pack_into("<QQQ",data,24,0x1000,0,shoff)
    struct.pack_into("<HHHHHH",data,52,64,0,0,64,5,4)
    data[dynstr_off:dynstr_off+len(dynstr)]=dynstr
    data[dynsym_off:dynsym_off+len(dynsym)]=dynsym
    data[dynamic_off:dynamic_off+len(dynamic)]=dynamic
    data[shstr_off:shstr_off+len(shstr)]=shstr
    secs=[(0,0,0,0,0),(1,3,0,dynstr_off,len(dynstr)),(9,11,0,dynsym_off,len(dynsym)),(17,6,0,dynamic_off,len(dynamic)),(26,3,0,shstr_off,len(shstr))]
    for i,(name,typ,flags,off,size) in enumerate(secs):
        struct.pack_into("<IIQQQQIIQQ",data,shoff+i*64,name,typ,flags,0,off,size,0,0,1,24 if typ==11 else 0)
    return bytes(data)

class TestREA(unittest.TestCase):
    def test_entropy(self):
        self.assertEqual(shannon_entropy(b""),0); self.assertAlmostEqual(shannon_entropy(b"\x00"*100),0)
        self.assertGreater(shannon_entropy(bytes(range(256))),7.9)
    def test_fingerprint(self):
        f=fingerprint(b"hello"); self.assertEqual(f["size"],5); self.assertEqual(len(f["sha256"]),64); self.assertEqual(len(f["md5"]),32)
    def test_detect(self):
        self.assertEqual(detect_format(b"\x7fELFxxxx")["format"],"ELF")
        self.assertEqual(detect_format(b"PK\x03\x04xx")["format"],"ZIP")
        self.assertEqual(detect_format(b"%PDF-1.7")["format"],"PDF")
        self.assertEqual(detect_format(b"\x89PNG\r\n\x1a\n")["format"],"PNG")
        self.assertEqual(detect_format(make_pe())["format"],"PE")
    def test_strings_ascii_utf16(self):
        data=b"\x00HELLO_WORLD\x00"+ "WideText".encode("utf-16le")+b"\x00"
        texts=[s["text"] for s in extract_strings(data)]
        self.assertIn("HELLO_WORLD",texts); self.assertIn("WideText",texts)
    def test_indicators(self):
        strs=extract_strings(b"https://example.com/x a@test.com 10.0.0.1 C:\\a\\b.exe /usr/bin/demo")
        ind=extract_indicators(strs)
        self.assertTrue(ind["url"]); self.assertTrue(ind["email"]); self.assertIn("10.0.0.1",ind["ipv4"])
    def test_hexdump(self):
        h=hexdump(b"ABCD",0,4); self.assertIn("41 42 43 44",h); self.assertIn("ABCD",h)
    def test_pe_parse(self):
        pe=parse_pe(make_pe()); self.assertEqual(pe["machine"],"x86-64"); self.assertTrue(pe["is64"])
        self.assertEqual(pe["sections"][0]["name"],".text")
    def test_pe_imports_exports(self):
        pe=parse_pe(make_pe())
        self.assertEqual(pe["imports"][0]["dll"],"KERNEL32.dll")
        self.assertIn("ExitProcess",pe["imports"][0]["functions"]); self.assertIn("MyFunc",pe["exports"])
    def test_elf_parse(self):
        elf=parse_elf(make_elf()); self.assertEqual(elf["class"],"ELF64"); self.assertEqual(elf["machine"],"x86-64")
        names=[s["name"] for s in elf["sections"]]; self.assertIn(".dynsym",names)
    def test_elf_needed_symbols(self):
        elf=parse_elf(make_elf()); self.assertIn("libc.so.6",elf["needed"])
        self.assertIn("printf",elf["imports"]); self.assertIn("myfunc",elf["exports"])
    def test_macho(self):
        data=struct.pack("<IIIIIIII",0xfeedfacf,0x01000007,3,2,5,100,0,0)
        # 小端魔数 cf fa ed fe
        data=b"\xcf\xfa\xed\xfe"+data[4:]
        m=parse_macho(data); self.assertTrue(m["is64"]); self.assertEqual(m["load_commands"],5)
    def test_compare(self):
        c=compare_bytes(b"hello world",b"hello WORLD!")
        self.assertFalse(c["identical"]); self.assertEqual(c["common_prefix"],6); self.assertTrue(c["diff_ranges"])
        self.assertTrue(compare_bytes(b"same",b"same")["identical"])
    def test_analyze_and_report(self):
        r=analyze_bytes(make_pe(),"self.exe"); self.assertEqual(r["format"]["format"],"PE")
        md=report_to_markdown(r); self.assertIn("授权",md); self.assertIn(r["fingerprint"]["sha256"],md)
    def test_export_files(self):
        r=analyze_bytes(b"hello https://example.com","x.bin")
        with tempfile.TemporaryDirectory() as d:
            pj=os.path.join(d,"r.json"); pm=os.path.join(d,"r.md")
            export_report(r,pj,"json"); export_report(r,pm,"md")
            self.assertIn("sha256",open(pj,encoding="utf-8").read())
            self.assertIn("小狗REA",open(pm,encoding="utf-8").read())
    def test_analyze_file(self):
        with tempfile.NamedTemporaryFile(delete=False,suffix=".bin") as f:
            f.write(make_elf()); p=f.name
        try:
            r=analyze_file(p); self.assertEqual(r["format"]["format"],"ELF")
        finally: os.unlink(p)
    def test_cli_demo_and_fingerprint(self):
        from reacore.cli import main
        self.assertEqual(main(["demo"]),0)
        with tempfile.NamedTemporaryFile(delete=False) as f: f.write(b"hello"); p=f.name
        try: self.assertEqual(main(["fingerprint",p]),0); self.assertEqual(main(["hex",p]),0)
        finally: os.unlink(p)
    def test_gui_import(self):
        import reacore.gui as g; self.assertTrue(callable(g.main))
    def test_no_crack_features(self):
        import reacore.core as core
        src=open(core.__file__,encoding="utf-8").read().lower()
        for bad in ["def unpack","def crack","def bypass","def patch_license"]:
            self.assertNotIn(bad,src)
if __name__=="__main__": unittest.main()
