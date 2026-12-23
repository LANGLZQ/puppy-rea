"""小狗REA核心：只分析自己/已获授权文件的静态结构。
绝不提供破解、脱壳、绕过授权、修改二进制绕过校验等功能；不执行被分析文件。
纯Python标准库。
"""
import hashlib, json, math, os, re, struct
from collections import Counter
VERSION="1.0.0"
AUTHORIZED_NOTICE="仅分析自己开发或已获明确授权的文件；本工具不执行目标文件，不做破解/脱壳/绕过授权。"

MAGICS=[
 (b"\x7fELF","ELF","Linux/Unix可执行或共享库"),
 (b"MZ","PE/COFF(MZ)","Windows可执行/DLL（需进一步确认PE签名）"),
 (b"\xfe\xed\xfa\xce","Mach-O 32 BE","macOS可执行"),
 (b"\xce\xfa\xed\xfe","Mach-O 32 LE","macOS可执行"),
 (b"\xfe\xed\xfa\xcf","Mach-O 64 BE","macOS可执行"),
 (b"\xcf\xfa\xed\xfe","Mach-O 64 LE","macOS可执行"),
 (b"\xca\xfe\xba\xbe","Mach-O Fat/Java class","通用二进制或Java字节码"),
 (b"PK\x03\x04","ZIP","ZIP/JAR/APK/DOCX/XLSX等容器"),
 (b"PK\x05\x06","ZIP(空)","空ZIP容器"),
 (b"%PDF-","PDF","PDF文档"),
 (b"\x89PNG\r\n\x1a\n","PNG","PNG图片"),
 (b"\xff\xd8\xff","JPEG","JPEG图片"),
 (b"GIF87a","GIF","GIF图片"),(b"GIF89a","GIF","GIF图片"),
 (b"RIFF","RIFF","WAV/WebP/AVI容器"),
 (b"\x1f\x8b","GZIP","Gzip压缩"),
 (b"BZh","BZIP2","Bzip2压缩"),
 (b"\xfd7zXZ\x00","XZ","XZ压缩"),
 (b"7z\xbc\xaf\x27\x1c","7Z","7-Zip压缩"),
 (b"Rar!","RAR","RAR压缩"),
 (b"SQLite format 3\x00","SQLite","SQLite数据库"),
 (b"\x00asm","WebAssembly","Wasm模块"),
 (b"dex\n","DEX","Android DEX"),
 (b"ID3","MP3(ID3)","MP3音频"),(b"OggS","OGG","Ogg容器"),
 (b"\x7fELF","ELF","ELF"),
]

def shannon_entropy(data:bytes)->float:
    if not data: return 0.0
    n=len(data); c=Counter(data)
    return -sum((v/n)*math.log2(v/n) for v in c.values())

def entropy_label(e:float)->str:
    if e<1: return "极低（大量重复/零填充）"
    if e<4.5: return "低（文本/结构化数据常见）"
    if e<6.5: return "中（普通代码/混合数据常见）"
    if e<7.5: return "高（压缩/加密/媒体数据可能）"
    return "极高（接近随机，压缩或加密数据常见；不等于恶意）"

def fingerprint(data:bytes)->dict:
    return {"size":len(data),"md5":hashlib.md5(data).hexdigest(),
            "sha1":hashlib.sha1(data).hexdigest(),"sha256":hashlib.sha256(data).hexdigest(),
            "crc32":__import__("binascii").crc32(data)&0xffffffff,
            "entropy":round(shannon_entropy(data),4),"entropy_label":entropy_label(shannon_entropy(data))}

def detect_format(data:bytes)->dict:
    for magic,name,desc in MAGICS:
        if data.startswith(magic):
            # MZ 进一步确认 PE
            if magic==b"MZ" and len(data)>=0x40:
                off=struct.unpack_from("<I",data,0x3c)[0]
                if 0<=off<len(data)-4 and data[off:off+4]==b"PE\x00\x00":
                    return {"format":"PE","description":"Windows PE可执行/DLL","magic":magic.hex()}
                return {"format":"MZ/DOS","description":"DOS MZ头，未确认PE签名","magic":magic.hex()}
            return {"format":name,"description":desc,"magic":magic.hex()}
    # 文本启发
    try:
        txt=data[:4096].decode("utf-8")
        if txt.strip() and sum(ch.isprintable() or ch in "\r\n\t" for ch in txt)/max(len(txt),1)>0.95:
            return {"format":"TEXT","description":"疑似UTF-8文本","magic":""}
    except Exception: pass
    return {"format":"UNKNOWN","description":"未知格式","magic":data[:8].hex()}

_ASCII=re.compile(rb"[\x20-\x7e]{4,}")
def extract_strings(data:bytes,min_len:int=4,limit:int=5000)->list:
    out=[]
    for m in _ASCII.finditer(data):
        s=m.group().decode("ascii","ignore")
        if len(s)>=min_len: out.append({"offset":m.start(),"encoding":"ascii","text":s})
        if len(out)>=limit: return out
    # UTF-16LE
    i=0
    while i+1<len(data) and len(out)<limit:
        if 0x20<=data[i]<=0x7e and data[i+1]==0 and not (i>0 and 0x20<=data[i-1]<=0x7e):
            start=i; chars=[]
            while i+1<len(data) and 0x20<=data[i]<=0x7e and data[i+1]==0:
                chars.append(chr(data[i])); i+=2
            if len(chars)>=min_len:
                out.append({"offset":start,"encoding":"utf-16le","text":"".join(chars)})
        else: i+=1
    return sorted(out,key=lambda x:x["offset"])[:limit]

_PATTERNS={
 "url":re.compile(r"https?://[^\s\"'<>]+",re.I),
 "ipv4":re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"),
 "email":re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
 "windows_path":re.compile(r"[A-Za-z]:\\(?:[^\\\s\"'<>|]+\\?)+"),
 "unix_path":re.compile(r"(?<![\w])/(?:usr|etc|home|tmp|var|opt|bin|sbin|lib)/[^\s\"'<>]*"),
 "domain":re.compile(r"\b(?:[a-z0-9-]+\.)+(?:com|net|org|io|cn|top|xyz|info|dev)\b",re.I),
}
def extract_indicators(strings:list)->dict:
    result={k:[] for k in _PATTERNS}
    seen={k:set() for k in _PATTERNS}
    for item in strings:
        text=item["text"] if isinstance(item,dict) else str(item)
        for k,pat in _PATTERNS.items():
            for m in pat.findall(text):
                v=m if isinstance(m,str) else m[0]
                if v not in seen[k]:
                    seen[k].add(v); result[k].append(v)
    return result

def hexdump(data:bytes,offset:int=0,length:int=512,width:int=16)->str:
    chunk=data[offset:offset+length]; lines=[]
    for i in range(0,len(chunk),width):
        part=chunk[i:i+width]
        hexs=" ".join(f"{b:02x}" for b in part).ljust(width*3-1)
        asc="".join(chr(b) if 32<=b<127 else "." for b in part)
        lines.append(f"{offset+i:08x}  {hexs}  |{asc}|")
    return "\n".join(lines)

def _rva_to_off(sections,rva):
    for s in sections:
        va=s["virtual_address"]; size=max(s["virtual_size"],s["raw_size"])
        if va<=rva<va+size:
            return s["raw_ptr"]+(rva-va)
    return rva if rva<0x1000 else None

def _cstr(data,off,limit=512):
    if off is None or off<0 or off>=len(data): return ""
    end=data.find(b"\x00",off,off+limit)
    if end==-1: end=min(len(data),off+limit)
    return data[off:end].decode("utf-8","replace")

MACHINES={0x14c:"x86",0x8664:"x86-64",0xaa64:"ARM64",0x1c0:"ARM",0x200:"IA64"}
def parse_pe(data:bytes)->dict:
    if len(data)<0x40 or not data.startswith(b"MZ"): raise ValueError("不是PE/MZ文件")
    pe_off=struct.unpack_from("<I",data,0x3c)[0]
    if data[pe_off:pe_off+4]!=b"PE\x00\x00": raise ValueError("PE签名缺失")
    coff=pe_off+4
    machine,nsec,ts,_,_,opt_size,chars=struct.unpack_from("<HHIIIHH",data,coff)
    opt=coff+20
    magic=struct.unpack_from("<H",data,opt)[0] if opt+2<=len(data) else 0
    is64=(magic==0x20b)
    entry=struct.unpack_from("<I",data,opt+16)[0] if opt+20<=len(data) else 0
    image_base=struct.unpack_from("<Q" if is64 else "<I",data,opt+(24 if is64 else 28))[0] if opt+32<=len(data) else 0
    subsystem=struct.unpack_from("<H",data,opt+(68 if is64 else 68))[0] if opt+70<=len(data) else 0
    dd_base=opt+(112 if is64 else 96)
    dirs=[]
    for i in range(16):
        if dd_base+i*8+8<=len(data):
            rva,sz=struct.unpack_from("<II",data,dd_base+i*8); dirs.append({"index":i,"rva":rva,"size":sz})
    sec_off=opt+opt_size; sections=[]
    for i in range(nsec):
        o=sec_off+i*40
        if o+40>len(data): break
        name=data[o:o+8].split(b"\x00")[0].decode("ascii","replace")
        vsize,va,raw_size,raw_ptr=struct.unpack_from("<IIII",data,o+8)
        raw=data[raw_ptr:raw_ptr+raw_size] if raw_ptr<len(data) else b""
        sections.append({"name":name,"virtual_size":vsize,"virtual_address":va,"raw_size":raw_size,
                         "raw_ptr":raw_ptr,"entropy":round(shannon_entropy(raw),4) if raw else 0.0})
    imports=[]
    if len(dirs)>1 and dirs[1]["rva"]:
        off=_rva_to_off(sections,dirs[1]["rva"])
        for idx in range(256):
            if off is None or off+idx*20+20>len(data): break
            oft,_,_,name_rva,ft=struct.unpack_from("<IIIII",data,off+idx*20)
            if oft==0 and name_rva==0 and ft==0: break
            dll=_cstr(data,_rva_to_off(sections,name_rva))
            funcs=[]; thunk_rva=oft or ft; toff=_rva_to_off(sections,thunk_rva)
            step=8 if is64 else 4
            for j in range(4096):
                if toff is None or toff+j*step+step>len(data): break
                val=struct.unpack_from("<Q" if is64 else "<I",data,toff+j*step)[0]
                if val==0: break
                if val & (0x8000000000000000 if is64 else 0x80000000):
                    funcs.append(f"ordinal#{val & 0xffff}")
                else:
                    noff=_rva_to_off(sections,val & 0x7fffffff)
                    funcs.append(_cstr(data,noff+2 if noff is not None else None))
            imports.append({"dll":dll,"functions":funcs})
    exports=[]
    if dirs and dirs[0]["rva"]:
        off=_rva_to_off(sections,dirs[0]["rva"])
        if off is not None and off+40<=len(data):
            _,_,_,name_rva,base,nfunc,nnames,_,names_rva,_=struct.unpack_from("<IIHHIIIIII",data,off)
            noff=_rva_to_off(sections,names_rva)
            for j in range(min(nnames,4096)):
                if noff is None or noff+j*4+4>len(data): break
                rva=struct.unpack_from("<I",data,noff+j*4)[0]
                exports.append(_cstr(data,_rva_to_off(sections,rva)))
    return {"machine":MACHINES.get(machine,hex(machine)),"machine_code":machine,"is64":is64,
            "sections_count":nsec,"timestamp":ts,"characteristics":chars,"entry_rva":entry,
            "image_base":image_base,"subsystem":subsystem,"sections":sections,
            "imports":imports,"exports":exports,"data_directories":dirs}

ELF_MACHINES={3:"x86",62:"x86-64",40:"ARM",183:"AArch64",243:"RISC-V",8:"MIPS"}
ELF_TYPES={0:"NONE",1:"REL(可重定位)",2:"EXEC(可执行)",3:"DYN(共享库/PIE)",4:"CORE"}
def parse_elf(data:bytes)->dict:
    if not data.startswith(b"\x7fELF") or len(data)<64: raise ValueError("不是ELF文件")
    cls=data[4]; endian="<" if data[5]==1 else ">"
    is64=(cls==2)
    e_type,e_machine=struct.unpack_from(endian+"HH",data,16)
    if is64:
        entry,phoff,shoff=struct.unpack_from(endian+"QQQ",data,24)
        ehsize,phentsize,phnum,shentsize,shnum,shstrndx=struct.unpack_from(endian+"HHHHHH",data,52)
    else:
        entry,phoff,shoff=struct.unpack_from(endian+"III",data,24)
        ehsize,phentsize,phnum,shentsize,shnum,shstrndx=struct.unpack_from(endian+"HHHHHH",data,40)
    raw_sections=[]
    for i in range(shnum):
        o=shoff+i*shentsize
        if o+shentsize>len(data) or shentsize==0: break
        if is64:
            name_idx,typ,flags,addr,off,size,link,info,align,entsize=struct.unpack_from(endian+"IIQQQQIIQQ",data,o)
        else:
            name_idx,typ,flags,addr,off,size,link,info,align,entsize=struct.unpack_from(endian+"IIIIIIIIII",data,o)
        raw_sections.append({"name_idx":name_idx,"type":typ,"flags":flags,"addr":addr,"offset":off,"size":size,"link":link,"entsize":entsize})
    shstr=b""
    if 0<=shstrndx<len(raw_sections):
        s=raw_sections[shstrndx]; shstr=data[s["offset"]:s["offset"]+s["size"]]
    sections=[]
    for s in raw_sections:
        name=_cstr(shstr,s["name_idx"]) if shstr else ""
        raw=data[s["offset"]:s["offset"]+s["size"]] if s["type"]!=8 else b""  # NOBITS
        sections.append({**{k:v for k,v in s.items() if k!="name_idx"},"name":name,
                         "entropy":round(shannon_entropy(raw),4) if raw else 0.0})
    # .dynsym 符号名（导入/导出基础视图）
    symbols=[]
    by_name={s["name"]:s for s in sections}
    dynsym=by_name.get(".dynsym"); dynstr=by_name.get(".dynstr")
    if dynsym and dynstr and dynsym["entsize"]:
        strtab=data[dynstr["offset"]:dynstr["offset"]+dynstr["size"]]
        count=dynsym["size"]//dynsym["entsize"]
        for i in range(min(count,8192)):
            o=dynsym["offset"]+i*dynsym["entsize"]
            if o+4>len(data): break
            name_idx=struct.unpack_from(endian+"I",data,o)[0]
            if is64:
                info=data[o+4] if o+5<=len(data) else 0
                shndx=struct.unpack_from(endian+"H",data,o+6)[0] if o+8<=len(data) else 0
            else:
                info=data[o+12] if o+13<=len(data) else 0
                shndx=struct.unpack_from(endian+"H",data,o+14)[0] if o+16<=len(data) else 0
            nm=_cstr(strtab,name_idx)
            if nm: symbols.append({"name":nm,"bind":info>>4,"type":info&0xf,"defined":shndx!=0})
    needed=[]
    dynamic=by_name.get(".dynamic")
    if dynamic and dynstr:
        strtab=data[dynstr["offset"]:dynstr["offset"]+dynstr["size"]]
        step=16 if is64 else 8
        for i in range(dynamic["size"]//step if step else 0):
            o=dynamic["offset"]+i*step
            if o+step>len(data): break
            tag,val=struct.unpack_from(endian+("qQ" if is64 else "iI"),data,o)
            if tag==0: break
            if tag==1: needed.append(_cstr(strtab,val))
    return {"class":"ELF64" if is64 else "ELF32","endian":"little" if endian=="<" else "big",
            "type":ELF_TYPES.get(e_type,str(e_type)),"machine":ELF_MACHINES.get(e_machine,str(e_machine)),
            "entry":entry,"program_headers":phnum,"sections":sections,"needed":needed,
            "imports":[s["name"] for s in symbols if not s["defined"]],
            "exports":[s["name"] for s in symbols if s["defined"]],"symbols":symbols[:500]}

def parse_macho(data:bytes)->dict:
    if len(data)<28: raise ValueError("Mach-O太短")
    magic=data[:4]
    endian="<" if magic in (b"\xce\xfa\xed\xfe",b"\xcf\xfa\xed\xfe") else ">"
    is64=magic in (b"\xcf\xfa\xed\xfe",b"\xfe\xed\xfa\xcf")
    cpu,sub,filetype,ncmds,sizeofcmds,flags=struct.unpack_from(endian+"IIIIII",data,4)
    return {"is64":is64,"cpu_type":cpu,"cpu_subtype":sub,"filetype":filetype,
            "load_commands":ncmds,"sizeofcmds":sizeofcmds,"flags":flags}

def analyze_bytes(data:bytes,name:str="<bytes>",min_len:int=4)->dict:
    fmt=detect_format(data); strings=extract_strings(data,min_len=min_len)
    report={"name":name,"notice":AUTHORIZED_NOTICE,"fingerprint":fingerprint(data),
            "format":fmt,"strings_count":len(strings),"strings":strings[:1000],
            "indicators":extract_indicators(strings),"structure":None,"structure_error":""}
    try:
        if fmt["format"]=="PE": report["structure"]=parse_pe(data)
        elif fmt["format"]=="ELF": report["structure"]=parse_elf(data)
        elif fmt["format"].startswith("Mach-O") and "Fat" not in fmt["format"]:
            report["structure"]=parse_macho(data)
    except Exception as e:
        report["structure_error"]=str(e)
    return report

def analyze_file(path:str,min_len:int=4)->dict:
    with open(path,"rb") as f: data=f.read()
    r=analyze_bytes(data,os.path.basename(path),min_len); r["path"]=os.path.abspath(path); return r

def compare_bytes(a:bytes,b:bytes)->dict:
    same_prefix=0
    for x,y in zip(a,b):
        if x!=y: break
        same_prefix+=1
    diff_offsets=[i for i,(x,y) in enumerate(zip(a,b)) if x!=y]
    # 合并差异区间
    ranges=[]
    for i in diff_offsets[:200000]:
        if ranges and i==ranges[-1][1]+1: ranges[-1][1]=i
        else: ranges.append([i,i])
    sa={s["text"] for s in extract_strings(a)}; sb={s["text"] for s in extract_strings(b)}
    return {"size_a":len(a),"size_b":len(b),"size_delta":len(b)-len(a),
            "sha256_a":hashlib.sha256(a).hexdigest(),"sha256_b":hashlib.sha256(b).hexdigest(),
            "identical":a==b,"common_prefix":same_prefix,
            "diff_bytes_in_overlap":len(diff_offsets),"diff_ranges":ranges[:100],
            "strings_only_a":sorted(sa-sb)[:100],"strings_only_b":sorted(sb-sa)[:100],
            "entropy_a":round(shannon_entropy(a),4),"entropy_b":round(shannon_entropy(b),4)}

def compare_files(pa:str,pb:str)->dict:
    with open(pa,"rb") as f: a=f.read()
    with open(pb,"rb") as f: b=f.read()
    r=compare_bytes(a,b); r["path_a"]=pa; r["path_b"]=pb; return r

def report_to_markdown(r:dict)->str:
    fp=r["fingerprint"]; lines=[f"# 小狗REA分析报告：{r.get('name','')}","",f"> {AUTHORIZED_NOTICE}","",
      "## 指纹",f"- 大小：{fp['size']} 字节",f"- MD5：`{fp['md5']}`",f"- SHA256：`{fp['sha256']}`",
      f"- 熵：{fp['entropy']}（{fp['entropy_label']}）",
      f"- 格式：{r['format']['format']} — {r['format']['description']}","","## 指标"]
    for k,v in r["indicators"].items():
        lines.append(f"- {k}：{', '.join(v[:20]) if v else '（无）'}")
    st=r.get("structure")
    if st:
        lines+=["","## 结构",f"```json\n{json.dumps(st,ensure_ascii=False,indent=2)[:8000]}\n```"]
    if r.get("structure_error"): lines+=["",f"结构解析提示：{r['structure_error']}"]
    lines+=["",f"## 字符串（共{r['strings_count']}条，列前50）"]
    for s in r["strings"][:50]: lines.append(f"- `{s['offset']:#x}` [{s['encoding']}] {s['text']}")
    return "\n".join(lines)+"\n"

def export_report(report:dict,path:str,fmt:str="json")->str:
    if fmt=="md" or path.lower().endswith(".md"):
        content=report_to_markdown(report)
    else:
        content=json.dumps(report,ensure_ascii=False,indent=2)
    with open(path,"w",encoding="utf-8") as f: f.write(content)
    return path
