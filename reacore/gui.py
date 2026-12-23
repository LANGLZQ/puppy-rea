"""小狗REA GUI（中文分组布局）。仅分析自己/授权文件。"""
import os
def main():
    import tkinter as tk
    from tkinter import filedialog, messagebox, ttk
    from .core import analyze_file, compare_files, hexdump, report_to_markdown, export_report, AUTHORIZED_NOTICE
    root=tk.Tk(); root.title("小狗REA — 自己/授权文件静态分析 v1.0.0"); root.geometry("960x640")
    tk.Label(root,text="⚠ "+AUTHORIZED_NOTICE,fg="#b00020",wraplength=920).pack(fill="x",padx=8,pady=6)
    state={"report":None,"path":""}
    top=ttk.LabelFrame(root,text="文件"); top.pack(fill="x",padx=8,pady=4)
    path_var=tk.StringVar()
    ttk.Entry(top,textvariable=path_var,width=80).pack(side="left",padx=4,pady=4)
    out=tk.Text(root,wrap="none"); out.pack(fill="both",expand=True,padx=8,pady=4)
    def show(text): out.delete("1.0","end"); out.insert("1.0",text)
    def pick():
        p=filedialog.askopenfilename(title="选择自己/已授权的文件")
        if p: path_var.set(p)
    def analyze():
        p=path_var.get().strip()
        if not p or not os.path.isfile(p): messagebox.showwarning("提示","请先选择自己/授权文件"); return
        try:
            state["report"]=analyze_file(p); state["path"]=p; show(report_to_markdown(state["report"]))
        except Exception as e: messagebox.showerror("分析失败",str(e))
    def hexview():
        p=path_var.get().strip()
        if os.path.isfile(p): show(hexdump(open(p,"rb").read(),0,4096))
    def compare():
        p=path_var.get().strip(); q=filedialog.askopenfilename(title="选择第二个自己/授权文件对比")
        if p and q:
            import json; show(json.dumps(compare_files(p,q),ensure_ascii=False,indent=2))
    def export():
        if not state["report"]: messagebox.showwarning("提示","先分析再导出"); return
        p=filedialog.asksaveasfilename(defaultextension=".md",filetypes=[("Markdown","*.md"),("JSON","*.json")])
        if p: export_report(state["report"],p); messagebox.showinfo("完成","已导出："+p)
    for label,cmd in [("选择文件",pick),("开始分析",analyze),("十六进制",hexview),("两文件对比",compare),("导出报告",export)]:
        ttk.Button(top,text=label,command=cmd).pack(side="left",padx=2)
    ttk.Label(root,text="功能分组：指纹/格式/熵 · 字符串与URL/IP/邮箱/路径 · PE/ELF节表与导入导出 · 十六进制 · 对比 · JSON/Markdown报告。无广告、无捆绑、无会员。").pack(fill="x",padx=8,pady=4)
    root.mainloop(); return 0
if __name__=="__main__": raise SystemExit(main())
