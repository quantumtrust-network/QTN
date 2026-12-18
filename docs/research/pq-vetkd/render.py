"""Render the Chinese paper on macOS. Requires ReportLab and the system CJK fonts."""
from html import escape
from pathlib import Path
import re
import sys

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph

HERE = Path(__file__).resolve().parent
DEST = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE.parents[2] / "output/pdf/pq-vetkd.zh-CN.pdf"
DEST.parent.mkdir(parents=True, exist_ok=True)
FONT = Path("/System/Library/Fonts")
for name, file, face in [
    ("Song", "Supplemental/Songti.ttc", 6),
    ("Hei", "STHeiti Medium.ttc", 1),
    ("Roman", "Supplemental/Times New Roman.ttf", 0),
    ("UI", "Supplemental/Arial.ttf", 0),
    ("Bold", "Supplemental/Arial Bold.ttf", 0),
]:
    pdfmetrics.registerFont(TTFont(name, str(FONT / file), subfontIndex=face))

W, H = A4
X = 55
LINE = W - X * 2
INK, TEAL, NOTE = "#162739", "#00645F", "#4E6070"
RULE, FILL = "#CAD8DC", "#F0F6F5"
c = canvas.Canvas(str(DEST), pagesize=A4, pageCompression=1, invariant=1)
c.setTitle("多主密钥门限身份加密的正确性与资源隔离")
c.setAuthor("QuantumTrust Network")
c.setSubject("PQ-vetKD 条件正确性、配对量化实验与崩溃恢复")


def line(x0, x1, y, color=RULE, width=0.6):
    c.setStrokeColor(HexColor(color))
    c.setLineWidth(width)
    c.line(x0, y, x1, y)


def text(x, y, s, face="UI", size=9, color=INK, right=False):
    c.setFillColor(HexColor(color))
    c.setFont(face, size)
    (c.drawRightString if right else c.drawString)(x, y, s)


def html(raw):
    raw = escape(raw)
    raw = re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", rf'<link color="{TEAL}" href="\2">\1</link>', raw)
    raw = raw.replace("[实验方法、实现状态与数据说明](README.md)", "实验方法、实现状态与数据说明（README.md）")
    raw = re.sub(r"\*\*(.*?)\*\*", rf'<font name="Hei" color="{TEAL}">\1</font>', raw)
    raw = raw.replace("⟨", "〈").replace("⟩", "〉")
    for a, b in [("ᵥ", "v"), ("ₘ", "m"), ("ⱼ", "j")]:
        raw = raw.replace(a, f"<sub>{b}</sub>")
    return raw.replace("ᵀ", "<super>T</super>").replace("ᵈ", "<super>d</super>").replace("exp₂(−86.11)", "2<super>−86.11</super>")


def para(raw, width=LINE, size=11, leading=18.5, face="Song", color=INK, shift=0, gap=8):
    global y
    style = ParagraphStyle("paper", fontName=face, fontSize=size, leading=leading,
                           textColor=HexColor(color), wordWrap="CJK",
                           splitLongWords=False, alignment=0)
    content = Paragraph(html(raw), style)
    height = content.wrap(width, H)[1]
    content.drawOn(c, X + shift, y - height)
    y -= height + gap


def table(rows, idx):
    global y
    sizes = {2: [.28,.49,.23], 3: [.36,.32,.32], 5:[.18,.22,.30,.30],
             7:[.43,.19,.19,.19],9:[.26,.13,.31,.30],10:[.26,.37,.37]}[idx]
    numeric = [cell.endswith(":") for cell in rows[1]]
    top = y - 2
    dy = 24 if idx in (5, 7) else 23
    line(X, W-X, top, TEAL, 1.1)
    for n, cells in enumerate([rows[0]] + rows[2:]):
        y = top - n * dy
        if n == 0:
            c.setFillColor(HexColor(FILL))
            c.rect(X, y - dy, LINE, dy - 0.6, fill=1, stroke=0)
        x = X
        for width, cell, right in zip(sizes, cells, numeric):
            fw = LINE * width
            face = "Hei" if n == 0 else ("UI" if cell.isascii() else "Song")
            size = min(9.8, (fw-10) / pdfmetrics.stringWidth(cell,face,1))
            if size < 8.3:
                print("table font", round(size,1),cell)
            text(x+fw-6 if right else x+6, y-dy/2-size*.34,cell,face,size,TEAL if n==0 else INK,right)
            x += fw
        line(X,W-X,y-dy,TEAL if n == len(rows)-2 else RULE)
    y -= dy + 9


def figure():
    global y
    y -= 6
    para("图 1　相同种子在不同编码下的恢复失败数", face="Hei", size=10, leading=14, gap=5, color=TEAL)
    for label, v in [("30 bit",0),("26 bit",92),("17 bit",1024)]:
        y -= 17
        text(X,y,label,"UI",9)
        line(X+53,W-X-94,y+3,RULE,5)
        if v:
            line(X+53,X+53+(LINE-147)*v/1024,y+3,TEAL,5)
        text(W-X,y,f"{v:,} / 1,024","Bold",9,INK,True)
    y -= 10


pages = (HERE / "paper.zh-CN.md").read_text(encoding="utf-8").split("<!-- page -->")
for idx, page in enumerate(pages, 1):
    c.bookmarkPage(f"p{idx}")
    headline = page.strip().splitlines()[0].lstrip("# ")
    c.addOutlineEntry(headline, f"p{idx}")
    text(X,H-37,"QUANTUMTRUST NETWORK","Bold",8.5,TEAL)
    text(W-X,H-37,"PQ-vetKD     /     CRYPTOGRAPHIC ENGINEERING","UI",8.4,NOTE,True)
    line(X,W-X,H-47)
    text(X,30,"研究稿    /    2026 年 12 月 18 日","Song",9,NOTE)
    text(W-X,30,f"{idx:02}    /    {len(pages):02}","Bold",8.5,NOTE,True)
    line(X,W-X,49)
    y = H-65
    for chunk in page.strip().split("\n\n"):
        if chunk.startswith("# "):
            y -= 15
            para(chunk[2:],size=22,leading=32,face="Hei",gap=6)
        elif chunk.startswith("## "):
            if idx == 1:
                para(chunk[3:],size=14.5,leading=24,face="Hei",gap=9,color=TEAL)
            else:
                para(chunk[3:],size=18.2,leading=28,face="Hei",gap=10)
        elif chunk.startswith("### "):
            y -= 3
            para(chunk[4:],size=12.4,leading=20,face="Hei",gap=5,color=TEAL)
        elif chunk.startswith("> "):
            body, _, num = re.sub(r"[ 　]+(\(\d+\))$",r"@\1",chunk[2:]).partition("@")
            y -= 3
            line(X,X+2,y-10,TEAL,17)
            if num:
                text(W-X-5,y-14,num,"UI",9.2,NOTE,True)
            para(body,size=12.2,leading=22,shift=15,width=LINE-45,gap=10)
        elif chunk.startswith("|"):
            table([[cell.strip() for cell in row.strip("|").split("|")] for row in chunk.splitlines()], idx)
        elif chunk.startswith("["):
            para(chunk,face="Song" if "[6]" in chunk else "Roman",size=10.3,leading=13.8,gap=4.5)
        elif chunk.startswith("QuantumTrust") or chunk.startswith("**表") or chunk.startswith("**关键词"):
            para(chunk,size=9.7,leading=15.5,color=NOTE,gap=9)
        else:
            para(chunk,size=11 if idx>=9 else 11.55,leading=19 if idx>=9 else 20.5)
    if idx==1:
        figure()
    print("page",idx,"baseline",round(y))
    if y < 51:
        raise ValueError(f"page {idx} overflows by {51-y} pt")
    c.showPage()
c.save()
