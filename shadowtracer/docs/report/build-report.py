#!/usr/bin/env python3
"""Build the ShadowTracer FYDP-2 report: Markdown (src/00..08) -> .docx -> .pdf.

Every image is sized to fit the A4 text box (keeping aspect ratio): width <= text width,
height <= ~80% of the text-block height, so tall figures are never clipped and the caption
stays on the image's page. Page geometry is set explicitly to A4 + 1in margins (pandoc leaves
an empty sectPr, which LibreOffice would otherwise default to Letter). Placeholders in {{ }} are
highlighted yellow for the owner to fill.

Deps: pandoc, libreoffice/soffice, python-docx, Pillow.
Usage: python build-report.py        (writes preview/ and final/)
"""
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile

from PIL import Image
from docx import Document
from docx.enum.text import WD_COLOR_INDEX
from docx.shared import Inches, Mm

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "src")
PREVIEW = os.path.join(HERE, "preview")
FINAL = os.path.join(HERE, "final")
FILES = ["00-front-matter.md", "01-introduction.md", "02-background.md", "03-design.md",
         "04-implementation-results.md", "05-standards-constraints.md", "06-conclusion.md",
         "07-references.md", "08-appendices.md"]

# A4 = 210x297mm, 1in margins -> text box 6.27 x 9.69in. Size images to fit BOTH A4 and Letter
# (Letter text width 6.5in is wider, so 6.2 is safe for both); max height leaves room for the caption.
MAX_W_IN = 6.2
MAX_H_IN = 7.3

IMG_RE = re.compile(r"(!\[[^\]]*\]\()([^)]+)(\))")


def fit(w_px, h_px):
    aspect = w_px / h_px
    w, h = MAX_W_IN, MAX_W_IN / aspect
    if h > MAX_H_IN:
        h, w = MAX_H_IN, MAX_H_IN * aspect
    return round(w, 3), round(h, 3)


def preprocess(md_text, sizes):
    """Append {width height} to every image, computed from its pixels. Records sizes."""
    def repl(m):
        path = m.group(2)
        resolved = os.path.normpath(os.path.join(SRC, path))
        try:
            w_px, h_px = Image.open(resolved).size
        except Exception as e:  # noqa: BLE001
            print(f"  WARN cannot read {path}: {e}", file=sys.stderr)
            return m.group(0)
        w, h = fit(w_px, h_px)
        sizes.append((os.path.basename(path), w_px, h_px, w, h))
        return f'{m.group(1)}{path}{m.group(3)}{{width="{w}in" height="{h}in"}}'
    return IMG_RE.sub(repl, md_text)


def highlight_and_geometry(docx_path):
    """Highlight {{ }} runs yellow, set A4 + 1in margins, report media count."""
    doc = Document(docx_path)
    hits = 0
    def mark(paras):
        nonlocal hits
        for p in paras:
            for r in p.runs:
                if "{{" in r.text or "}}" in r.text:
                    r.font.highlight_color = WD_COLOR_INDEX.YELLOW
                    hits += 1
    mark(doc.paragraphs)
    for t in doc.tables:
        for row in t.rows:
            for c in row.cells:
                mark(c.paragraphs)
    s = doc.sections[0]
    s.page_width, s.page_height = Mm(210), Mm(297)          # A4
    s.top_margin = s.bottom_margin = s.left_margin = s.right_margin = Inches(1)
    doc.save(docx_path)
    with zipfile.ZipFile(docx_path) as z:
        media = sum(1 for n in z.namelist() if n.startswith("word/media/"))
    return hits, media


def main():
    os.makedirs(PREVIEW, exist_ok=True)
    os.makedirs(FINAL, exist_ok=True)
    sizes = []
    with tempfile.TemporaryDirectory() as tmp:
        built = []
        for fn in FILES:
            with open(os.path.join(SRC, fn)) as f:
                out = preprocess(f.read(), sizes)
            dst = os.path.join(tmp, fn)
            with open(dst, "w") as f:
                f.write(out)
            built.append(dst)
        docx = os.path.join(PREVIEW, "R3-full-draft-embedded.docx")
        subprocess.run(["pandoc", *built, "--resource-path=.:..", "-o", docx],
                       cwd=SRC, check=True)
        hits, media = highlight_and_geometry(docx)
        print(f"highlighted placeholders: {hits}; embedded media: {media}")
        subprocess.run(["soffice", "--headless",
                        "-env:UserInstallation=file:///tmp/lo-report-profile",
                        "--convert-to", "pdf", "--outdir", PREVIEW, docx], check=True)
        pdf = os.path.join(PREVIEW, "R3-full-draft-embedded.pdf")
        shutil.copy(docx, os.path.join(FINAL, "ShadowTracer-FYDP2-report.docx"))
        shutil.copy(pdf, os.path.join(FINAL, "ShadowTracer-FYDP2-report.pdf"))
    print("\nrendered image sizes (file: native_px -> display_in):")
    for n, wp, hp, w, h in sizes:
        print(f"  {n:34} {wp}x{hp} -> {w} x {h} in")


if __name__ == "__main__":
    main()
