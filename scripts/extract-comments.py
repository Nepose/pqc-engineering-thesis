#!/usr/bin/env python3
"""List the review comments in an annotated thesis PDF as a Markdown checklist.

    python3 scripts/extract-comments.py ANNOTATED.pdf [-o comments.md]

Reads the standard PDF annotations that a reviewer added, in the viewer on
Pages (PDF.js editor) or in any PDF reader, and prints one checklist item per
annotation, page by page: its type, the text it marks (for highlights,
underlines and the like), the comment and, if present, author and date.
Links and form fields that pdfTeX itself writes are skipped.

Needs PyMuPDF (pip install pymupdf). The output goes to notes/, which is not
in git: comments stay out of the public repository.
"""

import argparse
import datetime
import hashlib
import sys

import pymupdf

# Annotations pdfTeX/hyperref write and popups (they repeat their parent's text).
SKIP = {"Link", "Widget", "Popup"}
# Annotations that mark text; for these the marked words are quoted.
TEXT_MARKUP = {"Highlight", "Underline", "StrikeOut", "Squiggly"}


def marked_text(page, annot):
    """Words of the page that lie inside the quadrilaterals of a text markup."""
    verts = annot.vertices or []
    rects = [pymupdf.Quad(verts[i:i + 4]).rect for i in range(0, len(verts) - 3, 4)]
    words = []
    for x0, y0, x1, y1, word, *_ in page.get_text("words", sort=True):
        cx, cy = (x0 + x1) / 2, (y0 + y1) / 2
        if any(r.x0 <= cx <= r.x1 and r.y0 <= cy <= r.y1 for r in rects):
            words.append(word)
    return " ".join(words)


def pdf_date(value):
    """D:20261210185000Z -> 2026-12-10 18:50 UTC, D:...+01'00' -> ... +01:00."""
    if value and value.startswith("D:") and len(value) >= 14:
        v = value[2:]
        text = f"{v[0:4]}-{v[4:6]}-{v[6:8]} {v[8:10]}:{v[10:12]}"
        zone = v[14:]
        if zone.startswith("Z"):
            text += " UTC"
        elif zone[:1] in "+-" and len(zone) >= 3:
            text += f" {zone[0:3]}:{zone[4:6] or '00'}"
        return text
    return value or ""


def one_line(text):
    return " ".join((text or "").split())


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("pdf", help="annotated PDF sent back by a reviewer")
    ap.add_argument("-o", "--output", help="write Markdown here instead of stdout")
    args = ap.parse_args()

    data = open(args.pdf, "rb").read()
    doc = pymupdf.open(stream=data, filetype="pdf")
    items = []
    for page in doc:
        label = page.get_label() or str(page.number + 1)
        for annot in page.annots():
            kind = annot.type[1]
            if kind in SKIP:
                continue
            info = annot.info
            items.append({
                "page": page.number + 1,
                "label": label,
                "y": annot.rect.y0,
                "kind": kind,
                "quote": marked_text(page, annot) if kind in TEXT_MARKUP else "",
                "comment": one_line(info.get("content")),
                "author": one_line(info.get("title")),
                "date": pdf_date(info.get("modDate") or info.get("creationDate")),
            })
    items.sort(key=lambda i: (i["page"], i["y"]))

    out = [
        f"# Review comments: {args.pdf.rsplit('/', 1)[-1]}",
        "",
        f"Extracted {datetime.date.today().isoformat()} by scripts/extract-comments.py; "
        f"file SHA-256 `{hashlib.sha256(data).hexdigest()[:16]}`, {len(items)} annotation(s).",
    ]
    page = None
    for i in items:
        if i["page"] != page:
            page = i["page"]
            heading = f"Page {i['label']}" + ("" if i["label"] == str(page) else f" (PDF page {page})")
            out += ["", f"## {heading}", ""]
        line = f"- [ ] **{i['kind']}**"
        if i["quote"]:
            line += f" “{i['quote']}”"
        if i["comment"]:
            line += f": {i['comment']}"
        elif not i["quote"]:
            line += " (no text)"
        meta = ", ".join(x for x in (i["author"], i["date"]) if x)
        if meta:
            line += f" _({meta})_"
        out.append(line)
    if not items:
        out += ["", "No annotations found."]
    text = "\n".join(out) + "\n"

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            f.write(text)
    else:
        sys.stdout.write(text)


if __name__ == "__main__":
    main()
