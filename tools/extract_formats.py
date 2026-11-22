#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Extract the "Instruction Format" tables from the nX-U8/100 and nX-U16/100
instruction-set manuals (PDF) into machine readable JSON.

The manuals draw every instruction format as a table whose "First word" /
"Second word" columns are subdivided into small bit-field cells (e.g.
"9 n 3 0", "D n 0 0 Disp6", "1111_nnn0_mmm0_0110").  Plain text extraction
gives the tokens in order but loses the field widths, so widths are recovered
from the geometry of the tokens inside the 16-bit column, using the invariant
that the first word always consists of exactly 16 bits.

Usage:
    python extract_formats.py [-v]
"""

import json
import os
import re
import sys

import pymupdf

U8_PDF = r"C:\LAPIS\LEXIDE\Doc\FEUZ0317A0-U8-INST-05.pdf"
U16_PDF = r"C:\LAPIS\LEXIDE\Doc\FEUL-U16-100-INST-03.pdf"
OUTDIR = os.path.dirname(os.path.abspath(__file__))
FIRST_PAGE = 70          # chapter 3.4 starts around here; scanning earlier is useless


def width_candidates(tok):
    t = tok.strip()
    if not t:
        return []
    if t.startswith("Cadr[") and t.endswith(":16]"):
        return [4]
    if t.startswith("Cadr[") and ":0]" in t:
        return [16]
    if t in ("Disp16", "Dadr", "Radr", "imm16"):
        return [16]
    if t == "Disp6":
        return [6]
    if t.startswith("bit"):
        return [3]
    if t == "pseg_addr":
        return [8]
    if t in ("0", "1"):
        return [1, 2, 3, 4]
    if re.fullmatch(r"[0-9A-Fa-f]+", t):
        if len(t) == 1:
            return [4, 3, 2, 1]
        return [4 * len(t), len(t), 16]
    if re.fullmatch(r"[a-z][a-z0-9+]*", t):
        return [4, 3, 2]
    return [4, 3, 2, 1, 6, 8, 16]


def solve_widths(tokens, centers, x0, x1):
    nb = len(tokens)
    if nb == 0:
        return None
    scale = (x1 - x0) / 16.0

    def cost(i, lo, hi):
        pred = x1 - (lo + (hi - lo + 1) / 2.0) * scale
        return abs(pred - centers[i])

    dp = [dict() for _ in range(nb + 1)]
    dp[0][0] = (0.0, None)
    for i in range(nb):
        for used, (c, back) in dp[i].items():
            for w in width_candidates(tokens[i]):
                if used + w > 16:
                    continue
                hi = 16 - used - 1
                lo = 16 - used - w
                nc = c + cost(i, lo, hi)
                nu = used + w
                cur = dp[i + 1].get(nu)
                if cur is None or nc < cur[0]:
                    dp[i + 1][nu] = (nc, (used, w, lo, hi))
    if 16 not in dp[nb]:
        return None
    out = []
    used = 16
    for i in range(nb, 0, -1):
        _, (pu, w, lo, hi) = dp[i][used]
        out.append({"tok": tokens[i - 1], "lo": lo, "hi": hi})
        used = pu
    out.reverse()
    return out


def words_in(page, rect):
    x0, y0, x1, y1 = rect
    res = []
    for w in page.get_text("words"):
        cy = (w[1] + w[3]) / 2.0
        cx = (w[0] + w[2]) / 2.0
        if y0 - 1.0 <= cy <= y1 + 1.0 and x0 - 1.0 <= cx <= x1 + 1.0:
            res.append((cx, w[0], w[2], w[4]))
    res.sort()
    return res


def page_title(page):
    """Instruction heading: the 20pt line near the top of the page.

    Returns the full heading text (e.g. "L  ERn, obj", "BC cond, Radr") or "".
    Continuation pages of a long table have no heading.
    """
    lines = {}
    for b in page.get_text("dict")["blocks"]:
        for l in b.get("lines", []):
            for s in l["spans"]:
                if s["size"] >= 16.0 and s["text"].strip() and s["bbox"][1] < 250:
                    key = round(s["bbox"][1] / 2.0)
                    lines.setdefault(key, []).append((s["bbox"][0], s["text"]))
    if not lines:
        return ""
    top = lines[min(lines)]
    txt = " ".join(t for _, t in sorted(top))
    return re.sub(r"\s+", " ", txt).strip()


def table_columns(page, t):
    """Return the data-row column spans (x0,x1) of a table, left to right."""
    spans = set()
    for r in range(2, t.row_count):
        for c in t.rows[r].cells:
            if c is not None:
                spans.add((round(c[0], 1), round(c[2], 1)))
    spans = sorted(spans)
    merged = []
    for s in spans:
        if merged and abs(merged[-1][0] - s[0]) < 0.6 and abs(merged[-1][1] - s[1]) < 0.6:
            continue
        merged.append(s)
    return merged


def header_labels(page, t):
    """Return list of (text, x0, x1) for the header rows (merged by geometry)."""
    cells = []
    for r in range(min(2, t.row_count)):
        for c in t.rows[r].cells:
            if c is None:
                continue
            txt = " ".join(w[3] for w in words_in(page, c))
            cells.append((c[0], c[2], txt))
    # merge header cells that share the same x span (the two header rows)
    out = []
    for x0, x1, txt in sorted(cells, key=lambda z: (z[0], z[1])):
        for o in out:
            if abs(o[1] - x0) < 0.6 and abs(o[2] - x1) < 0.6:
                if txt and txt not in o[0]:
                    o[0] = (o[0] + " " + txt).strip()
                break
        else:
            out.append([txt, x0, x1])
    out.sort(key=lambda z: z[1])
    return [(a, b, c) for a, b, c in out]


def split_title(title):
    """'L  ERn, obj' -> ('L', 'ERn', 'obj'); 'CPLC' -> ('CPLC', '', '')"""
    m = re.match(r"([A-Z][A-Za-z0-9]*)\s*(.*)$", title or "")
    if not m:
        return "", "", ""
    mnem = m.group(1)
    rest = m.group(2)
    if rest.startswith("cond"):
        rest = rest[4:]
    parts = [x.strip() for x in rest.split(",") if x.strip()]
    op1 = parts[0] if len(parts) > 0 else ""
    op2 = parts[1] if len(parts) > 1 else ""
    return mnem, op1, op2


def parse_table(page, t, recs, title_mnem, title_op1="", title_op2=""):
    labels = header_labels(page, t)
    cols = table_columns(page, t)
    if len(cols) < 4:
        return

    def label_at(j):
        """header label covering column j (by x overlap)"""
        x0, x1 = cols[j]
        best, bestov = "", 0.0
        for txt, hx0, hx1 in labels:
            ov = min(x1, hx1) - max(x0, hx0)
            if ov > bestov:
                best, bestov = txt, ov
        return best

    colmap = {}
    for j in range(len(cols)):
        lab = label_at(j)
        for key, pat in (("mnem", r"mnemonic"), ("op1", r"first\s*operand"),
                         ("op2", r"second\s*operand"), ("pre", r"dsr|prefix"),
                         ("w0", r"first\s*word"), ("w1", r"second\s*word")):
            if key not in colmap and re.search(pat, lab, re.I):
                colmap[key] = j
    if "w0" not in colmap:
        return
    j_w0 = colmap["w0"]
    j_w1 = colmap.get("w1")

    rows_text = {}
    for r in range(2, t.row_count):
        row = t.rows[r]
        y0, y1 = row.bbox[1], row.bbox[3]
        per = [[] for _ in cols]
        for w in page.get_text("words"):
            cy = (w[1] + w[3]) / 2.0
            cx = (w[0] + w[2]) / 2.0
            if not (y0 - 1.0 <= cy <= y1 + 1.0):
                continue
            for j, (cx0, cx1) in enumerate(cols):
                if cx0 - 1.0 <= cx <= cx1 + 1.0:
                    per[j].append((cx, w[0], w[2], w[4]))
                    break
        rows_text[r] = per

    carry = {}
    for r in range(2, t.row_count):
        per = rows_text[r]

        def txt(j):
            if j is None or j >= len(per):
                return ""
            return " ".join(w[3] for w in sorted(per[j]))

        mnem = txt(colmap.get("mnem"))
        op1 = txt(colmap.get("op1"))
        op2 = txt(colmap.get("op2"))
        pre = txt(colmap.get("pre"))
        w0 = sorted(per[j_w0])
        w1toks = sorted(per[j_w1]) if j_w1 is not None else []

        # skip header-like rows
        if re.search(r"mnemonic|first\s*operand", mnem + " " + op1, re.I):
            continue
        # skip the DSR prefix sub-table rows
        if w0 and not re.search(r"\d|n|m|D|F|E|B|A|9|8|7|6|5|4|3|2|1|0", " ".join(w[3] for w in w0)):
            continue

        if mnem and not re.search(r"mnemonic", mnem, re.I):
            carry["mnem"] = mnem.strip()
            carry["op1"] = op1.strip()
            carry["op2"] = op2.strip()
        if not mnem or re.search(r"mnemonic", mnem, re.I):
            mnem = carry.get("mnem") or title_mnem or ""
        if not op1:
            op1 = carry.get("op1") or title_op1
        if not op2:
            op2 = carry.get("op2") or title_op2
        if not w0:
            continue
        if not op1 and not op2:
            continue

        # the column span of w0
        x0, x1 = cols[j_w0]
        toks = [w[3] for w in w0]
        centers = [(w[1] + w[2]) / 2.0 for w in w0]
        solved = solve_widths(toks, centers, x0, x1)
        if not solved:
            continue

        recs.append({
            "page": page.number + 1,
            "mnemonic": re.sub(r"\s+", " ", mnem).strip(),
            "op1": re.sub(r"\s+", " ", op1.replace("*", " ")).strip(),
            "op2": re.sub(r"\s+", " ", op2.replace("*", " ")).strip(),
            "dsr": "word" in pre,
            "word0": solved,
            "bitpat0": bitpat(solved),
            "word1": " ".join(w[3] for w in w1toks),
            "prefix_raw": pre.strip(),
        })


def bitpat(fields):
    """Render solved fields as a 16-bit pattern string, MSB first."""
    s = ["?"] * 16
    for f in fields:
        t = f["tok"]
        for b in range(f["lo"], f["hi"] + 1):
            if len(t) == 1 and t in "01":
                s[15 - b] = t
            elif re.fullmatch(r"[0-9A-Fa-f]+", t) and len(t) == (f["hi"] - f["lo"] + 1) // 4:
                s[15 - b] = t[15 - b - (f["lo"] // 4) * 4 if False else 0]  # placeholder
            else:
                s[15 - b] = t
    # rebuild literals properly: for multi-nibble literal tokens, expand
    s = ["?"] * 16
    for f in fields:
        t = f["tok"]
        lo, hi = f["lo"], f["hi"]
        w = hi - lo + 1
        if re.fullmatch(r"[0-9A-Fa-f]+", t) and w % 4 == 0 and len(t) == w // 4:
            bits = "".join(format(int(ch, 16), "04b") for ch in t)
            for i, ch in enumerate(bits):
                s[15 - (hi - i)] = ch
        elif t in ("0", "1") and w == 1:
            s[15 - lo] = t
        elif t in ("0", "1"):
            for b in range(lo, hi + 1):
                s[15 - b] = t
        else:
            for b in range(lo, hi + 1):
                s[15 - b] = t
    return "".join(s)


def extract(pdf, tag):
    doc = pymupdf.open(pdf)
    recs = []
    last_title = ""
    for pno in range(FIRST_PAGE, doc.page_count):
        page = doc[pno]
        ti = page_title(page)
        if ti:
            last_title = ti
        title_mnem, title_op1, title_op2 = split_title(last_title)
        try:
            tabs = page.find_tables().tables
        except Exception:
            continue
        for t in tabs:
            try:
                parse_table(page, t, recs, title_mnem, title_op1, title_op2)
            except Exception as e:
                print("ERR page", pno + 1, e, file=sys.stderr)

    seen = set()
    uniq = []
    for r in recs:
        k = (r["page"], r["bitpat0"], r["word1"], r["dsr"], r["op1"], r["op2"])
        if k in seen:
            continue
        seen.add(k)
        uniq.append(r)
    out = {"pdf": pdf, "tag": tag, "records": uniq}
    path = os.path.join(OUTDIR, "formats_%s.json" % tag)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, indent=1, ensure_ascii=False)
    print(tag, len(recs), "rows,", len(uniq), "unique ->", path)
    return out


def main():
    extract(U8_PDF, "u8")
    extract(U16_PDF, "u16")


if __name__ == "__main__":
    main()
