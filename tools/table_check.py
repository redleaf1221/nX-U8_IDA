# -*- coding: utf-8 -*-
"""Regression check for the computed dispatch tables: is each one referenced
from the instruction that reads it, and are its entries separate offset items?"""

import ida_bytes
import ida_name
import ida_xref
import idautils
import idc

OUT_PATH = "table_check.txt"
OUT = []

TABLES = [(0x2E46, 11, "calc_class_dispatch_table"),
          (0x303C, 33, "fd_token_dispatch_table"),
          (0x3502, 7, ""), (0x3510, 7, ""), (0x351E, 7, ""), (0x352C, 7, ""),
          (0x317E, 192, "token_action_table")]


def log(*a):
    OUT.append(" ".join(str(x) for x in a))


def run():
    ok = 0
    for base, n, name in TABLES:
        drefs = ["%X" % r.frm for r in idautils.XrefsTo(base, ida_xref.XREF_DATA)]
        items = offs = 0
        for i in range(n):
            e = base + 2 * i
            f = ida_bytes.get_flags(e)
            if ida_bytes.is_word(f) and ida_bytes.get_item_head(e) == e:
                items += 1
            if ida_bytes.is_off(f, 0):
                offs += 1
        cmt = (ida_bytes.get_cmt(base, 1) or "").replace("\n", " | ")[:60]
        good = bool(drefs) and items == n and offs == n
        ok += good
        log("%06X %-26s entries=%3d items=%3d offs=%3d drefs=%-12s %s  %s"
            % (base, name or "-", n, items, offs, ",".join(drefs) or "-",
               "OK " if good else "!! ", cmt))
    log("")
    log("%d/%d tables fully linked" % (ok, len(TABLES)))


run()
with open(OUT_PATH, "w") as fh:
    fh.write("\n".join(OUT) + "\n")
print("\n".join(OUT))
