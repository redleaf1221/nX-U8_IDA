# -*- coding: utf-8 -*-
"""In-IDA census of DSR-prefixed accesses: static segment vs dynamic segment,
attributed to the containing function."""

import re
import ida_funcs
import ida_segment
import idautils
import idc

ST = re.compile(r"\b[0-9A-F]{2}h:\[")
RD = re.compile(r"\bR(\d+):\[")
CUR = re.compile(r"DSR:\[")


def main():
    seg = ida_segment.get_first_seg()
    end = seg.end_ea
    static, dynamic = [], []
    for ea in idautils.Heads(seg.start_ea, end):
        if not idc.is_code(idc.get_full_flags(ea)):
            continue
        line = idc.GetDisasm(ea)
        if not line:
            continue
        if ST.search(line):
            static.append((ea, line))
        elif RD.search(line) or CUR.search(line):
            dynamic.append((ea, line))

    def func_of(ea):
        f = ida_funcs.get_func(ea)
        if not f:
            return "-"
        nm = idc.get_func_name(f.start_ea) or ""
        return "%06X%s" % (f.start_ea, ("(" + nm + ")") if nm else "")

    print("static segment prefixes: %d" % len(static))
    for ea, line in static:
        print("   %06X  %-6s %s" % (ea, func_of(ea), line))
    print("dynamic segment prefixes: %d" % len(dynamic))
    for ea, line in dynamic:
        print("   %06X  %-6s %s" % (ea, func_of(ea), line))


main()
