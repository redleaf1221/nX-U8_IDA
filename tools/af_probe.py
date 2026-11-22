# -*- coding: utf-8 -*-
"""Probe the kernel analysis flags (inf_get_af) and what the analysis did to a
handful of interesting addresses.

Run with:  conda run -n idapython python tools/run_ida.py <file.i64> tools/af_probe.py
"""

import os

import ida_bytes
import ida_funcs
import ida_ida
import ida_name
import ida_nalt
import ida_offset
import idautils

OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "af_probe.txt")


def flags_of(v):
    names = []
    for n in dir(ida_ida):
        if not n.startswith("AF_"):
            continue
        b = getattr(ida_ida, n)
        if isinstance(b, int) and b and (v & b) == b and (b & (b - 1)) == 0:
            names.append("%s(0x%X)" % (n, b))
    return names


def describe(ea, n=2):
    f = ida_bytes.get_flags(ea)
    kind = ("code" if ida_bytes.is_code(f) else
            "data" if ida_bytes.is_data(f) else
            "tail" if ida_bytes.is_tail(f) else "extra" if f == ida_bytes.FF_IVL else "unknown")
    size = ida_bytes.get_item_size(ea) if f else 0
    tag = ("word" if ida_bytes.is_word(f) else
           "dword" if ida_bytes.is_dword(f) else
           "qword" if ida_bytes.is_qword(f) else
           "byte" if ida_bytes.is_byte(f) else
           "off" if ida_bytes.is_off(f, 0) else "?")
    s = ida_nalt.get_switch_info(ea)
    import ida_xref
    cr = [x.frm for x in idautils.XrefsTo(ea, ida_xref.XREF_CODE)]
    dr = [x.frm for x in idautils.XrefsTo(ea, ida_xref.XREF_DATA)]
    return ("%06X %-7s %-5s size=%-3d crefs=%-3d drets=%-3d sw=%s name=%s"
            % (ea, kind, tag, size, len(cr), len(dr), bool(s),
               ida_name.get_name(ea)))


def main():
    lines = []
    af = ida_ida.inf_get_af()
    lines.append("inf_get_af() = 0x%X" % af)
    for n in sorted(flags_of(af)):
        lines.append("   set: " + n)
    lines.append("all AF_* constants:")
    vals = {}
    for n in dir(ida_ida):
        if n.startswith("AF_"):
            v = getattr(ida_ida, n)
            if isinstance(v, int):
                vals[n] = v
    for n in sorted(vals, key=lambda k: (vals[k], k)):
        lines.append("   %-12s 0x%08X %s" % (n, vals[n], "SET" if af & vals[n] else ""))

    lines.append("")
    lines.append("functions=%d names=%d" % (ida_funcs.get_func_qty(),
                                            ida_name.get_nlist_size()))
    lines.append("")
    lines.append("interesting addresses:")
    for ea in (0x100, 0x3BC, 0xA80A, 0xA87C, 0xAA84, 0xAB92, 0xAD04,
               0x2E46, 0x303C, 0x317E, 0x318C, 0x329A, 0x3502, 0x3510,
               0x351E, 0x352C, 0x16138, 0x166A8):
        try:
            lines.append("  " + describe(ea))
        except Exception as e:
            lines.append("  %06X <error %s>" % (ea, e))

    lines.append("")
    lines.append("items around 0x303C:")
    ea = 0x303C
    for _ in range(40):
        lines.append("  " + describe(ea))
        ea += max(1, ida_bytes.get_item_size(ea))

    lines.append("")
    lines.append("blob census over 0x100..0x40000 (items >= 32 bytes):")
    ea = 0x100
    big = []
    unk = 0
    while ea < 0x40000:
        f = ida_bytes.get_flags(ea)
        if ida_bytes.is_unknown(f):
            unk += 1
            ea += 1
            continue
        size = ida_bytes.get_item_size(ea)
        if size <= 0:
            ea += 1
            continue
        if size >= 32:
            big.append((size, ea, ida_bytes.is_code(f), ida_name.get_name(ea)))
        ea += size
    big.sort(reverse=True)
    lines.append("  unknown byte items: %d" % unk)
    lines.append("  %d large items, largest 12:" % len(big))
    for size, ea, code, nm in big[:12]:
        lines.append("    %06X size=%-6d %s %s"
                     % (ea, size, "code" if code else "data", nm))
    tot = sum(s for s, _e, c, _n in big if not c)
    lines.append("  total bytes in large data items: %d" % tot)

    with open(OUT, "w") as fh:
        fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))


main()
