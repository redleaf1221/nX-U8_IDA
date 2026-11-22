# -*- coding: utf-8 -*-
"""Dump the exact item/offset/xref state of the dispatch tables."""

import ida_bytes
import ida_name
import ida_nalt
import ida_xref
import idautils
import idc

OUT_PATH = "dump_table.txt"
OUT = []


def log(*a):
    OUT.append(" ".join(str(x) for x in a))


def item(ea):
    f = ida_bytes.get_flags(ea)
    head = ida_bytes.get_item_head(ea)
    size = ida_bytes.get_item_size(head) if head != idc.BADADDR else 0
    kind = ("code" if ida_bytes.is_code(f) else
            "tail" if ida_bytes.is_tail(f) else
            "data" if ida_bytes.is_data(f) else
            "extra" if f == ida_bytes.FF_IVL else "unk")
    t = ("off" if ida_bytes.is_off(f, 0) else
         "word" if ida_bytes.is_word(f) else
         "dword" if ida_bytes.is_dword(f) else
         "qword" if ida_bytes.is_qword(f) else
         "byte" if ida_bytes.is_byte(f) else "-")
    tgt = ""
    if ida_bytes.is_off(f, 0):
        tgt = " val=%X" % idc.get_wide_word(ea)
    sw = ida_nalt.get_switch_info(ea)
    dr = ["%X" % x.frm for x in idautils.XrefsTo(ea, ida_xref.XREF_DATA)]
    cr = ["%X" % x.frm for x in idautils.XrefsTo(ea, ida_xref.XREF_CODE)]
    return ("%06X head=%06X size=%-4d %-5s %-5s %-28s%s sw=%s cr=%s dr=%s"
            % (ea, head, size, kind, t, ida_name.get_name(ea) or "", tgt,
               ("%d/%d" % (sw.get_jtable_size(), sw.ncases)) if sw else "-",
               ",".join(cr[:4]), ",".join(dr[:4])))


def run():
    log("=== table items, one per entry ===")
    log("-- 0x2E46 (11 x u16, CSR=1) --")
    for a in range(0x2E46 - 8, 0x2E46 + 0x20, 2):
        log("  " + item(a))
    log("-- 0x303C (33 x u16) --")
    for a in range(0x303C, 0x303C + 0x50, 2):
        log("  " + item(a))
    log("-- 0x317E pool --")
    for a in range(0x317E - 8, 0x31A0, 2):
        log("  " + item(a))
    log("-- 0x3502 pool --")
    for a in range(0x34FC, 0x3534, 2):
        log("  " + item(a))
    log("-- 0xAD04 --")
    for a in range(0xACFC, 0xAD0C, 2):
        log("  " + item(a))
    log("-- 0x329A --")
    for a in range(0x3294, 0x32A0, 2):
        log("  " + item(a))

    log("")
    log("=== the loading instructions ===")
    for ea in (0x24AB6, 0x16AB8, 0x16A8C, 0x16A9A, 0x16AA8, 0x16AAE):
        f = ida_bytes.get_flags(ea)
        log("  %06X %-5s %s" % (ea, idc.print_insn_mnem(ea) if ida_bytes.is_code(f) else "-",
                                idc.GetDisasm(ea) if f else ""))


run()
with open(OUT_PATH, "w") as fh:
    fh.write("\n".join(OUT) + "\n")
print("\n".join(OUT))
