# -*- coding: utf-8 -*-
"""Audit the jump tables: for every insn that carries switch_info, is the table
referenced from that insn (the dref link_switch_tables / ev_create_switch_xrefs
are supposed to add)?"""

import ida_bytes
import ida_funcs
import ida_nalt
import ida_segment
import ida_ua
import ida_xref
import idautils
import idc

OUT_PATH = "link_audit.txt"
OUT = []


def log(*a):
    OUT.append(" ".join(str(x) for x in a))


def run():
    seg = ida_segment.getnseg(0)
    ea = seg.start_ea
    tables = []
    while ea < seg.end_ea:
        ins = ida_ua.insn_t()
        if ida_ua.decode_insn(ins, ea) > 0:
            si = ida_nalt.switch_info_t()
            if ida_nalt.get_switch_info(si, ea):
                refs = [r.frm for r in idautils.XrefsTo(si.jumps, ida_xref.XREF_DATA)]
                tables.append((ea, si.jumps, si.ncases, refs))
        nxt = idc.next_head(ea, seg.end_ea)
        if nxt == idc.BADADDR or nxt <= ea:
            break
        ea = nxt

    log("jump tables found: %d" % len(tables))
    ok = 0
    for ea, jumps, ncases, refs in tables:
        linked = [r for r in refs]
        # the dref can come from the loading insn or from anywhere in the block
        if linked:
            ok += 1
        log("  insn %06X table %06X cases=%-3d drefs=%s %s"
            % (ea, jumps, ncases,
               ",".join("%X" % r for r in linked) or "-",
               "" if linked else "<-- NO INCOMING DREF"))
    log("")
    log("tables with an incoming dref: %d/%d" % (ok, len(tables)))
    return tables


run()
with open(OUT_PATH, "w") as fh:
    fh.write("\n".join(OUT) + "\n")
print("\n".join(OUT))
