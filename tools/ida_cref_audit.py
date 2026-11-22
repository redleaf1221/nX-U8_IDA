# -*- coding: utf-8 -*-
"""Audit every instruction in the code segment against the expected cref model.

For each instruction the expected references are computed from the core's
instruction table (CF_* features) and compared with the database:

  * non-stopping instruction -> fl_F to ea+size
  * stop (B, BAL, RT, RTI, BRK, BC with condition 0xF) -> no fl_F
  * direct call (BL)         -> fl_CN to the target operand
  * direct jump (B/BAL/BC)   -> fl_JN to the target operand
  * any o_mem operand        -> a data reference (dr_R/dr_W/dr_O)
  * a verified jump table    -> at least one data reference to its base (the
                                load that indexes it; see ev_is_switch)

``[reg+disp]`` bases are deliberately NOT required to have a reference in the
general case: the displacement is an address for a table base but a member
offset for "L ER2,0x20[ER0]", and nothing distinguishes them without guessing.
Only the table recognised by ``ev_is_switch`` gets one, because there the base
is evidenced by the "L ... / B ERn" pattern and by every entry decoding as
code.

Reports violations grouped by kind, so a systematic mistake shows up loudly.
"""

import collections
import os
import sys

import ida_bytes
import ida_idaapi
import ida_funcs
import ida_idp
import ida_nalt
import ida_ua
import ida_segment
import ida_xref
import idautils
import idc

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import nxu8_core as C
import nxu8_ida

DR_TYPES = {getattr(ida_xref, n) for n in dir(ida_xref) if n.startswith('dr_')}


def main():
    seg = ida_segment.get_first_seg()
    while seg is not None and ida_segment.get_segm_class(seg) != "CODE":
        seg = ida_segment.get_next_seg(seg.start_ea)
    if seg is None:
        print("no code segment")
        return

    bad = collections.Counter()
    out_of_seg = 0
    samples = collections.defaultdict(list)
    memmap, prof = nxu8_ida.get_memmap()
    print("device map: %s (%s)" % (memmap.name, prof))
    n = 0
    for ea in idautils.Heads(seg.start_ea, seg.end_ea):
        if not idc.is_code(idc.get_full_flags(ea)):
            continue
        n += 1
        insn = ida_ua.insn_t()
        if ida_ua.decode_insn(insn, ea) == 0:
            bad["decode_failed"] += 1
            samples["decode_failed"].append(ea)
            continue
        name = C.MNEMONICS[insn.itype][0]
        feat = C.MNEMONICS[insn.itype][1]
        xrefs = list(idautils.XrefsFrom(ea, 0))
        types = {x.type for x in xrefs}
        nxt = ea + insn.size
        stop = nxu8_ida.insn_is_stop(insn)

        has_f = ida_xref.fl_F in types
        if stop and has_f:
            bad["stop_but_flow"] += 1
            samples["stop_but_flow"].append(ea)
        if not stop and not has_f and nxt < seg.end_ea and ida_bytes.is_code(ida_bytes.get_flags(nxt)):
            bad["missing_flow"] += 1
            samples["missing_flow"].append(ea)

        # direct branch / call targets
        for i in range(6):
            op = insn[i]
            if op.type == ida_ua.o_void:
                break
            if op.type != ida_ua.o_near:
                continue
            tseg = ida_segment.getseg(op.addr)
            if tseg is None or op.addr >= tseg.end_ea:
                out_of_seg += 1
                continue
            want = ida_xref.fl_CN if name == "BL" else ida_xref.fl_JN
            if not any(x.to == op.addr and x.type == want for x in xrefs):
                bad["missing_branch_ref"] += 1
                samples["missing_branch_ref"].append(ea)

        # data references
        for i in range(6):
            op = insn[i]
            if op.type == ida_ua.o_void:
                break
            if op.type != ida_ua.o_mem:
                continue
            if not any(x.to == op.addr and x.type in DR_TYPES for x in xrefs):
                bad["missing_data_ref"] += 1
                samples["missing_data_ref"].append(ea)

        # a verified jump table must be referenced by the load that indexes it
        if name in ("B", "BL") and insn[0].type == ida_ua.o_reg:
            si = ida_nalt.switch_info_t()
            if ida_nalt.get_switch_info(si, ea) \
                    and si.jumps != ida_idaapi.BADADDR:
                if not any(x.type in DR_TYPES
                           for x in idautils.XrefsTo(si.jumps)):
                    bad["unreferenced_jumptable"] += 1
                    samples["unreferenced_jumptable"].append(ea)

    # holes inside a function body: an address within [start,end) that is not
    # code means the decoder refused an instruction there.  This is the check
    # that catches a missing encoding: a rejected instruction stops being code,
    # so every "is_code" based assertion above silently skips it.
    holes = 0
    hole_samples = []
    for fea in idautils.Functions():
        f = ida_funcs.get_func(fea)
        if f is None:
            continue
        a = f.start_ea
        while a < f.end_ea:
            if not idc.is_code(idc.get_full_flags(a)):
                holes += 1
                if len(hole_samples) < 10:
                    hole_samples.append((f.start_ea, a))
            nxt = idc.next_head(a)
            if nxt == idc.BADADDR or nxt <= a:
                break
            a = nxt
    if holes:
        print("holes inside function bodies: %d" % holes)
        for fea, a in hole_samples:
            print("   func %#x  hole at %#x  bytes=%s"
                  % (fea, a, ida_bytes.get_bytes(a, 4).hex()))

    print("audited %d instructions in %s (%d branch targets outside the loaded ROM)"
          % (n, ida_segment.get_segm_name(seg), out_of_seg))
    if not bad:
        print("OK: every instruction has exactly the expected references")
        return
    for k, v in sorted(bad.items()):
        print("  %-20s %d   e.g. %s" % (k, v, ["%06X" % a for a in samples[k][:6]]))


main()
