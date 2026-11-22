# -*- coding: utf-8 -*-
"""Show SP tracking on a PUSH-heavy function and classify the branch targets
that fall outside the loaded ROM."""
import ida_bytes
import ida_funcs
import ida_segment
import ida_ua
import idautils
import idc

# ---- 1. branch targets outside the loaded ROM ----
seg = ida_segment.get_first_seg()
outside = []
for ea in idautils.Heads(seg.start_ea, seg.end_ea):
    if not idc.is_code(idc.get_full_flags(ea)):
        continue
    insn = ida_ua.insn_t()
    if ida_ua.decode_insn(insn, ea) == 0:
        continue
    for i in range(6):
        op = insn[i]
        if op.type == ida_ua.o_void:
            break
        if op.type == ida_ua.o_near:
            t = ida_segment.getseg(op.addr)
            if t is None or op.addr >= t.end_ea:
                f = ida_funcs.get_func(ea)
                outside.append((ea, op.addr, ida_bytes.is_flow(ida_bytes.get_flags(ea)),
                                ("%06X" % f.start_ea) if f else "-",
                                idc.generate_disasm_line(ea, 0)))
print("branch targets outside the ROM: %d" % len(outside))
nflow = sum(1 for o in outside if o[2])
print("  of those, inside the execution flow: %d (data would be ~0)" % nflow)
for o in outside[:8]:
    print("  %06X -> %07X flow=%s func=%s  %s" % o)

# ---- 2. SP tracking on a function that pushes several registers ----
print()
print("SP tracking samples:")
shown = 0
for f in idautils.Functions():
    found = False
    ea = f.start_ea
    for _ in range(400):
        if not idc.is_code(idc.get_full_flags(ea)):
            break
        line = idc.generate_disasm_line(ea, 0) or ""
        if line.startswith("PUSH") or line.startswith("POP") or line.startswith("ADD"):
            found = True
            break
        ea = ida_bytes.next_head(ea, ida_segment.getseg(ea).end_ea)
        if ea == ida_bytes.BADADDR:
            break
    if not found:
        continue
    print("  function %06X:" % f.start_ea)
    ea = f.start_ea
    for _ in range(14):
        if not idc.is_code(idc.get_full_flags(ea)):
            break
        print("    %06X spd=%-4s flow=%s  %s" % (
            ea, str(idc.get_spd(ea)), ida_bytes.is_flow(ida_bytes.get_flags(ea)),
            idc.generate_disasm_line(ea, 0)))
        ea = ida_bytes.next_head(ea, ida_segment.getseg(ea).end_ea)
        if ea == ida_bytes.BADADDR:
            break
    shown += 1
    if shown >= 2:
        break
