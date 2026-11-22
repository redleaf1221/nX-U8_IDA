# -*- coding: utf-8 -*-
"""Verify the database built by the loader/processor: segments, vectors,
cross references (code and data buses)."""

import ida_bytes
import ida_funcs
import ida_segment
import idautils
import idc

print("== segments ==")
seg = ida_segment.get_first_seg()
while seg:
    name = ida_segment.get_segm_name(seg)
    print("  %-6s %08X-%08X class=%s perm=%d" %
          (name, seg.start_ea, seg.end_ea, ida_segment.get_segm_class(seg), seg.perm))
    seg = ida_segment.get_next_seg(seg.start_ea)

print("== functions ==")
funcs = list(idautils.Functions())
print("  %d functions" % len(funcs))
print("  first 8:", ["%06X" % f for f in funcs[:8]])

print("== vector entries ==")
ents = list(idautils.Entries())
print("  %d entries; first 8:" % len(ents))
for idx, ordinal, ea, name in ents[:8]:
    print("   %-12s %06X" % (name, ea))

print("== xrefs to RAM variables (data bus) ==")
ram = None
seg = ida_segment.get_first_seg()
while seg:
    if ida_segment.get_segm_class(seg) == "DATA":
        ram = seg
        break
    seg = ida_segment.get_next_seg(seg.start_ea)
if ram:
    total = 0
    sample = []
    ea = ram.start_ea
    for ea in idautils.Heads(ram.start_ea, ram.end_ea):
        for x in idautils.XrefsTo(ea, 0):
            total += 1
            if len(sample) < 6:
                sample.append(("%08X" % ea, "%06X" % x.frm))
    print("  %d data references into the data segment" % total)
    if sample:
        print("  samples (target, from):", sample)

print("== xrefs to code from vectors/branches ==")
for addr in (0x93FE, 0x9400):
    xs = list(idautils.XrefsTo(addr))
    print("  %06X: %d xrefs %s" % (addr, len(xs), [("%06X" % x.frm) for x in xs[:5]]))

print("== DSR folded instruction sample ==")
found = 0
for ea in range(0, ida_segment.get_first_seg().end_ea, 2):
    if not ida_bytes.is_code(ida_bytes.get_flags(ea)):
        continue
    line = idc.generate_disasm_line(ea, 0)
    if line and (":" in line.split(None, 1)[-1] or "[BP]" in line or "[FP]" in line):
        print("   %06X  %s" % (ea, idc.GetDisasm(ea)))
        found += 1
        if found >= 8:
            break
