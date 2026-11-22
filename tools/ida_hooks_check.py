# -*- coding: utf-8 -*-
"""Final feature check: out_data rendering, switch count, frame coverage."""

import ida_bytes
import ida_funcs
import ida_frame
import ida_ua
import idautils
import idc

import nxu8_core as C
import nxu8_ida as P

print("=" * 70)
print("functions / switches / frames")
print("=" * 70)
nfunc = 0
nswitch = 0
nframes = 0
for fea in idautils.Functions():
    f = ida_funcs.get_func(fea)
    if f is None:
        continue
    nfunc += 1
    if f.frsize > 0:
        nframes += 1
    ea = f.start_ea
    while ea < f.end_ea:
        if (idc.get_cmt(ea, 0) or "").startswith("switch "):
            nswitch += 1
        ea = idc.next_head(ea)
print("functions=%d  switches=%d  functions with a frame (frsize>0)=%d"
      % (nfunc, nswitch, nframes))

print()
print("=" * 70)
print("ev_out_data: an UNDEFINED byte run in the code segment")
print("=" * 70)
found = 0
for ea in range(0x100, 0x100000, 2):
    if ida_bytes.is_unknown(ida_bytes.get_flags(ea)):
        print("  %#08x flags=%#x  %r" % (ea, ida_bytes.get_flags(ea),
                                         idc.generate_disasm_line(ea, 0)))
        found += 1
        if found >= 6:
            break
print("  (no undefined bytes found)" if found == 0 else "")

print()
print("=" * 70)
print("stack variable listing sample")
print("=" * 70)
shown = 0
for fea in idautils.Functions():
    f = ida_funcs.get_func(fea)
    if f is None or f.frsize == 0:
        continue
    ea = f.start_ea
    while ea < f.end_ea and shown < 12:
        line = idc.generate_disasm_line(ea, 0) or ""
        if "var_" in line:
            print("  %#08x %s" % (ea, line))
            shown += 1
        ea = idc.next_head(ea)
    if shown >= 12:
        break
