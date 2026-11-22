# -*- coding: utf-8 -*-
"""Do the recognised jump tables have any reference to them in the database?"""

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_nalt
import ida_ua
import idautils
import idc

rows = []
for fea in idautils.Functions():
    f = ida_funcs.get_func(fea)
    if f is None:
        continue
    ea = f.start_ea
    while ea < f.end_ea:
        cmt = idc.get_cmt(ea, 0) or ""
        if cmt.startswith("switch "):
            si = ida_nalt.switch_info_t()
            if ida_nalt.get_switch_info(si, ea):
                xr_to = list(idautils.XrefsTo(si.jumps))
                # which instruction reads the table?
                load_ea = None
                a = ea
                for _ in range(8):
                    a = idc.prev_head(a)
                    if a == idc.BADADDR:
                        break
                    line = idc.generate_disasm_line(a, 0) or ""
                    if line.strip().startswith("L "):
                        load_ea = a
                        break
                dref = (ida_idaapi.BADADDR if load_ea is None
                        else idc.get_first_dref_from(load_ea))
                rows.append((ea, si.jumps, si.ncases, len(xr_to),
                             load_ea, dref, idc.get_name(si.jumps)))

print("switches: %d" % len(rows))
no_xref = [r for r in rows if r[3] == 0]
no_dref = [r for r in rows if r[5] == ida_idaapi.BADADDR]
print("tables with NO xref at all      : %d" % len(no_xref))
print("load instructions with NO dref  : %d" % len(no_dref))
print()
print("%-10s %-10s %-6s %-6s %-10s %-14s %s"
      % ("jump", "table", "n", "xrefs", "load", "dref_from_load", "name"))
for r in rows[:20]:
    print("%#08x %#08x %-6d %-6d %-10s %-14s %s"
          % (r[0], r[1], r[2], r[3],
             "-" if r[4] is None else "%#08x" % r[4],
             "-" if r[5] == ida_idaapi.BADADDR else "%#08x" % r[5], r[6]))
