# -*- coding: utf-8 -*-
"""Dump the disassembly listing; safe to run both under idalib and idat -S.

Environment variables:
    NXU8_DUMP   output path (default: <rom>.disas.txt)
    NXU8_START  first address (default 0)
    NXU8_END    stop address (default: end of the code segment)
    NXU8_SWEEP  "1" = linearly decode the whole code segment first
"""

import os
import sys

import ida_auto
import ida_bytes
import ida_ida
import ida_lines
import ida_nalt
import ida_segment
import ida_ua
import idautils
import idc


def _outpath():
    p = os.environ.get("NXU8_DUMP")
    if p:
        return p
    rom = ida_nalt.get_input_file_path()
    return (rom or "dump") + ".disas.txt"


def _code_range():
    seg = ida_segment.get_first_seg()
    while seg is not None:
        if ida_segment.get_segm_class(seg) == "CODE":
            return seg.start_ea, seg.end_ea
        seg = ida_segment.get_next_seg(seg.start_ea)
    return ida_ida.inf_get_min_ea(), ida_ida.inf_get_max_ea()


def _sweep(start, end):
    """Linear disassembly of the code segment (like a vendor linear sweep)."""
    from ida_idaapi import BADADDR
    ea = start
    made = 0
    while ea < end:
        if ida_bytes.is_code(ida_bytes.get_flags(ea)):
            ea += max(ida_bytes.get_item_size(ea), 2)
            continue
        if ida_bytes.is_unknown(ida_bytes.get_flags(ea)):
            n = ida_ua.create_insn(ea)
            if n:
                made += 1
                ea += n
                continue
        ea += 2
        if ea == BADADDR:
            break
    print("sweep: created %d instructions" % made)


def main():
    try:
        ida_auto.auto_wait()
    except Exception:
        pass
    cstart, cend = _code_range()
    if os.environ.get("NXU8_SWEEP") == "1":
        _sweep(cstart, cend)

    outpath = _outpath()
    start = int(os.environ["NXU8_START"], 0) if "NXU8_START" in os.environ else cstart
    end = int(os.environ["NXU8_END"], 0) if "NXU8_END" in os.environ else cend
    from ida_idaapi import BADADDR

    ncode = ndata = nundef = 0
    with open(outpath, "w", encoding="utf-8", newline="\n") as out:
        ea = start
        while ea < end and ea != BADADDR:
            flags = ida_bytes.get_flags(ea)
            size = max(ida_bytes.get_item_size(ea), 1)
            raw = ida_bytes.get_bytes(ea, size) or b""
            if ida_bytes.is_code(flags):
                line = idc.generate_disasm_line(ea, 0)
                out.write("%06X  %-11s %s\n" % (ea, raw.hex(" ").upper(),
                                                ida_lines.tag_remove(line)))
                ncode += 1
                ea += max(size, 2)
            elif ida_bytes.is_head(flags):
                out.write("%06X  %-11s .d%d %s\n" % (ea, raw.hex(" ").upper(),
                                                     size * 8, raw.hex(" ").upper()))
                ndata += 1
                ea += size
            else:
                nundef += 1
                ea += 1
    print("dumped: %d code, %d data, %d undefined bytes -> %s"
          % (ncode, ndata, nundef, outpath))


main()
