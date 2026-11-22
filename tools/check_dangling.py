# -*- coding: utf-8 -*-
"""What is left dangling after the MOV SP,ERm decode fix."""

import ida_bytes
import ida_funcs
import ida_segment
import idautils
import idc

print("0x18D16 ->", ida_funcs.get_func(0x18D16))
f = ida_funcs.get_func(0x18D16)
if f:
    print("  function %#x..%#x  name=%s" % (f.start_ea, f.end_ea, idc.get_name(f.start_ea)))
    print("  listing at entry: %s" % idc.generate_disasm_line(f.start_ea, 0))
print("functions total:", len(list(idautils.Functions())))

seg = ida_segment.get_first_seg()
heads = []
ea = seg.start_ea
while ea != idc.BADADDR and ea < seg.end_ea:
    if idc.is_code(idc.get_full_flags(ea)) and ida_funcs.get_func(ea) is None:
        heads.append(ea)
    nxt = idc.next_head(ea)
    if nxt == idc.BADADDR or nxt <= ea:
        break
    ea = nxt

chunks = []
for h in heads:
    if chunks and idc.prev_head(h) == chunks[-1][-1]:
        chunks[-1].append(h)
    else:
        chunks.append([h])

print()
print("remaining chunks: %d (heads %d)" % (len(chunks), len(heads)))
for ch in chunks:
    start, last = ch[0], ch[-1]
    after = idc.next_head(last)
    prev = idc.prev_head(start)
    xr = [x for x in idautils.XrefsTo(start) if x.frm != start]
    jt = [a for a in ch if (idc.get_cmt(a, 0) or "").startswith("jumptable")]
    print("  %#08x len=%-3d refs=%d prev(data=%s) after(data=%s) jt=%d"
          % (start, len(ch), len(xr),
             idc.is_data(idc.get_full_flags(prev)) if prev != idc.BADADDR else "-",
             idc.is_data(idc.get_full_flags(after)) if after != idc.BADADDR else "-",
             len(jt)))
    print("      first: %-40s last: %s"
          % (idc.generate_disasm_line(start, 0), idc.generate_disasm_line(last, 0)))
