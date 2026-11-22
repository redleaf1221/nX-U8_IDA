# -*- coding: utf-8 -*-
"""Structure of the dangling code: maximal chunks, their entry refs and shape."""

import collections

import ida_funcs
import ida_segment
import ida_ua
import idautils
import idc

FL_F = 21
FL_CN = 17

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

# group into maximal runs of consecutive heads
chunks = []
for h in heads:
    if chunks and idc.prev_head(h) == chunks[-1][-1]:
        chunks[-1].append(h)
    else:
        chunks.append([h])

print("dangling heads: %d   maximal chunks: %d" % (len(heads), len(chunks)))

kinds = collections.Counter()
sizes = collections.Counter()
examples = collections.defaultdict(list)
for ch in chunks:
    start, end = ch[0], ch[-1]
    external = [x for x in idautils.XrefsTo(start) if x.frm != start]
    call = [x for x in external if x.type == FL_CN]
    jump = [x for x in external if x.type in (19, 20)]   # fl_JN/fl_JF
    flow = [x for x in external if x.type == FL_F]
    if call:
        k = "call target (fl_CN)"
    elif jump:
        k = "jump target (fl_JN/JF)"
    elif flow:
        k = "flow from outside (fl_F)"
    else:
        k = "no incoming ref"
    kinds[k] += 1
    sizes[len(ch)] += 1
    if len(examples[k]) < 4:
        first = idc.generate_disasm_line(start, 0)
        examples[k].append("%#08x len=%d %r" % (start, len(ch), first))

print()
for k, v in kinds.most_common():
    print("%-24s %4d chunks" % (k, v))
    for e in examples[k]:
        print("      ", e)

print()
print("chunk length histogram (top 12):")
for n, v in sizes.most_common(12):
    print("   %4d insns : %d" % (n, v))
