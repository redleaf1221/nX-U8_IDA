# -*- coding: utf-8 -*-
"""Which register (if any) plays the frame pointer role, and how are locals
addressed?  Also: what does the prologue do to SP."""

import collections

import ida_ua
import idautils

import nxu8_core as C
import nxu8_ida as P

O_DISPL = 4
O_PHRASE = 3


def decode(ea):
    ins = ida_ua.insn_t()
    if ida_ua.decode_insn(ins, ea) <= 0:
        return None
    return ins


bases = collections.Counter()
disp_by_base = collections.defaultdict(collections.Counter)
phrase_bases = collections.Counter()
prologue = collections.Counter()
sp_alloc = collections.Counter()
nfunc = 0
ninsn = 0

for f in list(idautils.Functions())[:800]:
    nfunc += 1
    items = list(idautils.FuncItems(f))
    ninsn += len(items)
    for idx, ea in enumerate(items):
        ins = decode(ea)
        if ins is None:
            continue
        name = C.MNEMONICS[ins.itype][0]
        for i in range(6):
            op = ins[i]
            if op.type == 0:
                break
            if op.type == O_DISPL:
                b = P.reg_name(op.reg)
                bases[b] += 1
                d = op.addr - 0x10000 if op.addr & 0x8000 else op.addr
                disp_by_base[b][d] += 1
            elif op.type == O_PHRASE:
                phrase_bases[P.reg_name(op.reg)] += 1
        if idx < 4:
            if name == "PUSH":
                regs = ",".join(P.reg_name(ins[i].reg)
                                for i in range(6) if ins[i].type == 1)
                prologue["PUSH " + regs] += 1
            elif name == "MOV" and ins[0].type == 1 and ins[1].type == 1:
                prologue["MOV %s,%s" % (P.reg_name(ins[0].reg),
                                        P.reg_name(ins[1].reg))] += 1
            elif name == "ADD" and ins[0].type == 1 and ins[0].reg == P.REG_IDX["SP"]:
                v = ins[1].value
                if v > 0x7FFFFFFF:
                    v -= 1 << 64
                sp_alloc[v] += 1

print("functions=%d instructions=%d" % (nfunc, ninsn))
print()
print("=== o_displ base registers ===")
for k, v in bases.most_common(12):
    print("  %6d  %-6s  top disps: %s" % (
        v, k, ", ".join("%d(x%d)" % (d, c)
                        for d, c in disp_by_base[k].most_common(8))))
print()
print("=== o_phrase base registers ===")
for k, v in phrase_bases.most_common(12):
    print("  %6d  %s" % (v, k))
print()
print("=== prologue (first 4 insns) ===")
for k, v in prologue.most_common(14):
    print("  %5d  %s" % (v, k))
print()
print("=== ADD SP,#imm in prologue ===")
for k, v in sp_alloc.most_common(12):
    print("  %5d  %d" % (v, k))
