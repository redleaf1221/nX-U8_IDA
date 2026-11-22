# -*- coding: utf-8 -*-
"""Derive the ABI from real code: which registers carry arguments and results,
and what the frame prologue looks like.

Run:  python run_ida.py <rom> tools\abi_probe.py
"""

import collections

import ida_funcs
import ida_ua
import idautils
import idc

import nxu8_core as C
import nxu8_ida as P

CF_USE = (C.CF_USE1, C.CF_USE2, C.CF_USE3, C.CF_USE4)
CF_CHG = (C.CF_CHG1, C.CF_CHG2, C.CF_CHG3, C.CF_CHG4)
FP = P.REG_IDX["ER14"]
SP = P.REG_IDX["SP"]


def decode(ea):
    ins = ida_ua.insn_t()
    if ida_ua.decode_insn(ins, ea) <= 0:
        return None
    return ins


def regs_of(ins, feat):
    use, chg = set(), set()
    for i in range(6):
        op = ins[i]
        if op.type == 0:
            break
        if op.type != 1:                     # o_reg only
            continue
        nm = P.reg_name(op.reg)
        if feat & CF_USE[i]:
            use.add(nm)
        if feat & CF_CHG[i]:
            chg.add(nm)
    return use, chg


argsetup = collections.Counter()
regafter = collections.Counter()
prologue = collections.Counter()
n_calls = 0
fp_disps = collections.Counter()

funcs = list(idautils.Functions())[:600]
for f in funcs:
    items = list(idautils.FuncItems(f))
    n_calls_here = 0
    window = []           # (name_set_chg) since last boundary
    last_call = None
    after = 0
    for idx, ea in enumerate(items):
        ins = decode(ea)
        if ins is None:
            continue
        feat = C.MNEMONICS[ins.itype][1]
        name = C.MNEMONICS[ins.itype][0]
        use, chg = regs_of(ins, feat)

        # ---- FP relative displacements
        for i in range(6):
            op = ins[i]
            if op.type == 0:
                break
            if op.type == 5 and op.reg == FP:
                d = op.addr - 0x10000 if op.addr & 0x8000 else op.addr
                fp_disps[d] += 1

        # ---- prologue shape (first 6 instructions)
        if idx < 6:
            if name == "PUSH":
                prologue["PUSH " + ",".join(P.reg_name(ins[i].reg)
                                            for i in range(6)
                                            if ins[i].type == 1)] += 1
            elif name == "ADD" and ins[0].type == 1 and ins[0].reg == SP:
                prologue["ADD SP,#%d" % ins[1].value] += 1

        # ---- register use right after a call
        if last_call is not None:
            after += 1
            if after <= 4:
                for r in use:
                    regafter[r] += 1
            if after > 4:
                last_call = None

        # ---- argument setup before a call
        if name in ("BL",):
            n_calls += 1
            n_calls_here += 1
            chg_all = set()
            for s in window:
                chg_all |= s
            # only the last 8 setup instructions matter
            argsetup[tuple(sorted(chg_all & {"R0", "R1", "R2", "R3", "R4",
                                             "R5", "R6", "R7", "R8", "R9",
                                             "R10", "R11", "R12", "R13",
                                             "ER0", "ER2", "ER4", "ER6",
                                             "ER8", "ER10", "ER12", "ER14",
                                             "QR0", "QR8", "XR0", "XR4"}))] += 1
            window = []
            last_call = ea
            after = 0
            continue

        if name in ("B", "BAL", "RT", "RTI", "BRK", "BC") or (
                name == "POP" and any(ins[i].specval == C.K.PC
                                      for i in range(6) if ins[i].type == 1)):
            window = []
            continue

        window.append(chg)
        if len(window) > 8:
            window.pop(0)

print("functions analysed: %d   BL sites: %d" % (len(funcs), n_calls))
print()
print("=== registers written in the 8 insns before BL (top 15) ===")
for k, v in argsetup.most_common(15):
    print("  %5d  %s" % (v, ",".join(k) if k else "(none)"))
print()
print("=== registers read in the 4 insns after BL (top 15) ===")
for k, v in regafter.most_common(15):
    print("  %5d  %s" % (v, k))
print()
print("=== prologue patterns ===")
for k, v in prologue.most_common(12):
    print("  %5d  %s" % (v, k))
print()
print("=== FP displacements (top 20) ===")
for k, v in fp_disps.most_common(20):
    print("  %5d  %d" % (v, k))
print("total FP-relative accesses:", sum(fp_disps.values()))
