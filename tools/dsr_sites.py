# -*- coding: utf-8 -*-
"""List every DSR-prefixed memory access in a ROM and classify it.

For each site:
  * kind of prefix (segment immediate / from Rd / current DSR)
  * operand form ([EA], [EA+], [ERm], Disp16[ERm], ...)
  * for the "from Rd" form: whether Rd is set by a nearby immediate MOV
    (local constant propagation), and to which value
  * for the "current DSR" form: the last segment-immediate prefix seen earlier
    in the linear stream (the DSR register keeps its value between accesses)
"""

import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import nxu8_core as C


def fmt_ops(ins):
    out = []
    for o in ins.ops:
        if o.kind == C.K.IMM:
            out.append("#%d" % o.value)
        elif o.kind == C.K.R:
            out.append("R%d" % o.reg)
        elif o.kind == C.K.ER:
            out.append("ER%d" % o.reg)
        elif o.kind == C.K.MEM_EA:
            out.append("[EA]")
        elif o.kind == C.K.MEM_EA_INC:
            out.append("[EA+]")
        elif o.kind == C.K.MEM_ER:
            out.append("[ER%d]" % o.reg)
        elif o.kind == C.K.MEM_DISP16_ER:
            out.append("disp16[ER%d]" % o.reg)
        elif o.kind == C.K.MEM_DISP6_BP:
            out.append("disp6[BP]")
        elif o.kind == C.K.MEM_DISP6_FP:
            out.append("disp6[FP]")
        elif o.kind == C.K.MEM_DADR:
            out.append("dadr")
        else:
            out.append("k%d" % o.kind)
    return ", ".join(out)


def scan(path, max_show=40):
    buf = open(path, "rb").read()
    mm = C.profile_for_size(len(buf))

    def rd(a, n):
        return buf[a:a + n] if 0 <= a < len(buf) else None

    # linear pass: keep the last value written to each register by a MOV #imm
    # (very simple, valid until the register is clobbered by anything else)
    regimm = {}
    last_seg_prefix = None
    sites = []
    ea = 0
    while ea < len(buf):
        ins = C.decode(rd, ea, mm)
        if ins is None:
            ea += 2
            continue
        if ins.dsr_kind:
            sites.append((ea, ins, dict(regimm), last_seg_prefix))
        # clear the map for registers this instruction writes
        feat = C.MNEMONICS[ins.idx][1]
        for i, o in enumerate(ins.ops):
            if feat & (C.CF_CHG1 << i):
                if o.kind == C.K.R:
                    regimm.pop(o.reg, None)
                elif o.kind in (C.K.ER,):
                    for r in (o.reg, (o.reg + 1) & 0xF):
                        regimm.pop(r, None)
        if ins.mnem == "MOV" and len(ins.ops) == 2 and ins.ops[0].kind == C.K.R \
                and ins.ops[1].kind == C.K.IMM:
            regimm[ins.ops[0].reg] = ins.ops[1].value
        if ins.dsr_kind == 1:
            last_seg_prefix = ins.dsr_value & 0xFF
        ea += ins.size

    print("== %s  (%s)" % (os.path.basename(path), mm.name))
    kinds = collections.Counter()
    for ea, ins, rmap, prev in sites:
        kinds[(ins.dsr_kind, ins.mnem)] += 1
    print("   DSR-prefixed accesses: %d" % len(sites))
    for (k, m), n in sorted(kinds.items()):
        what = {1: "segment imm", 2: "from Rd", 3: "current DSR"}[k]
        print("     %-12s %-4s x%d" % (what, m, n))
    for ea, ins, rmap, prev in sites[:max_show]:
        if ins.dsr_kind == 1:
            seg = "%02Xh" % (ins.dsr_value & 0xFF)
            note = ""
        elif ins.dsr_kind == 2:
            r = ins.dsr_reg
            if r in rmap:
                seg = "%02Xh" % (rmap[r] & 0xFF)
                note = " (R%d = #%d nearby)" % (r, rmap[r])
            else:
                seg = "R%d:?" % r
                note = " (R%d value unknown)" % r
        else:
            seg = ("%02Xh" % prev) if prev is not None else "?"
            note = " (last segment prefix)" if prev is not None else " (no earlier prefix)"
        print("     %06X  %-4s %-24s seg %-6s%s"
              % (ea, ins.mnem, fmt_ops(ins), seg, note))


if __name__ == "__main__":
    fw = os.path.join(os.path.dirname(HERE), "_fw")
    for name in ("fx-991CNX_VerC.bin", "fx-991CNCW.bin", "fx-999CNCW.bin",
                 "fx-880BTG.bin"):
        p = os.path.join(fw, name)
        if os.path.exists(p):
            scan(p)
