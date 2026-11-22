# -*- coding: utf-8 -*-
"""Disassemble a small range offline (no IDA), for confirming code patterns."""
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import nxu8_core as C

def show(path, start, end):
    buf = open(path, "rb").read()
    mm = C.profile_for_size(len(buf))
    def rd(a, n):
        return buf[a:a + n] if 0 <= a < len(buf) else None
    ea = start
    while ea < end:
        ins = C.decode(rd, ea, mm)
        if ins is None:
            print("%06X  ?? %s" % (ea, (buf[ea:ea + 2].hex(" "))))
            ea += 2
            continue
        ops = []
        for o in ins.ops:
            if o.kind == C.K.IMM:
                ops.append("#%d" % o.value)
            elif o.kind in (C.K.R,):
                ops.append("R%d" % o.reg)
            elif o.kind in (C.K.ER,):
                ops.append("ER%d" % o.reg)
            elif o.kind == C.K.MEM_DADR:
                seg = ins.dsr_value if ins.dsr_kind == 1 else 0
                ops.append("%02Xh:%04Xh" % (seg, o.value))
            elif o.kind == C.K.MEM_EA:
                ops.append("[EA]")
            elif o.kind == C.K.MEM_EA_INC:
                ops.append("[EA+]")
            elif o.kind == C.K.MEM_ER:
                ops.append("[ER%d]" % o.reg)
            elif o.kind == C.K.MEM_DISP16_ER:
                ops.append("%d[ER%d]" % (o.value, o.reg))
            elif o.kind in (C.K.MEM_DISP6_BP, C.K.MEM_DISP6_FP):
                ops.append("%d[%s]" % (o.value, "BP" if o.kind == C.K.MEM_DISP6_BP else "FP"))
            else:
                ops.append("<k%d>" % o.kind)
        print("%06X  %-11s %-5s %s" % (ea, ins.raw.hex(" ").upper(), ins.mnem, ", ".join(ops)))
        ea += ins.size

if __name__ == "__main__":
    rom = os.path.join(os.path.dirname(HERE), "_fw",
                       sys.argv[1] if len(sys.argv) > 1 else "fx-991CNX_VerC.bin")
    start = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x22380
    end = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x22440
    show(rom, start, end)
