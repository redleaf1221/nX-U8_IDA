# -*- coding: utf-8 -*-
"""Report static data accesses that go through a DSR prefix, and show how the
device map resolves them (code alias vs plain data)."""

import os
import sys
import collections

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import nxu8_core as C


def scan(path):
    buf = open(path, "rb").read()
    mm = C.profile_for_size(len(buf))
    print("== %s  profile=%s" % (os.path.basename(path), mm.name))

    def rd(a, n):
        return buf[a:a + n] if 0 <= a < len(buf) else None

    hist = collections.Counter()
    samples = {}
    dyn = collections.Counter()
    dyn_samples = {}
    ea = 0
    while ea < len(buf):
        ins = C.decode(rd, ea, mm)
        if ins is None:
            ea += 2
            continue
        if ins.dsr_kind == 1:
            for o in ins.ops:
                if o.kind in (C.K.MEM_DADR, C.K.MEM_BIT):
                    seg = ins.dsr_value & 0xFF
                    daddr = (seg << 16) | (o.value & 0xFFFF)
                    where, addr = mm.resolve(daddr)
                    hist[(seg, where)] += 1
                    samples.setdefault((seg, where), (ins, daddr, addr))
        elif ins.dsr_kind in (2, 3):
            # segment comes from a register / the current DSR: runtime state
            dyn[(ins.dsr_kind, ins.mnem)] += 1
            dyn_samples.setdefault((ins.dsr_kind, ins.mnem), ins)
        ea += ins.size
    for (seg, where), n in sorted(hist.items()):
        ins, daddr, addr = samples[(seg, where)]
        print("  static DSR=%02Xh -> %-4s x%-4d  e.g. %06X: %s  data %06X -> %s %06X"
              % (seg, "CODE" if where == "code" else "DATA", n, ins.ea, ins.mnem,
                 daddr, "ROM" if where == "code" else "RAM", addr))
    for (kind, mnem), n in sorted(dyn.items()):
        ins = dyn_samples[(kind, mnem)]
        what = "DSR from Rd" if kind == 2 else "current DSR"
        print("  dynamic %-12s %-4s x%-4d  e.g. %06X: %s (segment unknown statically)"
              % (what, mnem, n, ins.ea, ins.mnem))


if __name__ == "__main__":
    fw = os.path.join(os.path.dirname(HERE), "_fw")
    for n in ("fx-991ESPLUS.bin", "fx-991CNX_VerC.bin", "fx-991CNCW.bin"):
        p = os.path.join(fw, n)
        if os.path.exists(p):
            scan(p)
