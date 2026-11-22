# -*- coding: utf-8 -*-
"""Evidence gathering for the data-space / code alias question.

  * histogram of *static* data addresses by DSR segment
  * every access to SEGCON (0xF004) in the data space, with the written value
"""

import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import nxu8_core as C

SEGCON = 0xF004


def scan(path):
    buf = open(path, "rb").read()
    mm = C.profile_for_size(len(buf))
    print("== %s  (%d bytes, profile %s)" % (os.path.basename(path), len(buf), mm.name))

    def rd(a, n):
        return buf[a:a + n] if 0 <= a < len(buf) else None

    seg_hist = collections.Counter()
    segcon = []
    ea = 0
    n = 0
    while ea < len(buf):
        ins = C.decode(rd, ea, mm)
        if ins is None:
            ea += 2
            continue
        n += 1
        # effective data segment for a static access
        for i, o in enumerate(ins.ops):
            if o.kind in (C.K.MEM_DADR, C.K.MEM_BIT):
                seg = ins.dsr_value & 0xFF if ins.dsr_kind == 1 else 0
                daddr = (seg << 16) | (o.value & 0xFFFF)
                seg_hist[seg] += 1
                if (daddr & 0xFFFF) == SEGCON and seg == 0:
                    val = None
                    other = ins.ops[1 - i] if len(ins.ops) > 1 else None
                    if other is not None and other.kind == C.K.IMM:
                        val = other.value
                    elif other is not None and other.kind in (C.K.R,):
                        val = "R%d" % other.reg
                    segcon.append((ins.ea, ins.mnem, "write" if ins.mnem == "ST" else "read", val))
                elif (daddr & 0xFFFF) == SEGCON:
                    segcon.append((ins.ea, ins.mnem, "seg%02X" % seg, o.value))
        ea += ins.size

    print("  instructions: %d" % n)
    print("  static data accesses by DSR segment:",
          dict(sorted(seg_hist.items())))
    print("  SEGCON (0x%04X) accesses: %d" % (SEGCON, len(segcon)))
    for ea2, mnem, kind, val in segcon[:12]:
        print("    %06X  %-4s %-6s %s" % (ea2, mnem, kind, val))


if __name__ == "__main__":
    fw = os.path.join(os.path.dirname(HERE), "_fw")
    for name in ("fx-991ESPLUS.bin", "fx-991CNX_VerC.bin", "fx-991CNCW.bin",
                 "fx-999CNCW.bin", "fx-880BTG.bin"):
        p = os.path.join(fw, name)
        if os.path.exists(p):
            scan(p)
