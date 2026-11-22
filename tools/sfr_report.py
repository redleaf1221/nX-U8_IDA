# -*- coding: utf-8 -*-
"""Compare the SFR naming sources against what the firmware actually touches.

Input: a list of ``ADDR:count`` pairs (addresses 0x0F000 based, i.e. the data
segment offset, not the IDA address) produced by the IDA side, e.g.

    python tools/sfr_report.py F000:1,F004:2,...

Sources compared:
    DCL Casio ML620906   (workspace root, annotated for "CASIO Classwiz X")
    DCL LAPIS ML620906   (u8dev/Target_definitions)
    CasioEmuMsvc SFR     (scraped MMURegion.Setup registrations)
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sym_sources as S
import sym_emu_sfr as E

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "..", ".."))
DCL_CASIO = os.path.join(ROOT, "ML620906.DCL")
DCL_LAPIS = os.path.join(ROOT, "u8dev", "Target_definitions", "Dcl", "ML620906.DCL")


def load_sources():
    return {
        "casio": S.parse_dcl(DCL_CASIO),
        "lapis": S.parse_dcl(DCL_LAPIS),
        "emu": E.sfr_names(),
    }


def name_of(src, addr):
    if src == "emu":
        rec = SRC["emu"].get(addr)
        return rec[1] if rec else ""
    return SRC[src].sfr.get(addr, {}).get("name", "")


SRC = {}


def main(argv):
    global SRC
    SRC = load_sources()
    refs = argv[1] if len(argv) > 1 else ""
    print("%-7s %4s %-20s %-20s %-38s" %
          ("addr", "refs", "DCL Casio 906", "DCL LAPIS 906", "CasioEmuMsvc SFR"))
    named = {"casio": 0, "lapis": 0, "emu": 0, "any": 0}
    rows = []
    for tok in refs.split(","):
        if ":" not in tok:
            continue
        a, n = tok.split(":")
        off = int(a, 16)
        n = int(n)
        c, l, e = name_of("casio", off), name_of("lapis", off), name_of("emu", off)
        rows.append((off, n, c, l, e))
        for k, v in (("casio", c), ("lapis", l), ("emu", e)):
            if v:
                named[k] += 1
        if c or l or e:
            named["any"] += 1
    for off, n, c, l, e in sorted(rows):
        print("0x%04X %5d %-20s %-20s %-38s" % (off, n, c, l, e))
    tot = len(rows)
    print("\n%d referenced SFR bytes; named by DCL/Casio=%d DCL/LAPIS=%d "
          "emulator=%d any=%d" % (tot, named["casio"], named["lapis"],
                                  named["emu"], named["any"]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
