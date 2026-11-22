# -*- coding: utf-8 -*-
"""Standalone checks for nxu8_core: linear decode coverage and comparison with
the third-party disassembly text files (which are NOT authoritative, but a
useful large corpus)."""

import os
import sys
import collections

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)

import nxu8_core as core
import disas_txt

FW = os.path.join(ROOT, "_fw")


def load(path):
    with open(path, "rb") as f:
        return f.read()


def coverage(path):
    buf = load(path)
    mm = core.profile_for_size(len(buf))
    ins, bad = core.decode_buffer(buf, 0, mm)
    print("== %s (%d bytes, profile %s)" % (os.path.basename(path), len(buf), mm.name))
    hist = collections.Counter()
    for i in ins:
        if i is not None:
            hist[i.size] += 1
    print("   instructions: %d  undefined: %d  sizes %s"
          % (len(ins) - bad, bad, dict(hist)))
    ea = 0
    und = []
    for i in ins:
        if i is None:
            und.append(ea)
            ea += 2
        else:
            ea += i.size
    print("   first undefined:", ["%06X" % a for a in und[:10]])
    return ins, und


def compare(rompath, txtpath, show=25):
    """Address-anchored comparison against the third-party listing.

    The comparison must decode at exactly the address the vendor reports.  A
    linear sweep cannot be used as the oracle: one undefined word shifts the
    whole walk by two bytes and every later record is then compared against the
    wrong address.  That is why "MOV SP,ERm" stayed undetected while it
    truncated every function epilogue - the sweep desynchronised before those
    instructions and the mismatch was reported at some unrelated address.
    """
    buf = load(rompath)
    mm = core.profile_for_size(len(buf))

    def rd(a, n):
        if a < 0 or a >= len(buf):
            return None
        chunk = buf[a:a + n]
        return chunk if len(chunk) == n else None

    recs = disas_txt.parse_file(txtpath)
    print("== %s vs %s (%d records)" % (os.path.basename(rompath),
                                        os.path.basename(txtpath), len(recs)))
    ok = 0
    mine_undef = collections.Counter()
    size_bad = collections.Counter()
    mnem_bad = collections.Counter()
    dsr_fold = 0
    for r in recs:
        if r.ea & 1:
            continue
        mine = core.decode(rd, r.ea, mm)
        vmn = r.mnemonic.upper()
        vundef = vmn.startswith("UNRECOGNIZED") or vmn.startswith("WRONG")
        if mine is None:
            if not vundef:
                key = (r.data[:2].hex().upper(), vmn)
                mine_undef[key] += 1
            continue
        # a folded DSR prefix shows up as our instruction starting 2 bytes early
        if getattr(mine, "dsr_kind", 0) and mine.ea == r.ea - 2:
            dsr_fold += 1
            continue
        if vundef:
            continue
        if mine.size != len(r.data):
            size_bad[(r.data[:4].hex().upper(), vmn, mine.mnem)] += 1
            continue
        if vmn == mine.mnem or (mine.mnem == "BC" and vmn.startswith("B")):
            ok += 1
        else:
            mnem_bad[(r.data[:4].hex().upper(), vmn, mine.mnem)] += 1
    print("   match %d | my-undef-where-vendor-decodes %d | size mismatch %d | mnem mismatch %d | dsr folded %d"
          % (ok, sum(mine_undef.values()), sum(size_bad.values()),
             sum(mnem_bad.values()), dsr_fold))
    if not mine_undef:
        print("   OK: every address the vendor decodes is decoded here")
    if mine_undef:
        print("   -- vendor decodes, mine returns None  (missing encodings) --")
        for (b, m), c in mine_undef.most_common(show):
            print("      %-6s x%-4d %s" % (b, c, m))
    if size_bad:
        print("   -- size mismatch --")
        for (b, vm, mm2), c in size_bad.most_common(show):
            print("      %-9s x%-4d vendor %-6s mine %s" % (b, c, vm, mm2))
    if mnem_bad:
        print("   -- mnemonic mismatch --")
        for (b, vm, mm2), c in mnem_bad.most_common(show):
            print("      %-9s x%-4d vendor %-6s mine %s" % (b, c, vm, mm2))


if __name__ == "__main__":
    print("--- coverage ---")
    for n in ("fx-991ESPLUS.bin", "fx-991CNX_VerC.bin", "fx-991CNCW.bin"):
        p = os.path.join(FW, n)
        if os.path.exists(p):
            coverage(p)
    print()
    print("--- vs third party disas ---")
    p = os.path.join(FW, "fx-991CNX_VerC.bin")
    t = r"C:\UserData\projects\Casio\991cnxROM\991CNX VerC\_disas.txt"
    if os.path.exists(p) and os.path.exists(t):
        compare(p, t)
