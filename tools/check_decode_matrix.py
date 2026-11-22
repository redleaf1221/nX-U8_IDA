# -*- coding: utf-8 -*-
"""Exhaustive decode matrix: test every one of the 65536 halfwords.

This is the position-independent test the linear-sweep checks could not be:

  * a linear sweep desynchronises at the first undefined word, so everything
    after it is compared at the wrong address;
  * an instruction the processor refuses to decode never becomes code, so any
    "is_code" audit cannot see it either (that is how MOV SP,ERm stayed hidden
    while it truncated every function epilogue).

Outputs
  * how many words decode, split by instruction size
  * which mnemonics are reachable (an unreachable one is a decoder bug)
  * the undefined word ranges, so they can be checked against the manual
  * shapes that look like a documented format but decode to nothing

Usage:  python tools/check_decode_matrix.py [--verbose]
"""

import collections
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))

import nxu8_core as core

FILLER = 0x0000        # second word for the 4 byte forms


def decode_word(w):
    raw = bytes([w & 0xFF, (w >> 8) & 0xFF,
                 FILLER & 0xFF, (FILLER >> 8) & 0xFF,
                 0, 0])

    def rd(a, n):
        return raw[a:a + n] if a < len(raw) else None

    return core.decode(rd, 0, None)


def ranges(words):
    """Condense a sorted list of ints into [start, end] ranges."""
    out = []
    for w in words:
        if out and w == out[-1][1] + 1:
            out[-1][1] = w
        else:
            out.append([w, w])
    return out


def main():
    verbose = "--verbose" in sys.argv
    by_size = collections.Counter()
    by_mnem = collections.Counter()
    undefined = []
    odd_size = []

    for w in range(0x10000):
        d = decode_word(w)
        if d is None:
            undefined.append(w)
            continue
        by_size[d.size] += 1
        by_mnem[d.mnem] += 1
        if d.size not in (2, 4):
            odd_size.append((w, d.size, d.mnem))

    total = 0x10000
    print("words decoded : %d / %d  (%.1f%%)"
          % (total - len(undefined), total, 100.0 * (total - len(undefined)) / total))
    print("  size 2 : %d" % by_size[2])
    print("  size 4 : %d" % by_size[4])
    print("  undefined : %d" % len(undefined))
    if odd_size:
        print("  !! unexpected sizes:", odd_size[:8])

    print()
    print("mnemonics reachable: %d / %d"
          % (len(by_mnem), len(core.MNEMONICS) - 1))
    unreachable = [name for i, (name, _f, _c) in enumerate(core.MNEMONICS)
                   if i != 0 and name not in by_mnem]
    if unreachable:
        print("  !! never produced by any word:", unreachable)
    if verbose:
        for name, n in by_mnem.most_common():
            print("     %-8s %5d" % (name, n))

    rs = ranges(undefined)
    print()
    print("undefined word ranges: %d" % len(rs))
    for a, b in rs:
        if a == b:
            print("   %04X" % a)
        else:
            print("   %04X-%04X  (%d words)" % (a, b, b - a + 1))

    # Words that share the high nibble / low nibble pattern of a decoded
    # instruction but decode to nothing are the suspicious ones.
    print()
    print("suspicious: undefined words whose low nibble matches a defined")
    print("instruction with the same high nibble (a missing case in a family)")
    fam = collections.defaultdict(set)
    for w in range(0x10000):
        d = decode_word(w)
        if d is not None:
            fam[w >> 12].add(w & 0xF)
    sus = []
    for w in undefined:
        if (w & 0xF) in fam[w >> 12]:
            sus.append(w)
    print("  count: %d" % len(sus))
    for a, b in ranges(sus):
        if a == b:
            print("   %04X" % a)
        else:
            print("   %04X-%04X" % (a, b))

    return 0


if __name__ == "__main__":
    sys.exit(main())
