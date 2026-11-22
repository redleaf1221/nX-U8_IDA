# -*- coding: utf-8 -*-
"""The SFR map baked into the CasioEmuMsvc sources.

Every peripheral of the emulator registers its registers with

    region_X.Setup(0xF00A, 1, "ClockGenerator/FCON", this, ...);

i.e. an address, a byte size and a ``Peripheral/REGISTER`` path.  That is a
second, independent description of the special function registers - the one
the emulator actually implements - and it covers registers the LAPIS DCL
files do not document (the LCD controller, the solar panel, the key matrix).

This module scrapes that map so it can be merged with the DCL one.

Usage:
    python tools/sym_emu_sfr.py [--json]
"""

import os
import re
import sys

DEFAULT_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                            "..", "..", "CasioEmuMsvc", "CasioEmuMsvc", "src")

_SETUP = re.compile(
    r"Setup\s*\(\s*(0[xX][0-9A-Fa-f]+)\s*,\s*([^,]+?)\s*,\s*\"([^\"]+)\"", re.S)

_SIZE_LIT = re.compile(r"^(?:0[xX][0-9A-Fa-f]+|\d+)$")


def scrape(root=None):
    """Return ``[(addr, size, "Peripheral/NAME", file)]`` sorted by address.

    ``size`` is an int when the source uses a literal and stays a string when
    the size is computed at run time (``mask_len`` and friends).
    """
    root = os.path.abspath(root or DEFAULT_ROOT)
    out = []
    for dirpath, _dirnames, filenames in os.walk(root):
        for fn in filenames:
            if not fn.endswith((".cpp", ".hpp", ".h")):
                continue
            path = os.path.join(dirpath, fn)
            with open(path, encoding="utf-8", errors="replace") as f:
                text = f.read()
            for m in _SETUP.finditer(text):
                addr = int(m.group(1), 16)
                raw_size = m.group(2).strip()
                size = int(raw_size, 0) if _SIZE_LIT.match(raw_size) else raw_size
                out.append((addr, size, m.group(3),
                            os.path.relpath(path, root).replace("\\", "/")))
    out.sort(key=lambda r: (r[0], str(r[1]), r[2]))
    return out


def sfr_names(root=None):
    """``{addr: (size, name, file)}`` keeping the first name registered."""
    table = {}
    for addr, size, name, src in scrape(root):
        table.setdefault(addr, (size, name, src))
    return table


def main(argv):
    import json
    rows = scrape(argv[1] if len(argv) > 1 else None)
    if "--json" in argv:
        print(json.dumps([{"addr": a, "size": s, "name": n, "file": f}
                          for a, s, n, f in rows], indent=1))
        return 0
    print("%d SFR registrations" % len(rows))
    for a, s, n, f in rows:
        print("%05X %-10s %-44s %s" % (a, s, n, f))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
