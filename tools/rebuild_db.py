# -*- coding: utf-8 -*-
"""Rebuild an nX-U8/U16 database from the firmware image, reproducibly.

    python tools/rebuild_db.py <rom> <out.i64> [--plan symbols/plan-X.json]
                               [--no-apply] [--verify]

Steps, all deterministic:
  1. open the image with the matching loader (``-T`` format), full auto-analysis
  2. apply the symbol plan (names, comments, SFR struct/regions, vector slots)
  3. save the database
  4. optional verification dump (functions, names, call/jump table targets)

Run it with IDA's own python (``conda run -n idapython python ...``).
"""

import io
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
IDA_DIR = r"C:\Program Files\IDA Professional 9.5"

FORMATS = {".u8": "nX-U8/100 firmware", ".u16": "nX-U16/100 firmware"}


def guess_format(path, size):
    ext = os.path.splitext(path)[1].lower()
    if ext in FORMATS:
        return FORMATS[ext]
    return "nX-U8/100 firmware" if size <= 0x20000 else "nX-U16/100 firmware"


def run(rom, out, plan, apply_, verify):
    os.environ.setdefault("IDADIR", IDA_DIR)
    import idapro

    idapro.enable_console_messages(False)
    fmt = guess_format(rom, os.path.getsize(rom))
    args = '-T"%s"' % fmt
    rc = idapro.open_database(os.path.abspath(rom), True, args=args)
    print("open rc=%r args=%r" % (rc, args))
    if rc not in (0, None):
        return 1

    import ida_funcs
    import ida_name
    print("after analysis: functions=%d names=%d"
          % (ida_funcs.get_func_qty(), ida_name.get_nlist_size()))

    if apply_ and plan and os.path.exists(plan):
        s = os.path.join(HERE, "apply_symbols.py")
        argv = ["apply_symbols.py", "--", "--plan", plan, "--apply"]
        old = sys.argv[:]
        sys.argv = argv
        try:
            g = {"__name__": "__main__", "__file__": s}
            exec(compile(open(s, "rb").read(), s, "exec"), g)
        finally:
            sys.argv = old
        print("after apply: functions=%d names=%d"
              % (ida_funcs.get_func_qty(), ida_name.get_nlist_size()))

    if verify:
        import ida_bytes
        for i in range(11):
            w = ida_bytes.get_word(0x2E46 + 2 * i)
            tgt = 0x10000 | w
            f = ida_funcs.get_func(tgt)
            import idautils
            crefs = sum(1 for _ in idautils.CodeRefsTo(tgt, 0))
            print("  table[%2d] -> %06X func=%-6s crefs=%d %s"
                  % (i, tgt, ("%06X" % f.start_ea) if f else "-", crefs,
                     ida_name.get_name(f.start_ea) if f else ""))

    saved = False
    try:
        import ida_loader
        saved = bool(ida_loader.save_database(os.path.abspath(out), 0))
        print("save_database(idc/loader) ->", saved)
    except Exception as e:
        print("ida_loader.save_database failed:", e)
    if not saved:
        try:
            import idc
            saved = bool(idc.save_database(os.path.abspath(out), 0))
            print("idc.save_database ->", saved)
        except Exception as e:
            print("idc.save_database failed:", e)
    if saved:
        print("saved", out)
    else:
        print("could not save to", out)
    idapro.close_database(False)
    return 0


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    rom, out = argv[1], argv[2]
    plan = os.path.join(REPO, "symbols",
                        "plan-%s.json" % os.path.splitext(os.path.basename(rom))[0])
    apply_ = "--no-apply" not in argv
    verify = "--verify" in argv
    if "--plan" in argv:
        plan = argv[argv.index("--plan") + 1]
    return run(rom, out, plan, apply_, verify)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
