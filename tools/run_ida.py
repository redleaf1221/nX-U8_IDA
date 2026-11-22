# -*- coding: utf-8 -*-
"""Run IDA (idalib) headless on a firmware image and execute a script inside.

Usage:
    python run_ida.py <rom> <script.py> [-p nxu16] [-T "nX-U16/100 firmware"]

The script is exec'd with the globals of this module after the database has
been opened and auto-analysis finished.  idc/qexit is not needed.
"""

import os
import sys
import runpy

IDA_DIR = r"C:\Program Files\IDA Professional 9.5"


def main():
    argv = sys.argv[1:]
    if len(argv) < 2:
        print(__doc__)
        return 2
    rom, script = argv[0], argv[1]
    extra = " ".join(argv[2:])

    os.environ.setdefault("IDADIR", IDA_DIR)
    import idapro

    idapro.enable_console_messages(True)
    rc = idapro.open_database(os.path.abspath(rom), True,
                              args=(extra or None))
    print("idalib: open_database rc=%r args=%r" % (rc, extra))
    if rc not in (0, None):
        print("open failed")
        return 1
    try:
        import idc
        print("processor:", idc.get_processor_name())
    except Exception as e:
        print("get_processor_name failed:", e)

    g = {"__name__": "__ida_script__", "__file__": os.path.abspath(script)}
    sys.argv = [script]
    try:
        exec(compile(open(script, "rb").read(), script, "exec"), g)
    except SystemExit:
        pass
    finally:
        idapro.close_database(os.environ.get("NXU8_SAVE") == "1")
    return 0


if __name__ == "__main__":
    sys.exit(main())
