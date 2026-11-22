# -*- coding: utf-8 -*-
"""Compare an IDA listing (tools/ida_dump.py output) with a third party
disassembly text file (disas_txt.py).

Only the instruction boundaries, mnemonic and the *shape* of the operands are
compared (numbers are normalised), because the two tools use different number
formatting and register naming details.
"""

import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import disas_txt

RX_LINE = re.compile(r"^([0-9A-Fa-f]{6})\s+((?:[0-9A-Fa-f]{2}\s+)*[0-9A-Fa-f]{2})\s+(.*)$")


def parse_ida(path):
    """Return {ea: (bytes, text)}"""
    out = {}
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = RX_LINE.match(line.rstrip("\r\n"))
            if not m:
                continue
            ea = int(m.group(1), 16)
            data = bytes.fromhex(m.group(2).replace(" ", ""))
            txt = m.group(3).strip()
            if txt.startswith(".d"):      # data item
                out[ea] = (data, "<data>")
            else:
                out[ea] = (data, txt)
    return out


NUM = re.compile(r"(?<![\w])(-?)(0x[0-9A-Fa-f]+|[0-9A-Fa-f]+h|#[0-9A-Fa-f]+|\b\d+\b)")


NAME_EXPR = re.compile(r"\b(?:loc|sub|word|byte|dword|qword|asc|off|unk|flt|stru|def)_([0-9A-Fa-f]+)(?:\+(-?\d+))?", re.I)


def norm_ops(s):
    s = s.strip()
    s = s.replace("#", " ")
    # "0Fh:07E02h" (CSR:offset) -> 0xF7E02
    s = re.sub(r"\b([0-9A-Fa-f]+)h:0?([0-9A-Fa-f]+)h\b",
               lambda m: str((int(m.group(1), 16) << 16) | int(m.group(2), 16)), s)
    # IDA name expressions -> plain addresses
    def _name(m):
        v = int(m.group(1), 16)
        if m.group(2):
            v += int(m.group(2))
        return str(v)
    s = NAME_EXPR.sub(_name, s)
    s = re.sub(r"([0-9A-Fa-f]+)h\b", lambda m: str(int(m.group(1), 16)), s)
    s = re.sub(r"0x([0-9A-Fa-f]+)", lambda m: str(int(m.group(1), 16)), s)
    s = re.sub(r"\b([0-9A-Fa-f]{2,})\b(?![\[\]\w])", lambda m: str(int(m.group(1), 16)), s)
    s = s.replace("[FP]", "[ER14]").replace("[BP]", "[ER12]")
    s = re.sub(r"\s+", "", s)
    s = s.replace("$", "")
    return s.upper()


def cmp(ida_path, txt_path, limit=30):
    ida = parse_ida(ida_path)
    recs = disas_txt.parse_file(txt_path)
    print("IDA items: %d, vendor records: %d" % (len(ida), len(recs)))
    ok = 0
    bad_mnem = []
    bad_oper = []
    only_vendor = []
    only_ida = []
    for r in recs:
        if r.ea < 0x100:
            continue
        v = ida.get(r.ea)
        if v is None:
            only_vendor.append(r)
            continue
        data, txt = v
        if txt == "<data>":
            bad_mnem.append((r.ea, r.mnemonic, "<data>"))
            continue
        if len(data) != len(r.data):
            bad_mnem.append((r.ea, "%s/%d" % (r.mnemonic, len(r.data)), "%s/%d" % (txt, len(data))))
            continue
        vm = r.mnemonic.upper()
        if vm.startswith("UNRECOGNIZED") or vm.startswith("WRONG"):
            vm = "<undef>"
        parts = txt.split(None, 1)
        im = parts[0].upper() if parts else ""
        iops = parts[1] if len(parts) > 1 else ""
        if vm == "DSR<-":
            if im in ("DSR",):
                ok += 1
            else:
                bad_mnem.append((r.ea, vm, im))
            continue
        if vm == im or (vm == "BC" and im in ("BGE", "BLT", "BGT", "BLE", "BGES", "BLTS",
                                              "BGTS", "BLES", "BNE", "BEQ", "BNV", "BOV",
                                              "BPS", "BNS", "BAL")):
            if norm_ops(r.operands) == norm_ops(iops):
                ok += 1
            else:
                bad_oper.append((r.ea, r.operands, iops))
        else:
            bad_mnem.append((r.ea, vm, im))
    vendor_eas = {r.ea for r in recs}
    for ea in ida:
        if ea not in vendor_eas:
            only_ida.append(ea)
    print("match %d | mnem/len mismatch %d | operand mismatch %d | only vendor %d | only IDA %d"
          % (ok, len(bad_mnem), len(bad_oper), len(only_vendor), len(only_ida)))
    if bad_mnem:
        print("-- mnemonic/length --")
        for e in bad_mnem[:limit]:
            print("   %06X vendor %-14s ida %s" % e)
    if bad_oper:
        print("-- operands --")
        for e in bad_oper[:limit]:
            print("   %06X vendor %-24s ida %s" % e)
    if only_vendor:
        print("-- only vendor (first 10) --")
        for r in only_vendor[:10]:
            print("   %06X %s %s" % (r.ea, r.mnemonic, r.operands))
    return ok, bad_mnem, bad_oper


if __name__ == "__main__":
    ida_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
        os.path.dirname(HERE), "dump1.txt")
    txt_path = sys.argv[2] if len(sys.argv) > 2 else r"C:\UserData\projects\Casio\991cnxROM\991CNX VerC\_disas.txt"
    cmp(ida_path, txt_path)
