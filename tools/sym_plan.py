# -*- coding: utf-8 -*-
"""Build the symbol plan for one nX-U8/U16 firmware image.

The plan is the single reviewable artefact that ``apply_symbols.py`` consumes.
It merges four sources, resolves conflicts by an explicit priority, and keeps
every losing candidate so the decision can be audited (and reversed).

Sources
-------
  tags    tags.json / tags_new.json from the community (name + comment +
          parameter list).  Highest priority for both code and data: the names
          were researched on this exact ROM and carry bit level documentation.
  dcl     LAPIS device definition.  Canonical SFR register names with their
          bit names and read/write masks, plus the interrupt vector slot names.
  emu     CasioEmuMsvc ``MMURegion::Setup(addr, size, "Peripheral/NAME")``.
          Fills the registers the DCL does not describe (LCD controller, VRAM,
          BCD coprocessor, UART, port 1).
  labels  CasioEmuMsvc ``labels.txt`` as shipped with the decompiler tooling.
          Code labels for the standard library / graphics primitives.

Usage:
    python tools/sym_plan.py                 # writes symbols/plan-<rom>.json
    python tools/sym_plan.py --print         # dump the merged table
"""

import hashlib
import json
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import sym_sources as S
import sym_emu_sfr as E

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.abspath(os.path.join(HERE, ".."))
CASIO = os.path.abspath(os.path.join(REPO, ".."))

ROM_NAME = "fx-991CNX_VerC"
ROM_SIZE = 0x40000
DATA_BASE = S.DATA_BASE

# labels.txt ships with the decompiler tooling as ``991cnx_vf/labels.txt`` -
# that is *VerF*, not the image we are naming.  Proof: its ``_start`` entry is
# 0x946A, while VerC's reset vector holds 0x93FE and VerF's holds 0x946A.  The
# labels are therefore address translated into VerC by unique code-byte match
# before use (see translate_labels); a label that cannot be placed uniquely is
# dropped instead of being applied to the wrong address.
ROM_VERC = os.path.join(REPO, "_fw", "fx-991CNX_VerC.bin")
ROM_VERF = os.path.join(CASIO, "991cnxROM", "991CNX VerF", "rom.bin")
LABEL_MATCH_WINDOW = 16
LABEL_MATCH_MIN = 8

# The device is ML620906 "CASIO Classwiz X": [TARGET] GROUP=Casio Classwiz I in
# the .TRG, and the ROM itself agrees (see README 4.8).
DCL_PATH = os.path.join(CASIO, "ML620906.DCL")           # Casio annotated variant
DCL_LAPIS = os.path.join(CASIO, "u8dev", "Target_definitions", "Dcl",
                         "ML620906.DCL")
TRG_PATH = os.path.join(CASIO, "u8dev", "Target_definitions", "Trg",
                        "ML620906.TRG")
TAGS_PATH = os.path.join(CASIO, "991cnxROM", "991CNX VerC", "tags_new.json")
LABELS_PATH = os.path.join(CASIO, "RADC-Decompiler", "991cnx_vf", "labels.txt")
# curated export of one analysed database (functions, labels, tables with their
# extent); the analyst's own output, so it outranks every automatic source
IDA_SYMBOLS_PATH = os.path.join(CASIO, "workspace",
                                "fx-991CNX_VerC.ida_symbols.json")

# Priority: bigger wins.  Kept data-driven in one place so a different policy
# is a one line change and the report shows what would change.
PRIO = {"ida": 50, "tags": 40, "dcl": 30, "labels": 25, "emu": 20}

# Registers the emulator only implements for the TI MathPrint branch of
# Chipset::ConstructClockGenerator and TimerBaseCounter (0xF002/0xF003
# FCON0/FCON1, 0xF060 LTBR, 0xF062 LTBADJ, 0xF064 LTBINT); they do not exist on
# a Casio part - the ROM touches 0xF006/0xF00C instead.
EMU_BLACKLIST = {0xF002, 0xF003, 0xF060, 0xF062, 0xF064}

MAX_COMMENT = 900

# The LCD frame buffer is 64 rows x 32 bytes = 0x800 bytes at 0xF800 (emulator:
# ``RowBufferSize() = (N_ROW + 1) * ROW_SIZE`` with N_ROW=63, ROW_SIZE=32 for
# HW_CLASSWIZ; the community tags file says ``uint8_t[0x800]`` too).
#
# Row 0 is *not* pixels: it is the status indicator row.  The firmware writes
# whole bytes there (``Graph_SetShiftAlphaSto`` stores 0/1 at 0xF800, 0xF801,
# 0xF803; ``Graph_ClearNonStatuSign`` at 0xF800/0xF801/0xF803/0xF811/0xF812/
# 0xF815), so a pixel editor that blits into the buffer would light up the
# indicators.  Rows 1..63 are the 192x63 dot matrix (63 rows x 24 significant
# bytes, padded to 32).  That is why this is one struct with named indicators
# and a separate ``pixels`` member, not one opaque array.
REGIONS = [{
    "space": "data", "off": 0xF800, "size": 0x800,
    "name": "SFR_ScreenVRAM", "struct": "screen_vram_t", "pixels_off": 0x20,
    "members": [
        (0x00, "shift_sign", "S indicator"),
        (0x01, "alpha_sign", "A indicator"),
        (0x02, "unknown_02", ""),
        (0x03, "sto_sign", "STO indicator"),
        (0x11, "down_sign", "down arrow"),
        (0x12, "up_sign", "up arrow"),
        (0x15, "pause_sign", "pause"),
    ],
    "comment":
        "LCD frame buffer = status indicator row (0x00..0x1F) + pixel rows "
        "1..63 (192x63 dot matrix, 24 significant bytes per row, padded to 32).\n"
        "The indicator bytes are whole-byte on/off flags, not pixels: writing "
        "into the pixel area must not touch them.\n"
        "The row blit copies 64 rows unconditionally, so the firmware re-applies "
        "the flags after every render (Graph_SetShiftAlphaSto).\n"
        "0xFFEE / 0xFFF6 are written by print_product_name and diag_checksum.",
}]


# --------------------------------------------------------------------------
def clean_name(raw):
    """Turn a source name into something IDA accepts, plus its alias.

    ``SFR_ScreenVRAM  (ShiftSign)`` -> (``SFR_ScreenVRAM``, ``ShiftSign``)
    """
    name = (raw or "").strip()
    alias = None
    m = re.match(r"^(.*?)\s*\(([^()]{1,40})\)\s*$", name)
    if m and m.group(1).strip():
        name, alias = m.group(1).strip(), m.group(2).strip()
    name = re.sub(r"[^A-Za-z0-9_.$@?]", "_", name)
    name = re.sub(r"_+", "_", name).strip("_")
    if name and name[0].isdigit():
        name = "_" + name
    return name, alias


def split_emu_name(path):
    """``Peripheral/Screen/Buffer`` -> (``Screen_Buffer``, ``Screen``, ``Buffer``).

    The first path component is the source directory, not a peripheral, so it is
    dropped.  The peripheral prefix always stays: the emulator's leaf names are
    generic ("Buffer", "Data", "Status") and only make sense with it.
    """
    parts = [p for p in (path or "").split("/") if p and p not in ("Peripheral", "Chipset")]
    if not parts:
        return "", "", ""
    leaf = parts[-1]
    parent = "_".join(parts[:-1])
    if re.match(r"^[0-9A-Fa-f]{3,4}$", leaf):
        return "", parent, leaf          # bare address, carries no name
    if parent and leaf.upper().startswith(parent.upper()):
        return leaf, parent, leaf        # BCD/BCDCMD -> BCDCMD
    name = (parent + "_" + leaf) if parent else leaf
    return name, parent, leaf


def sha(path):
    try:
        with open(path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()[:16]
    except OSError:
        return None


class Plan(object):
    def __init__(self):
        self.sym = {}        # (space, off) -> dict

    def add(self, space, off, raw_name, comment, source, kind="", alias=None):
        name, paren_alias = clean_name(raw_name)
        if not name:
            return
        alias = alias or paren_alias
        comment = (comment or "").strip()
        key = (space, off)
        cur = self.sym.get(key)
        cand = {"name": name, "comment": comment, "source": source,
                "prio": PRIO[source], "kind": kind, "alias": alias}
        if cur is None:
            self.sym[key] = cand
            return
        if name == cur["name"]:
            # same name: merge the documentation, keep the higher priority tag
            if comment and comment not in cur["comment"]:
                cur["comment"] = (cur["comment"] + "\n" + comment).strip() \
                    if cur["comment"] else comment
            if cand["prio"] > cur["prio"]:
                cur["source"] = source
            return
        if cand["prio"] > cur["prio"]:
            cand["also"] = cur.get("also", []) + [
                {"name": cur["name"], "source": cur["source"],
                 "alias": cur["source"] == source}]
            if cur["comment"] and cur["comment"] not in comment:
                cand["comment"] = (comment + "\n" + cur["comment"]).strip() \
                    if comment else cur["comment"]
            self.sym[key] = cand
        else:
            cur.setdefault("also", []).append(
                {"name": name, "source": source,
                 "alias": source == cur["source"]})


# --------------------------------------------------------------------------
def translate_labels():
    """Map the VerF ``labels.txt`` addresses onto VerC.

    Returns ``([(verc_addr, name, note)], [skipped])``.  A label is accepted
    only when the code bytes at its address occur exactly once in VerC; a
    repeated or absent pattern is dropped, never guessed.
    """
    try:
        c = open(ROM_VERC, "rb").read()
        f = open(ROM_VERF, "rb").read()
    except OSError as e:
        return [], [("io", str(e))]
    out, skipped = [], []
    for addr, name, cmt in S.parse_labels_txt(LABELS_PATH):
        placed = None
        for w in (LABEL_MATCH_WINDOW, 12, 10, LABEL_MATCH_MIN):
            if addr + w > len(f):
                continue
            needle = f[addr:addr + w]
            hits = [o for o in range(0, len(c) - w + 1, 2)
                    if c[o:o + w] == needle]
            if len(hits) == 1:
                placed = (hits[0], w)
                break
            if len(hits) > 1:
                skipped.append((addr, name, "%d matches at window %d"
                                % (len(hits), w)))
                break
        if placed is None:
            if not any(s[0] == addr for s in skipped):
                skipped.append((addr, name, "not present in VerC"))
            continue
        out.append((placed[0], name,
                    "labels.txt@VerF %06X (window %d)" % (addr, placed[1])))
    return out, skipped


def build():
    dcl = S.parse_dcl(DCL_PATH)
    trg = S.parse_trg(TRG_PATH)
    tags = S.parse_tags(TAGS_PATH)
    labels, label_skipped = translate_labels()
    emu = E.sfr_names()

    plan = Plan()
    notes = []

    # ---- curated database export (highest priority) ----------------------
    ida_syms = []
    if os.path.exists(IDA_SYMBOLS_PATH):
        ida_syms = S.parse_ida_symbols(IDA_SYMBOLS_PATH)
        for s in ida_syms:
            space = "code" if s["ea"] < DATA_BASE else "data"
            off = s["ea"] if space == "code" else s["ea"] - DATA_BASE
            cmt = s["comment"]
            if s["count"]:
                extra = "%d x %s" % (s["count"], s["elem"] or "entry")
                cmt = (cmt + "\n" + extra).strip() if cmt else extra
            plan.add(space, off, s["name"], cmt, "ida", kind=s["kind"])
            e = plan.sym.get((space, off))
            if e is not None and e["source"] == "ida":
                for k in ("size", "count", "elem", "split", "loader"):
                    if s.get(k) is not None:
                        e[k] = s[k]

    # ---- data space: tags (RAM + SFR), DCL SFRs, emulator SFRs -----------
    tag_sfr = 0
    for bus, addr, name, comment, params, key in tags:
        if bus != "ram":
            continue
        if params:
            comment = (comment + "\nparams: " + params).strip()
        plan.add("data", addr, name, comment, "tags",
                 kind="label_ram" if addr < 0xD000 else "sfr")
        if addr >= 0xF000:
            tag_sfr += 1

    for addr, rec in sorted(dcl.sfr.items()):
        parts = []
        bits = dcl.bits_of(addr)
        if bits:
            parts.append("bits: " + " ".join("[%d]%s" % (b, n)
                                            for b, n in sorted(bits.items())))
        acc = dcl.access.get(rec["name"])
        if acc:
            rmask, wmask, mode = acc
            parts.append("access: %s read=%s write=%s" %
                         (mode, ("0x%02X" % rmask) if rmask is not None else "-",
                          ("0x%02X" % wmask) if wmask is not None else "-"))
        if rec["aliases"]:
            parts.append("aka: " + ", ".join(rec["aliases"]))
        plan.add("data", addr, rec["name"], rec["comment"], "dcl", kind="sfr")
        if parts:
            key = ("data", addr)
            e = plan.sym.get(key)
            if e is not None:
                if e["source"] == "dcl":
                    e["comment"] = (e["comment"] + "\n" + "\n".join(parts)).strip()
                elif "\n".join(parts) not in e["comment"]:
                    e.setdefault("doc", []).append("\n".join(parts))

    # The emulator names registers by leaf ("Control", "Mode1", "Status"), which
    # is meaningless on its own; the peripheral prefix is kept so the names read
    # as ``Screen_Buffer`` / ``Uart0_Baud`` instead of ``Buffer`` / ``Baud``.
    for addr, (size, name, src) in sorted(emu.items()):
        if addr in EMU_BLACKLIST:
            continue
        # keep only the special function area (the emulator also registers a
        # couple of plain memory windows such as BatteryBackedRAM)
        if not (0xF000 <= addr <= 0xFFFF):
            continue
        full, parent, leaf = split_emu_name(name)
        if not full or leaf[:1].isdigit():
            continue                     # e.g. "0xF310*1" carries no name
        plan.add("data", addr, full, "CasioEmuMsvc: " + name, "emu", kind="sfr")

    # ---- code space ------------------------------------------------------
    for bus, addr, name, comment, params, key in tags:
        if bus != "rom":
            continue
        if params:
            comment = (comment + "\nparams: " + params).strip()
        plan.add("code", addr, name, comment, "tags", kind=key.split("_")[0])

    for addr, name, note in labels:
        plan.add("code", addr, name, note, "labels", kind="label")

    # ---- interrupt vector slots (slot word, not the handler) -------------
    # Layout per the DCL: 0x00..0x7F are the interrupt vectors (only 0x08..0x2A
    # are documented for ML620906), 0x80..0xFF is the SWI vector area
    # (``SWI_VECTOR 00080H,000FFH``) so the SWI slot number is architectural and
    # does not depend on what the word contains.
    vectors = []
    for slot in range(0, 0x100, 2):
        nm = dcl.vectors.get(slot)
        if slot >= 0x80:
            entry = {"slot": slot, "dcl": None, "hw": True,
                     "slot_name": "vec_swi%d" % ((slot - 0x80) // 2)}
        elif slot in (0x00, 0x02, 0x04, 0x06):
            entry = {"slot": slot, "dcl": None, "hw": True,
                     "slot_name": {0: "sp_init", 2: "vec_reset",
                                   4: "vec_brk", 6: "vec_nmice"}[slot]}
        else:
            entry = {"slot": slot, "dcl": nm[0] if nm else None, "hw": False,
                     "slot_name": ("vec_" + nm[0].lower()) if nm else
                                   ("vec_%02X" % slot)}
        if entry["dcl"]:
            # A slot that owns a *unique* handler may name it: 17 of the slots
            # here share one RTI stub, and naming that stub after a peripheral
            # would be wrong, so the apply step checks the target's refcount.
            entry["handler_name"] = entry["dcl"].lower() + "_handler"
            entry["handler_why"] = entry["dcl"]
        vectors.append(entry)


    # ---- statistics / conflicts ------------------------------------------
    used = {}
    duplicates = []
    for (space, off), e in sorted(plan.sym.items()):
        used.setdefault(e["name"], []).append((space, off))
    for name, where in sorted(used.items()):
        if len(where) > 1:
            duplicates.append({"name": name,
                               "where": ["%s:%04X" % (s, o) for s, o in where]})

    stats = {
        "code_symbols": sum(1 for (s, _) in plan.sym if s == "code"),
        "data_symbols": sum(1 for (s, _) in plan.sym if s == "data"),
        "sfr_symbols": sum(1 for (s, o) in plan.sym if s == "data" and o >= 0xF000),
        "ram_symbols": sum(1 for (s, o) in plan.sym if s == "data" and o < 0xF000),
        "tag_sfr_entries": tag_sfr,
        "duplicate_names": len(duplicates),
        "conflicts": sum(1 for e in plan.sym.values()
                        if any(not a.get("alias") for a in e.get("also", []))),
        "aliases": sum(1 for e in plan.sym.values()
                       if any(a.get("alias") for a in e.get("also", []))),
        "labels_used": len(labels),
        "labels_skipped": len(label_skipped),
    }
    return plan, vectors, stats, duplicates, notes, label_skipped


def main(argv):
    plan, vectors, stats, duplicates, notes, label_skipped = build()
    as_json = [{
        "space": space, "off": off,
        "ea": off if space == "code" else DATA_BASE + off,
        "name": e["name"], "source": e["source"], "kind": e["kind"],
        "alias": e.get("alias"),
        "size": e.get("size"), "count": e.get("count"),
        "elem": e.get("elem"), "split": e.get("split"),
        "loader": e.get("loader"),
        "comment": (e["comment"] + ("\n" + "\n".join(e["doc"]) if e.get("doc")
                                    else ""))[:MAX_COMMENT],
        "also": e.get("also", []),
    } for (space, off), e in sorted(plan.sym.items())]

    out = {
        "rom": ROM_NAME, "size": ROM_SIZE,
        "sources": {
            "dcl": {"path": DCL_PATH, "sha": sha(DCL_PATH),
                    "target": S.parse_dcl(DCL_PATH).target.split("\t")[0].strip()},
            "dcl_lapis": {"path": DCL_LAPIS, "sha": sha(DCL_LAPIS)},
            "trg": {"path": TRG_PATH, "sha": sha(TRG_PATH)},
            "tags": {"path": TAGS_PATH, "sha": sha(TAGS_PATH)},
            "labels": {"path": LABELS_PATH, "sha": sha(LABELS_PATH)},
            "ida": {"path": IDA_SYMBOLS_PATH, "sha": sha(IDA_SYMBOLS_PATH),
                    "symbols": sum(1 for e in plan.sym.values()
                                   if e["source"] == "ida")},
            "emu": {"path": "CasioEmuMsvc/CasioEmuMsvc/src", "sha": None},
        },
        "priority": PRIO,
        "stats": stats,
        "symbols": as_json,
        "vectors": vectors,
        "regions": [{"space": r["space"], "off": r["off"], "size": r["size"],
                     "ea": (r["off"] if r["space"] == "code"
                            else DATA_BASE + r["off"]),
                     "name": r["name"], "comment": r["comment"],
                     "struct": r.get("struct"),
                     "pixels_off": r.get("pixels_off"),
                     "members": r.get("members", [])}
                    for r in REGIONS],
        "duplicates": duplicates,
        "labels_skipped": [{"verf": a, "name": n, "why": w}
                            for a, n, w in label_skipped],
    }

    outdir = os.path.join(REPO, "symbols")
    os.makedirs(outdir, exist_ok=True)
    path = os.path.join(outdir, "plan-%s.json" % ROM_NAME)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(out, f, ensure_ascii=False, indent=1)
    print("wrote %s" % path)
    print("code=%d data=%d (sfr=%d ram=%d) conflicts=%d aliases=%d dup-names=%d "
          "labels=%d/%d skipped"
          % (stats["code_symbols"], stats["data_symbols"], stats["sfr_symbols"],
             stats["ram_symbols"], stats["conflicts"], stats["aliases"],
             stats["duplicate_names"], stats["labels_used"],
             stats["labels_used"] + stats["labels_skipped"]))
    if "--print" in argv:
        for e in as_json:
            print("%s %06X %-42s %-7s %s" % (e["space"], e["ea"], e["name"],
                                             e["source"],
                                             (e["also"] and
                                              "aka " + ",".join(a["name"] for a in e["also"]) or "")))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
