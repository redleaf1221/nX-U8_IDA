# -*- coding: utf-8 -*-
"""Apply a symbol plan to the open IDA database (IDAPython).

The plan comes from ``tools/sym_plan.py``; this script only writes it into the
database and reports what it found.  Default is a dry run (``--dry-run``); pass
``--apply`` to modify the database.

Policy, in the order it is evaluated for every planned symbol:

  1. an existing name that is *not* auto generated is never overwritten - it is
     reported as ``kept`` and the plan value is shown, so a human can decide;
  2. a code symbol that falls inside a function body becomes an in-function
     label (that is what the community file often means: an alternate entry);
  3. a code symbol on data, or a data symbol on code, is reported and skipped -
     silently forcing it would paper over a decode problem;
  4. duplicate names get a ``_<addr>`` suffix for the later address, because
     IDA would otherwise invent ``name_1`` in an order nobody can predict.

Comments are written as repeatable comments so they survive a re-analysis.

Usage (inside IDA):
    run apply_symbols.py -- --plan symbols/plan-fx-991CNX_VerC.json [--apply]
"""

import json
import os
import re
import sys

import ida_bytes
import ida_funcs
import ida_idaapi
import ida_name
import ida_segment
import ida_ua
import ida_xref
import idc

DATA_BASE = 0x01000000


# --------------------------------------------------------------------------
AUTO = (r"^(sub|loc|byte|word|dword|qword|unk|off|asc|str|stru|def|flt|dbl|"
        r"nullsub|func|j|lab|data|algn)_[0-9A-Fa-f]+$")


def is_auto(name):
    if not name:
        return True
    if re.match(AUTO, name):
        return True
    if name.startswith("vec_"):
        # every vec_* name comes from the loader's slot labelling
        return True
    if name in ("unused_isr", "sp_init", "reset", "brk", "nmice"):
        return True
    return False


def code_state(ea):
    f = ida_funcs.get_func(ea)
    flags = ida_bytes.get_flags(ea)
    is_code = idc.is_code(flags)
    if f is not None and f.start_ea == ea:
        return "func_start"
    if f is not None:
        return "in_func"
    if is_code:
        return "code_free"
    if ida_bytes.is_unknown(flags):
        return "undefined"
    return "data"


def set_name(ea, name):
    return ida_name.set_name(ea, name,
                             ida_name.SN_FORCE | ida_name.SN_NOWARN | ida_name.SN_NOCHECK)


def set_cmt(ea, text):
    if not text:
        return False
    old = ida_bytes.get_cmt(ea, 1) or ""
    if old == text:
        return False
    return ida_bytes.set_cmt(ea, text, 1)


def build_region_struct(spec):
    """C text for a region struct, gaps filled so the layout is explicit."""
    members = sorted(spec["members"], key=lambda m: m[0])
    px = spec["pixels_off"]
    lines = ["struct %s {" % spec["struct"]]
    cur = 0
    for off, name, cmt in members:
        if off > cur:
            lines.append("  _BYTE gap_%02X[%d];" % (cur, off - cur))
        lines.append("  _BYTE %s;%s" % (name, ("  // +0x%02X %s" % (off, cmt))
                                        if cmt else ""))
        cur = off + 1
    if cur < px:
        lines.append("  _BYTE gap_%02X[%d];" % (cur, px - cur))
    lines.append("  _BYTE pixels[%d];  // +0x%02X .. 192x63 dot matrix"
                 % (spec["size"] - px, px))
    lines.append("};")
    return "\n".join(lines)


def apply_region(r, apply_):
    """Make the region one item; returns the (start, end, name) tuple."""
    import ida_typeinf
    ea, size = r["ea"], r["size"]
    text = None
    if r.get("struct"):
        text = build_region_struct(r)
        print("  struct %s:" % r["struct"])
        for line in text.splitlines()[1:-1]:
            print("    " + line.strip())
    if not apply_:
        return (ea, ea + size, r["name"])

    # names inside the range must go: a multi byte item cannot be created over
    # them, and IDA cannot name an address inside one.  With a struct they come
    # back as members; without one they only survive in the comment.
    folded = []
    for a in range(ea, ea + size):
        nm = ida_name.get_name(a)
        if nm and a != ea:
            folded.append((a, nm))
            ida_name.set_name(a, "", ida_name.SN_NOWARN)
        if a != ea:
            if ida_bytes.get_cmt(a, 1):
                ida_bytes.set_cmt(a, "", 1)
            if ida_bytes.get_cmt(a, 0):
                ida_bytes.set_cmt(a, "", 0)
    if folded:
        print("  folds %d name(s) into the region: %s"
              % (len(folded), ", ".join("%+05X %s" % (a - ea, n)
                                        for a, n in folded)))

    ok = False
    if text:
        til = ida_typeinf.get_idati()
        probe = ida_typeinf.tinfo_t()
        if not (probe.get_named_type(til, r["struct"]) and
                probe.get_size() == size):
            err = ida_typeinf.parse_decls(til, text, None,
                                          ida_typeinf.HTI_PAKDEF)
            if err:
                print("  !! struct parse failed (%d errors), falling back to a "
                      "byte array" % err)
        if idc.SetType(ea, "%s %s" % (r["struct"], r["name"])):
            ok = True
    if not ok:
        ida_bytes.del_items(ea, ida_bytes.DELIT_SIMPLE, size)
        if ida_bytes.create_data(ea, idc.FF_BYTE, size, ida_idaapi.BADADDR):
            set_name(ea, r["name"])
            ok = True
    if ok:
        set_name(ea, r["name"])
        idc.set_cmt(ea, r["comment"], 0)
    else:
        print("  !! could not create the item at %06X" % ea)
    return (ea, ea + size, r["name"])


def main():
    args = sys.argv[sys.argv.index("--") + 1:] if "--" in sys.argv else sys.argv[1:]
    plan_path = None
    apply_ = False
    force = False
    for i, a in enumerate(args):
        if a == "--plan":
            plan_path = args[i + 1]
        elif a == "--apply":
            apply_ = True
        elif a == "--force":
            force = True
    if not plan_path:
        print("usage: --plan <plan.json> [--apply]")
        return 1
    with open(plan_path, encoding="utf-8") as f:
        plan = json.load(f)

    # ---- memory regions (one object, e.g. the LCD frame buffer) ----------
    # Must run *before* the symbol pass: turning the range into one item
    # replaces the byte items, and the names/comments are (re)applied after.
    regions = []
    for r in plan.get("regions", []):
        print("region %06X..%06X %s (%d bytes, %s)"
              % (r["ea"], r["ea"] + r["size"], r["name"], r["size"],
                 r.get("struct") or "byte array"))
        regions.append(apply_region(r, apply_))

    # ---- curated tables: expand them into their code targets --------------
    # A table documented in the curated export ("count" + "elem: u16
    # seg-relative") is the only structural evidence for the functions that are
    # reachable *only* through it.  The processor resolves the tables whose
    # bound is a CMP in the block; the rest are impossible to size from the code
    # alone, so the curated count is used here.  Every entry is created as code
    # (the decoder must accept it) and a function only when it begins with a
    # prologue.
    #
    # The entries are built one *item* per entry.  create_data(ea, FF_WORD,
    # count*2) builds a single array item that swallows all of them: it has no
    # per entry offset, no per entry cross reference, and the GUI cannot even
    # show where an entry points.  That is why the arrays the kernel builds are
    # useless as dispatch tables.
    tab_stats = {"tables": 0, "entries": 0, "offsets": 0, "code": 0, "funcs": 0}
    for sym in plan["symbols"]:
        if sym.get("source") != "ida" or not sym.get("count"):
            continue
        elem = sym.get("elem") or ""
        if "u16" not in elem or "seg" not in elem:
            continue
        base, cnt = sym["ea"], int(sym["count"])
        if cnt < 2 or cnt > 4096:
            continue
        tab_stats["tables"] += 1
        if apply_:
            head = ida_bytes.get_item_head(base)
            if head != ida_idaapi.BADADDR and head != base and \
                    not idc.is_code(ida_bytes.get_full_flags(head)):
                # release the whole auto created blob that covers the table
                span = base + 2 * cnt - head
                ida_bytes.del_items(head, ida_bytes.DELIT_SIMPLE |
                                    ida_bytes.DELIT_EXPAND,
                                    max(span, int(sym.get("split") or 0)))
        for i in range(cnt):
            entry = base + 2 * i
            raw = ida_bytes.get_word(entry)
            tgt = 0x10000 | raw            # CSR=1 for these tables (see README)
            if apply_ and not idc.is_code(ida_bytes.get_full_flags(entry)):
                if not ida_bytes.create_data(entry, idc.FF_WORD, 2,
                                             ida_idaapi.BADADDR):
                    continue
                tab_stats["entries"] += 1
                try:
                    if idc.op_plain_offset(entry, 0, 0x10000):
                        tab_stats["offsets"] += 1
                except Exception:
                    pass
                try:
                    ida_xref.add_dref(entry, tgt, ida_xref.dr_O)
                except Exception:
                    pass
                try:
                    idc.set_cmt(entry, "-> 0x1:%04X" % raw, 1)
                except Exception:
                    pass
            if not (0x100 <= tgt < plan["size"]):
                continue
            if apply_ and not idc.is_code(ida_bytes.get_full_flags(tgt)):
                head = ida_bytes.get_item_head(tgt)
                if head != ida_idaapi.BADADDR and head != tgt:
                    ida_bytes.del_items(head, ida_bytes.DELIT_SIMPLE |
                                        ida_bytes.DELIT_EXPAND,
                                        ida_bytes.get_item_size(head))
                if not idc.create_insn(tgt):
                    continue
                tab_stats["code"] += 1
            f = ida_funcs.get_func(tgt)
            if f is None and apply_:
                insn = ida_ua.insn_t()
                if ida_ua.decode_insn(insn, tgt) and \
                        ida_ua.print_insn_mnem(tgt) in ("PUSH", "MOV", "L", "LEA"):
                    if ida_funcs.add_func(tgt):
                        tab_stats["funcs"] += 1
    print("curated tables: %d, entry items %d/%d, offsets %d, code created %d, "
          "functions added %d"
          % (tab_stats["tables"], tab_stats["entries"],
             tab_stats["tables"] and tab_stats["entries"], tab_stats["offsets"],
             tab_stats["code"], tab_stats["funcs"]))

    stats = {"func_start": 0, "in_func": 0, "code_free": 0, "undefined": 0,
             "data": 0, "kept": 0, "renamed": 0, "dup": 0, "cmt": 0,
             "snapped": 0, "label_spot": 0}
    problems = []
    kept = []
    dups = []
    snapped = []
    label_spots = []
    seen = {}

    for sym in plan["symbols"]:
        ea = sym["ea"]
        space = sym["space"]
        name = sym["name"]
        st = code_state(ea)
        stats[st] = stats.get(st, 0) + 1

        # a curated data object may start inside an auto-created dword/array
        # item; split it out first, otherwise the name cannot be attached
        if space == "code" and str(sym.get("kind", "")).lower() == "data":
            # "loader" records which instruction reads this table: the processor
            # recovers that itself only when the base is materialised in the same
            # block as the load, which is not true for every dispatch (0x317E is
            # reached with two different bases from two different blocks).
            if apply_ and sym.get("loader"):
                try:
                    ida_xref.add_dref(int(str(sym["loader"]), 0), ea,
                                      ida_xref.dr_R)
                    stats["loader"] = stats.get("loader", 0) + 1
                except Exception:
                    pass
            head = ida_bytes.get_item_head(ea)
            if head != ida_idaapi.BADADDR and head != ea and \
                    not idc.is_code(ida_bytes.get_full_flags(head)):
                size = sym.get("size") or 2
                split = sym.get("split") or size
                cnt = int(sym.get("count") or 0)
                elem = sym.get("elem") or ""
                if apply_:
                    ida_bytes.del_items(head, ida_bytes.DELIT_SIMPLE |
                                        ida_bytes.DELIT_EXPAND, split)
                    if cnt > 1 and "u16" in elem and size == 2 * cnt:
                        # one item per entry: an array item cannot be indexed
                        for i in range(cnt):
                            ida_bytes.create_data(ea + 2 * i, idc.FF_WORD, 2,
                                                  ida_idaapi.BADADDR)
                    else:
                        dt = idc.FF_WORD if "u16" in elem else idc.FF_BYTE
                        ida_bytes.create_data(ea, dt, size, ida_idaapi.BADADDR)
                stats["split"] = stats.get("split", 0) + 1

        # 3. space mismatch.  "code" here means the ROM address space, which also
        #    holds data objects (dispatch tables, fonts), so a *data* symbol in it
        #    is legitimate; only a function/label that lands on data is wrong.
        if space == "code" and st in ("data", "undefined"):
            if str(sym.get("kind", "")).lower() in ("func", "label", "fun", "lab"):
                problems.append("%s %06X %s: planned %s on %s" %
                                (space, ea, name, sym.get("kind"), st))
                continue
            stats["rom_data"] = stats.get("rom_data", 0) + 1
            # A curated data object often sits in a gap that no pass has turned
            # into an item (it used to be inside one of IDA's dword blobs, and
            # splitting that blob leaves the rest undefined).  Naming an
            # undefined byte would put a symbol on nothing, so create it here.
            if apply_ and st == "undefined":
                size = sym.get("size") or 2
                cnt = int(sym.get("count") or 0)
                elem = sym.get("elem") or ""
                if cnt > 1 and "u16" in elem and size == 2 * cnt:
                    for i in range(cnt):
                        ida_bytes.create_data(ea + 2 * i, idc.FF_WORD, 2,
                                              ida_idaapi.BADADDR)
                else:
                    dt = idc.FF_WORD if "u16" in elem else idc.FF_BYTE
                    ida_bytes.create_data(ea, dt, size, ida_idaapi.BADADDR)
                stats["created"] = stats.get("created", 0) + 1
        if space == "data" and st in ("func_start", "in_func", "code_free"):
            problems.append("%s %06X %s: planned data symbol on %s" %
                            (space, ea, name, st))
            continue
        # an address inside a region array cannot carry a name of its own
        inner = next((r for r in regions if r[0] < ea < r[1]), None)
        if inner is not None:
            stats["folded"] = stats.get("folded", 0) + 1
            problems.append("%06X %s: inside %s (+0x%X), kept only in the "
                            "region comment" % (ea, name, inner[2],
                                                ea - inner[0]))
            continue

        # labels.txt (VerF) annotates *spots*, so after the version translation
        # a spot 0..4 bytes into an unnamed function means that function; a spot
        # deeper inside is a branch target we cannot verify - drop it rather
        # than put a function name on the middle of somebody else's body.
        if space == "code" and sym["source"] == "labels" and st == "in_func":
            f = ida_funcs.get_func(ea)
            head = ida_name.get_name(f.start_ea) or ""
            if ea - f.start_ea <= 4 and is_auto(head):
                name = name
                ea = f.start_ea
                st = "func_start"
                stats["snapped"] += 1
                snapped.append("%06X %s -> function head %06X" %
                               (sym["ea"], name, ea))
            else:
                stats["label_spot"] += 1
                label_spots.append("%06X %s (in %s+%X)" %
                                   (sym["ea"], name, head, ea - f.start_ea))
                continue

        # 4. duplicate names
        if name in seen:
            name = "%s_%X" % (name, ea & 0xFFFFFF)
            stats["dup"] += 1
            dups.append((ea, sym["name"], name))
        seen.setdefault(name, ea)

        # 1. keep existing meaningful names
        cur = ida_name.get_name(ea) or ""
        # A jump thunk (IDA's ``j_<target>``) already encodes where the flow
        # goes; replacing it with a plain label loses information.
        if cur.startswith("j_"):
            stats["kept"] += 1
            kept.append("%06X keeps thunk %-28s (plan: %s/%s)" %
                        (ea, cur, name, sym["source"]))
            continue
        if cur and cur != name and not is_auto(cur):
            if force:
                stats["forced"] = stats.get("forced", 0) + 1
                kept.append("%06X %-34s -> %s (forced)" % (ea, cur, name))
            else:
                stats["kept"] += 1
                kept.append("%06X keeps %-34s (plan: %s/%s)" %
                            (ea, cur, name, sym["source"]))
                if apply_:
                    set_cmt(ea, sym["comment"]) if sym.get("comment") else None
                continue

        if not apply_:
            continue
        if set_name(ea, name):
            stats["renamed"] += 1
        if sym.get("comment") and set_cmt(ea, sym["comment"]):
            stats["cmt"] += 1

    # ---- interrupt vector slots ------------------------------------------
    # The slot words get neutral names (``vec_<dcl name>`` when the device
    # definition knows the source, ``vec_XX`` otherwise).  The handler is only
    # named when a single slot owns it - 17 of the 128 slots share one RTI stub
    # here, and naming that stub after one peripheral would be wrong.
    vec_stats = {"named": 0, "plain": 0, "stub": 0, "handler": 0, "garbage": 0}
    targets = {}
    for v in plan.get("vectors", []):
        if v["slot"]:
            targets[ida_bytes.get_word(v["slot"])] = \
                targets.get(ida_bytes.get_word(v["slot"]), 0) + 1
    for v in plan.get("vectors", []):
        ea = v["slot"]
        if ea == 0:
            continue
        w = ida_bytes.get_word(ea)
        in_range = 0x100 <= w < plan["size"]
        is_code = in_range and (idc.is_code(ida_bytes.get_flags(w)) or
                                ida_funcs.get_func(w) is not None)
        if (v["dcl"] and is_code) or v.get("hw"):
            name = v["slot_name"]
            vec_stats["named"] += 1
        else:
            name = "vec_%02X" % ea
            vec_stats["plain"] += 1
        if not is_code:
            verdict = None
        elif targets.get(w, 0) > 1:
            verdict = "unused: %d slots share the stub 0x%04X" % (targets[w], w)
        elif ida_funcs.get_func(w) is not None:
            verdict = "handler 0x%04X" % w
        else:
            verdict = "entry 0x%04X" % w
        if is_code and verdict.startswith("unused"):
            vec_stats["stub"] += 1
        elif is_code:
            vec_stats["handler"] += 1
        else:
            vec_stats["garbage"] += 1
        if not apply_:
            continue
        cur = ida_name.get_name(ea) or ""
        if cur and cur != name and not is_auto(cur):
            continue                     # never overwrite a human name
        set_name(ea, name)
        idc.set_cmt(ea, "%s: %s" % (name, verdict) if verdict else
                    "%s: 0x%04X is not code" % (name, w), 0)

    # A unique handler can be named after its slot; a shared stub cannot.
    for v in plan.get("vectors", []):
        hn, why = v.get("handler_name"), v.get("handler_why")
        if not hn or not v["slot"]:
            continue
        w = ida_bytes.get_word(v["slot"])
        if targets.get(w, 0) != 1 or not (0x100 <= w < plan["size"]):
            continue
        f = ida_funcs.get_func(w)
        if f is None or f.start_ea != w:
            continue
        cur = ida_name.get_name(w) or ""
        if cur and not is_auto(cur):
            continue
        print("  handler 0x%04X <- %s (slot 0x%02X = %s)"
              % (w, hn, v["slot"], why))
        if apply_:
            set_name(w, hn)
            idc.set_cmt(w, "handler for vector slot 0x%02X (%s).\n"
                        "Reached only through the vector table."
                        % (v["slot"], why), 1)

    print("== %s ==" % ("APPLIED" if apply_ else "DRY RUN"))
    print("symbols=%d  %s" % (len(plan["symbols"]),
                              " ".join("%s=%d" % (k, v)
                                       for k, v in sorted(stats.items()) if v)))
    print("vectors: %d device-named, %d plain; of the slots: %d share an unused "
          "stub, %d real handlers, %d point at non-code"
          % (vec_stats["named"], vec_stats["plain"], vec_stats["stub"],
             vec_stats["handler"], vec_stats["garbage"]))
    print("\n== problems (skipped) ==")
    for p in problems[:60]:
        print("  " + p)
    if len(problems) > 60:
        print("  ... %d more" % (len(problems) - 60))
    print("\n== kept existing names ==")
    for k in kept[:40]:
        print("  " + k)
    if len(kept) > 40:
        print("  ... %d more" % (len(kept) - 40))
    print("\n== renamed duplicates ==")
    for ea, old, new in dups[:30]:
        print("  %06X %s -> %s" % (ea, old, new))
    print("\n== labels snapped to a function head ==")
    for s in snapped[:40]:
        print("  " + s)
    print("\n== labels dropped (mid-function spot, not verifiable) ==")
    for s in label_spots[:60]:
        print("  " + s)
    return 0


main()
