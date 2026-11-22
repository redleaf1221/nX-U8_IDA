# -*- coding: utf-8 -*-
"""IDA loader for nX-U8/100 and nX-U16/100 firmware images.

Creates two independent segments, mirroring the two buses of the core:

  ROM  0x000000 .. romsize      program/code space (file backed, RX)
  RAM  0x1000000 .. +16MB       data space          (sparse, RW)

and marks the vector table (0x0000..0x00FE) with entry points.

The device memory map (which data addresses are the ROM window) is published in
a netnode so the processor can resolve static data references to the code
segment.
"""

import os
import sys

import ida_bytes
import ida_entry
import ida_ida
import ida_idaapi
import ida_idp
import ida_kernwin
import ida_loader
import ida_name
import ida_nalt
import ida_offset
import ida_netnode
import ida_segment
import idc

_here = os.path.dirname(os.path.abspath(__file__))
for _p in (_here, os.path.join(_here, ".."), os.path.join(_here, "..", "procs")):
    if _p not in sys.path:
        sys.path.append(_p)

import nxu8_core as C

FMT8 = "nX-U8/100 firmware"
FMT16 = "nX-U16/100 firmware"
NETNODE = "$ nxu8 config"


def _filesize(li):
    li.seek(0, os.SEEK_END)
    n = li.tell()
    li.seek(0)
    return n


def _choose_proc(size, filename):
    low = (filename or "").lower()
    if low.endswith(".u8"):
        return "nxu8"
    if low.endswith(".u16"):
        return "nxu16"
    # ES PLUS (128 KB) is nX-U8/100; ClassWiz gen1 (256 KB) and gen2 (>=512 KB)
    # are nX-U16/100.
    return "nxu8" if size <= 0x20000 else "nxu16"


def accept_file(li, filename):
    size = _filesize(li)
    if size <= 0 or size > 0x1000000:
        return 0
    low = (filename or "").lower()
    ext = os.path.splitext(low)[1]
    if ext not in (".bin", ".rom", ".img", ".fw", ".u8", ".u16", ".abs", ""):
        return 0
    proc = _choose_proc(size, filename)
    fmt = FMT8 if proc == "nxu8" else FMT16
    return {"format": fmt, "processor": proc}


def _add_segment(start, end, name, sclass, perm, bitness=1):
    seg = ida_segment.getseg(start)
    if seg is not None:
        ida_segment.del_segm(start, ida_segment.SEGMOD_KEEP)
    s = ida_segment.segment_t()
    s.start_ea = start
    s.end_ea = end
    s.align = ida_segment.saRelByte
    s.comb = ida_segment.scPub
    if not ida_segment.add_segm_ex(s, name, sclass, ida_segment.ADDSEG_QUIET):
        return None
    seg = ida_segment.getseg(start)
    if seg is None:
        return None
    seg.perm = perm
    try:
        ida_segment.set_segm_addressing(seg, bitness)
    except Exception:
        pass
    return seg


def _set_processor(name):
    """Select the processor module; returns True on success."""
    for mod in (ida_idp, ida_idaapi):
        f = getattr(mod, "set_processor_type", None)
        if f is None:
            continue
        try:
            f(name, ida_idp.SETPROC_LOADER)
            return True
        except Exception as e:
            print("set_processor_type(%s) failed: %s" % (name, e))
    try:
        import idaapi
        idaapi.set_processor_type(name, ida_idp.SETPROC_LOADER)
        return True
    except Exception as e:
        print("set_processor_type(%s) failed: %s" % (name, e))
    return False


def _analysis_flags():
    """Analysis flags for a raw firmware image.

    ``AF_MARKCODE`` ("mark typical code sequences as code") is always cleared:
    with a 16 bit ISA almost every byte pair decodes to *something*, so that
    pass would turn fonts, tables and fill patterns into thousands of bogus
    instructions.  Code is discovered from the entry points and the instruction
    flow; everything else stays data.

    ``NXU8_CLEAR_AF`` adds more flags to clear, by name or by mask:
    ``NXU8_CLEAR_AF=AF_UNK`` or ``NXU8_CLEAR_AF=0x20``.
    """
    af = ida_ida.inf_get_af()
    clear = int(getattr(ida_ida, "AF_MARKCODE", 0))
    spec = os.environ.get("NXU8_CLEAR_AF") or ""
    for tok in spec.replace(" ", "").split(","):
        if not tok:
            continue
        if tok.upper().startswith("AF_"):
            v = getattr(ida_ida, tok.upper(), None)
            if isinstance(v, int):
                clear |= v
            else:
                print("nxu8: no such analysis flag: %s" % tok)
        else:
            try:
                clear |= int(tok, 0)
            except ValueError:
                print("nxu8: bad NXU8_CLEAR_AF token: %s" % tok)
    return af, af & ~clear


def load_file(li, neflags, format):
    size = _filesize(li)
    if size <= 0:
        return 0

    proc = _choose_proc(size, ida_nalt.get_input_file_path())
    if format == FMT8:
        proc = "nxu8"
    elif format == FMT16:
        proc = "nxu16"
    if not _set_processor(proc):
        print("WARNING: could not select processor %s" % proc)

    # ---- program/code space ----
    code_end = (size + 1) & ~1
    _add_segment(0, code_end, "ROM", "CODE",
                 ida_segment.SEGPERM_READ | ida_segment.SEGPERM_EXEC)
    li.file2base(0, 0, size, 0)

    # Keep the kernel from guessing: see _analysis_flags().
    try:
        af, new_af = _analysis_flags()
        ida_ida.inf_set_af(new_af)
        print("nxu8: analysis flags 0x%08X -> 0x%08X"
              % (af, ida_ida.inf_get_af()))
    except Exception as e:
        print("cannot set the analysis flags: %s" % e)

    # ---- data space ----
    # Only data physical segment #0 is materialised: the firmware in practice
    # addresses segment 0 (plus the ROM window, which resolves into the code
    # segment).  A full 16 MB segment makes the database needlessly large.
    data_size = int(os.environ.get("NXU8_DATA_SIZE", "0x10000"), 0)
    _add_segment(C.DATA_BASE, C.DATA_BASE + data_size, "RAM", "DATA",
                 ida_segment.SEGPERM_READ | ida_segment.SEGPERM_WRITE)

    # ---- device map ----
    # "auto" picks the profile from the image size; NXU8_PROFILE overrides it
    # (u8-esplus / u16-classwiz / u16-classwiz2 / flat).
    profile = os.environ.get("NXU8_PROFILE", "auto")
    if profile not in C.PROFILES:
        profile = "auto"
    effective = profile if profile != "auto" else C.profile_name_for_size(size)
    try:
        node = ida_netnode.netnode(NETNODE)
        node.supstr("profile", profile)
        node.supval("codelimit", size.to_bytes(8, "little"))
    except Exception:
        pass

    # ---- vector table ----
    _mark_vectors(size, effective)

    try:
        ida_ida.inf_set_start_ea(_reset_target(size))
    except Exception:
        pass
    return 1


def _read_word(ea):
    b = ida_bytes.get_bytes(ea, 2)
    if not b or len(b) < 2:
        return None
    return b[0] | (b[1] << 8)


def _reset_target(size):
    for ea in (0x0002, 0x0000):
        w = _read_word(ea)
        if w is not None and 0 < w < size:
            return w
    return 0


def _plausible_handler(rd, start, size, memmap, max_steps=64):
    """Is the vector target a plausible handler entry?

    Many ROMs leave unused interrupt vectors pointing into data (a string table,
    a font, a fill pattern).  Copying such an entry into IDA would start a bogus
    function inside data.  A real handler is decodable from its first word and
    reaches a stop instruction within a few instructions; anything else is left
    alone.
    """
    work = [start]
    seen = set()
    steps = 0
    while work and steps < max_steps:
        ea = work.pop()
        while 0 <= ea < size and ea not in seen and steps < max_steps:
            ins = C.decode(rd, ea, memmap)
            if ins is None:
                return False
            seen.add(ea)
            steps += 1
            for o in ins.ops:
                if o.kind == C.K.MEM_CADR:
                    if not (0 <= o.value < size):
                        return False
                    work.append(o.value)
                elif o.kind == C.K.MEM_RADR:
                    work.append(o.value)
            if ins.mnem in ("B", "BAL", "RT", "RTI", "BRK"):
                break
            if ins.mnem == "BC" and ins.cond == 0xF:
                return False
            if ins.mnem == "POP" and any(o.kind == C.K.PC for o in ins.ops):
                break
            ea += ins.size
    return True


def _mark_vectors(size, profile):
    """Define the 128 vector words and add entry points for plausible targets.

    Slot names come from the LAPIS device definition files (see nxu8_core.py),
    so an unused slot reads ``exi3int`` instead of ``vec_0x16`` and the reader
    can tell "this peripheral is simply not used" from "this is garbage".

    One more distinction matters: the linker fills every interrupt slot the
    firmware does not use with the *same* address (a shared stub).  Naming that
    stub after whichever peripheral happened to be marked last would be
    misleading, so a target shared by several slots becomes ``unused_isr``.
    """
    memmap = C.profile_for_size(size)
    vnames = C.vector_names(profile)
    dev = C.PROFILE_DEVICE.get(profile, "?")

    def rd(a, n):
        b = ida_bytes.get_bytes(a, n)
        return b if b and len(b) == n else None

    # ---- pass 1: read the table and decide what looks like real code
    slots = []                       # (slot_ea, word, plausible)
    seen = {}
    for ea in range(0, 0x100, 2):
        if ea + 2 > size:
            break
        w = _read_word(ea)
        if w is None:
            continue
        ok = bool(0x100 <= w < size and (w & 1) == 0) and \
            _plausible_handler(rd, w, size, memmap)
        slots.append((ea, w, ok))
        if ok:
            seen[w] = seen.get(w, 0) + 1
    shared = set(w for w, n in seen.items() if n >= 3)

    # ---- pass 2: emit
    named_targets = set()
    for ea, w, ok in slots:
        name = vnames.get(ea) or ("vec_%02X" % ea)
        try:
            ida_bytes.create_data(ea, idc.FF_WORD, 2, ida_idaapi.BADADDR)
        except Exception:
            pass
        if ea == 0:
            ida_name.set_name(ea, "sp_init", ida_name.SN_FORCE)
            idc.set_cmt(ea, "initial stack pointer", 0)
            continue
        try:
            ida_name.set_name(ea, "vec_" + name, ida_name.SN_FORCE)
        except Exception:
            pass
        if not ok:
            if w == 0:
                idc.set_cmt(ea, "%s: unused (0x0000)" % name, 0)
            else:
                idc.set_cmt(ea, "%s: 0x%04X not code"
                            % (name, w), 0)
            continue
        if w in shared:
            if w not in named_targets:
                try:
                    ida_entry.add_entry(ea, w, "unused_isr", 1)
                except Exception:
                    pass
                named_targets.add(w)
            idc.set_cmt(ea, "%s: shared unused-interrupt stub 0x%04X"
                        % (name, w), 0)
            try:
                ida_offset.op_plain_offset(ea, 0, 0)
            except Exception:
                pass
            continue
        try:
            ida_entry.add_entry(ea, w, name, 1)
        except Exception:
            pass
        # make the vector word an offset so it yields a cross reference
        try:
            ida_offset.op_plain_offset(ea, 0, 0)
        except Exception:
            pass
        idc.set_cmt(ea, "%s handler (%s)" % (name, dev), 0)
