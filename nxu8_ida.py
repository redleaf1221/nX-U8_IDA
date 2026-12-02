# -*- coding: utf-8 -*-
"""IDA processor side of the nX-U8/100 and nX-U16/100 modules.

The instruction encoding itself lives in nxu8_core.py (no IDA dependency, so it
can be unit tested).  This file maps the decoded instruction onto IDA's
insn_t/operand_t model, prints it, and creates the cross references.

Memory model (see the LAPIS manuals):
  * program/code space   : IDB addresses 0x000000 .. 0x0FFFFF (byte addressed)
  * data space           : IDB addresses 0x01000000 + data address
  * the ROM window inside data segment #0 reads program/code space, so a static
    data address that falls in the window is resolved to the code segment and
    the data reference points there.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import ida_bytes
import ida_auto
import ida_frame
import ida_funcs
import ida_idp
import ida_lines
import ida_nalt
import ida_name
import ida_netnode
import ida_pro
import ida_offset
import ida_segment
import ida_ua
import ida_typeinf
import ida_xref
import idautils
import idc
from ida_idp import processor_t
from ida_ua import o_reg, o_imm, o_mem, o_near, o_phrase, o_displ, o_void
from ida_ua import dt_byte, dt_word, dt_dword, dt_qword
from ida_ua import OOFW_IMM, OOF_SIGNED

import nxu8_core as C

# netnode used to publish the device map chosen by the loader
NETNODE = "$ nxu8 config"
NET_PROFILE = "profile"
NET_CODELIM = "codelimit"


# --------------------------------------------------------------------------
# register file
# --------------------------------------------------------------------------
def build_registers():
    names = []
    idx = {}

    def add(name):
        idx[name] = len(names)
        names.append(name)

    for i in range(16):
        add("R%d" % i)
    for i in range(0, 16, 2):
        add("ER%d" % i)
    for i in range(0, 16, 4):
        add("XR%d" % i)
    for i in range(0, 16, 8):
        add("QR%d" % i)
    for n in ("PSW", "EPSW", "ECSR", "ELR", "LR", "EA", "SP", "CSR", "DSR", "PC"):
        add(n)
    for i in range(16):
        add("CR%d" % i)
    for i in range(0, 16, 2):
        add("CER%d" % i)
    for i in range(0, 16, 4):
        add("CXR%d" % i)
    for i in range(0, 16, 8):
        add("CQR%d" % i)
    return names, idx


REG_NAMES, REG_IDX = build_registers()


def reg_of(kind, index):
    """Map a core operand kind+register number to an IDA register number."""
    if kind == C.K.R:
        return REG_IDX["R%d" % (index & 0xF)]
    if kind == C.K.ER:
        return REG_IDX["ER%d" % (index & 0xE)]
    if kind == C.K.XR:
        return REG_IDX["XR%d" % (index & 0xC)]
    if kind == C.K.QR:
        return REG_IDX["QR%d" % (index & 0x8)]
    if kind == C.K.CR:
        return REG_IDX["CR%d" % (index & 0xF)]
    if kind == C.K.CER:
        return REG_IDX["CER%d" % (index & 0xE)]
    if kind == C.K.CXR:
        return REG_IDX["CXR%d" % (index & 0xC)]
    if kind == C.K.CQR:
        return REG_IDX["CQR%d" % (index & 0x8)]
    simple = {C.K.PSW: "PSW", C.K.EPSW: "EPSW", C.K.ECSR: "ECSR",
              C.K.ELR: "ELR", C.K.LR: "LR", C.K.EA: "EA", C.K.SP: "SP",
              C.K.CSR: "CSR", C.K.DSR: "DSR", C.K.PC: "PC"}
    if kind in simple:
        return REG_IDX[simple[kind]]
    return -1


def reg_name(r):
    if 0 <= r < len(REG_NAMES):
        return REG_NAMES[r]
    return "?"


# --------------------------------------------------------------------------
# instruction level helpers shared by the processor and the audit tool
# --------------------------------------------------------------------------
def insn_is_stop(insn):
    """Does this instruction end the execution flow?

    * B / BAL / RT / RTI / BRK  (CF_STOP from the instruction table)
    * BC with the undefined condition code 0xF
    * POP with PC in the register list  (that is the 'return via stack' form)
    """
    name = C.MNEMONICS[insn.itype][0]
    feat = C.MNEMONICS[insn.itype][1]
    if feat & C.CF_STOP:
        return True
    if name == "BC" and ((insn.auxpref >> 4) & 0xF) == 0xF:
        return True
    if name == "POP":
        for i in range(6):
            op = insn[i]
            if op.type == o_void:
                break
            if op.specval == C.K.PC:
                return True
    return False


# bytes moved on the system stack per saved item (manual 1.7: SP always moves
# by an even number of bytes, odd sized items get a dummy byte)
STACK_ITEM_SIZE = {
    C.K.R: 2, C.K.ER: 2, C.K.XR: 4, C.K.QR: 8,
    C.K.EA: 2, C.K.ELR: 4, C.K.EPSW: 2, C.K.PSW: 2,
    C.K.LR: 4, C.K.PC: 4, C.K.ECSR: 4,
}


def insn_sp_delta(insn):
    """Signed change of SP caused by this instruction (0 if it does not touch
    SP, None if it is unknown at analysis time)."""
    name = C.MNEMONICS[insn.itype][0]
    if name in ("PUSH", "POP"):
        total = 0
        for i in range(6):
            op = insn[i]
            if op.type == o_void:
                break
            total += STACK_ITEM_SIZE.get(op.specval, 2)
        return -total if name == "PUSH" else total
    if name == "ADD" and insn[0].type == o_reg and insn[0].specval == C.K.SP \
            and insn[1].type == o_imm:
        # ADD SP,#signed8
        return op_signed_value(insn[1])
    if name == "MOV" and insn[0].specval == C.K.SP:
        return None          # SP <- ERm, not statically known
    return 0


def resolve_data_addr(memmap, value, dsr_kind, dsr_value):
    """Static data address -> IDB address, through the device map.

    The full 24 bit data address (DSR:offset) is resolved so that data segments
    the MMU aliases onto program/code memory (ROM window, SEGCON, the ClassWiz
    II mirror segments 8..13) point into the code segment and produce code
    references.
    """
    seg = 0
    if dsr_kind == 1:
        seg = dsr_value & 0xFF
    daddr = (seg << 16) | (value & 0xFFFF)
    return memmap.resolve(daddr)[1]


# --------------------------------------------------------------------------
# function frame analysis
# --------------------------------------------------------------------------
# The Casio compiler uses ER14 as the frame pointer:
#
#       PUSH LR                 ; save the return address
#       PUSH QR8                ; save ER8..ER14 (callee saved)
#       ADD  SP,#-20            ; allocate locals
#       MOV  ER14,SP            ; FP = bottom of the local area
#
# and then addresses locals as [FP-6], [FP-4], ... and incoming stack arguments
# as [FP+16], [FP+18], ...  That is exactly IDA's stack variable convention
# (negative offsets are locals, positive ones are arguments), so the frame
# origin is FP and the frame pointer delta is 0.
#
# All of this was measured on real ROMs (tools/abi_probe.py,
# tools/abi_probe2.py): over 800 functions of fx-991CNX there are 717
# [FP+disp] accesses and 43 "MOV ER14,SP" prologues, while [BP+disp] (ER12) is
# rare (66) and never used as a frame base.

FRAME_POINTER = "ER14"
BASE_POINTER = "ER12"


def _plausible_code(rd, start, size, steps=16):
    """Is ``start`` a plausible code address?

    Decodes forward with the core decoder: reaching a control transfer, or
    decoding ``steps`` instructions in a row without hitting an invalid
    encoding, is taken as evidence.  Used to bound a switch table scan - a
    table of character data or a struct field would otherwise be accepted as a
    jump table and pull a whole data region into the code.
    """
    if not (0x100 <= start < size) or (start & 1):
        return False
    ea = start
    for _ in range(steps):
        if ea < 0x100 or ea >= size:
            return False
        ins = C.decode(rd, ea, None)
        if ins is None:
            return False
        if ins.mnem in ("B", "BAL", "RT", "RTI", "BRK", "BL"):
            return True
        if ins.mnem == "POP" and any(o.kind == C.K.PC for o in ins.ops):
            return True
        if ins.mnem == "BC" and ins.cond == 0xF:
            return False
        ea += ins.size
    return True


def scan_switch_table(base, insn_ea, idx_reg=None, seg_base=0, limit=256):
    """Size of a switch table made of 16 bit offsets inside a code segment.

    The entries are **not** 20 bit absolute code addresses: a table entry holds
    only the low 16 bits and the target is ``seg_base | entry``, where
    ``seg_base`` is the segment of the dispatching code.  fx-991CNX 0x25E4C
    lives at 0x25E4C (segment 2) and its table at 0x3724 holds 5F4E / 5E72 /
    5F98 / 5FFE, i.e. 0x25F4E / 0x25E72 / 0x25F98 / 0x25FFE.  Treating them as
    absolute put all that code at 0x5F4E.. instead, so the real case bodies were
    left orphaned and bogus code appeared in segment 0.

    The range check around the dispatch ("CMP R0,#0Dh / BGT default") is the
    authoritative length: 14 entries.  It is not necessarily adjacent to the
    dispatch - fx-991CNX 0x25E40 has an unrelated "B loc_25DA6" between the
    check and the table load - so the backward walk does not stop at a branch,
    and it only accepts a CMP on the register used as the index.

    Without a range check the table is scanned and stops at the first entry that
    does not decode as plausible code.
    """
    seg = ida_segment.getseg(base)
    if seg is None:
        return 0, None
    size = seg.end_ea

    def rd(a, n):
        b = ida_bytes.get_bytes(a, n)
        return b if b and len(b) == n else None

    # byte register that holds the low half of the index
    lower = None
    if idx_reg is not None and 0 <= idx_reg < len(REG_NAMES):
        nm = REG_NAMES[idx_reg]
        if nm.startswith("ER"):
            lower = REG_IDX.get("R" + nm[2:])

    bound = None
    lo = _block_start(insn_ea)
    ea = insn_ea
    while True:
        ea = idc.prev_head(ea)
        if ea == idc.BADADDR or ea < lo:
            break
        ins = ida_ua.insn_t()
        if ida_ua.decode_insn(ins, ea) <= 0:
            break
        name = C.MNEMONICS[ins.itype][0]
        if name == "CMP" and ins[1].type == o_imm:
            if lower is None or ins[0].reg == lower:
                v = op_signed_value(ins[1])
                if 0 < v < limit:
                    bound = v + 1
                break
            continue           # a CMP on some other register: keep looking
    # The default target is deliberately not inferred: the conditional branch
    # near the dispatch may be the *in range* branch (BLE to the table load),
    # and setting si.defjump to it would add a wrong edge to the CFG.  The
    # kernel works it out from the branches that skip the table.

    n = 0
    hard_limit = bound if bound is not None else limit
    while n < hard_limit and base + 2 * n + 2 <= size:
        w = ida_bytes.get_word(base + 2 * n)
        if w is None:
            break
        if bound is not None:
            # The range check around the dispatch is the authoritative table
            # length: "CMP R0,#0Dh / BGT default" means the dispatcher only
            # indexes 0..13, so an entry that does not decode on its own (it is
            # only ever reached through the table) is still a real entry.
            # Requiring only hard validity here is what keeps the table from
            # being truncated at the first awkward entry - truncation left every
            # later case body without a reference, looking like dead code.
            if (w & 1) or not (0x100 <= w < size):
                break
        elif not _plausible_code(rd, seg_base | w, size):
            break
        n += 1
    if bound is not None:
        n = bound
    if n < 2:
        return 0, None             # a one entry table is not a switch
    return n, None


def op_signed_value(op):
    """Signed value of an o_imm operand.

    IDA stores operand values in a uval_t (unsigned, 64 bit), so a negative
    immediate such as the "-0x2C" of "ADD SP,#-2Ch" comes back as
    0xFFFFFFFFFFFFFFD4.  Normalise it before doing arithmetic with it.
    """
    v = op.value
    if v >= (1 << 63):
        v -= 1 << 64
    elif v > 0x7FFFFFFF:
        v -= 1 << 32
    return v


def _signed_imm(ins, idx):
    return op_signed_value(ins[idx])


def analyse_frame(pfn):
    """Return (locals_size, saved_bytes) for a function, from its prologue.

    The prologue is not necessarily contiguous: fx-991CNX 0x9E4C is

        PUSH LR / BL sub_9D22 / ADD SP,#-2Ch

    so a few instructions are skipped while looking for the SP adjustments;
    the scan stops at the first control transfer other than a call, or after 8
    instructions.
    """
    saved = 0
    alloc = 0
    ea = pfn.start_ea
    end = pfn.end_ea
    for _ in range(8):
        if ea >= end:
            break
        ins = ida_ua.insn_t()
        if ida_ua.decode_insn(ins, ea) <= 0:
            break
        name = C.MNEMONICS[ins.itype][0]
        if name == "PUSH":
            total = 0
            for i in range(6):
                op = ins[i]
                if op.type == o_void:
                    break
                total += STACK_ITEM_SIZE.get(op.specval, 2)
            saved += total
        elif name == "ADD" and ins[0].type == o_reg \
                and ins[0].specval == C.K.SP and ins[1].type == o_imm:
            v = _signed_imm(ins, 1)
            if v >= 0:
                break
            alloc += -v
        elif name == "MOV" and ins[0].specval == C.K.SP:
            break              # SP <- ERm, frame size not statically known
        elif name in ("RT", "RTI", "BRK", "B", "BAL") or \
                (name == "BC" and ins.auxpref & 0xF0 != 0xE0):
            break
        ea += ins.size
    return alloc, saved


def frame_offsets(pfn):
    """Distinct frame-pointer displacements used inside a function.

    Returns (local_offsets, arg_offsets) as sets of negative/positive values.
    """
    fp = REG_IDX[FRAME_POINTER]
    locals_, args_ = set(), set()
    ea = pfn.start_ea
    end = pfn.end_ea
    while ea < end:
        ins = ida_ua.insn_t()
        if ida_ua.decode_insn(ins, ea) <= 0:
            ea += 2
            continue
        for i in range(6):
            op = ins[i]
            if op.type == o_void:
                break
            if op.type == o_displ and op.reg == fp:
                d = op.addr - 0x10000 if op.addr & 0x8000 else op.addr
                if d < 0:
                    locals_.add(d)
                elif d > 0:
                    args_.add(d)
        ea += ins.size
    return locals_, args_


def define_frame(pfn):
    """Create the function frame and its stack variables.

    Called from ev_create_func_frame.  Positive FP offsets are *not* turned
    into arguments: they hold the saved registers and the return address first
    (``PUSH ER14`` puts the saved value at [FP+0] and the return address at
    [FP+2]), so treating them as arguments would be wrong.
    """
    info = analyse_frame(pfn)
    if info is None:
        return False
    alloc, saved = info
    locals_, _args = frame_offsets(pfn)
    if locals_:
        alloc = max(alloc, -min(locals_))
    if alloc <= 0:
        return False
    if alloc & 1:
        alloc += 1                      # SP is always even (manual 1.7)
    try:
        ida_frame.add_frame(pfn, alloc, 0, 0)
    except Exception:
        pass
    # frame pointer delta is 0: FP is the frame origin
    try:
        ida_frame.update_fpd(pfn, 0)
    except Exception:
        pass
    word = _stkvar_type(2)
    byte = _stkvar_type(1)
    for off in sorted(locals_, reverse=True):
        # a byte slot covered by a word variable needs no separate entry
        if (off & 1) and (off - 1) in locals_:
            continue
        ti = word if (off & 1) == 0 else byte
        if ti is None:
            continue
        try:
            ida_frame.define_stkvar(pfn, _stkvar_name(off), off, ti)
        except Exception:
            pass
    return True


def _stkvar_type(size):
    """A tinfo_t for the given width (this core is word oriented)."""
    if size == 1:
        decl = "unsigned char"
    elif size == 4:
        decl = "unsigned int"
    else:
        decl = "unsigned short"
    try:
        import ida_typeinf
        return ida_typeinf.tinfo_t(decl, None, 0)
    except Exception:
        return None


def _stkvar_name(off):
    return ("arg_%X" % off) if off > 0 else ("var_%X" % -off)


def find_stkvar_name(pfn, off):
    """Name of the stack variable at an FP-relative offset, or None.

    The frame structure is addressed by "structure offsets", which start at 0
    for the lowest local; an FP-relative offset therefore maps to
    ``soff = off + frsize``.  ``udm_t::offset`` is expressed in *bits*.
    """
    try:
        import ida_typeinf
        tif = ida_typeinf.tinfo_t()
        if not ida_frame.get_func_frame(tif, pfn):
            return None
        udt = ida_typeinf.udt_type_data_t()
        if not tif.get_udt_details(udt):
            return None
        soff = (off + pfn.frsize) * 8
        for m in udt:
            if m.offset == soff:
                return m.name
        # a byte access that falls inside a word variable (the compiler does
        # mix them, e.g. L R0,-0x3[FP] next to ST R0,-0x4[FP])
        if off & 1:
            for m in udt:
                if m.offset == soff - 8:
                    return m.name
    except Exception:
        return None
    return None


# hook call counters, only for diagnostics (tools/diag_*)




def promote_branch_targets():
    """Turn branch/call targets that are still unexplored into code.

    A target of ``B``/``BL``/``Bcond`` is code by definition, but two things
    keep the kernel from converting it: switch case bodies are only created at
    the very end of the analysis (so a ``B`` inside one is processed after the
    code queue drained), and a target that was probed earlier without a cref may
    have been vetoed by ``ev_is_sane_insn``.  The final analysis pass then
    converts those bytes into ``dword`` data instead, which permanently blocks
    them (fx-991CNX 0xAB92, 0xA87C, 0x16138, 0x166A8).

    This pass only *promotes* an address that some instruction already branches
    to; it never classifies arbitrary bytes, and ``create_insn`` refuses anything
    the decoder cannot handle.  Runs at AU_FINAL, before the data pass.

    Returns the number of instructions created.
    """
    seg = ida_segment.getnseg(0)
    created = 0
    for _round in range(4):
        todo = []
        ea = seg.start_ea
        while ea < seg.end_ea:
            insn = ida_ua.insn_t()
            if ida_ua.decode_insn(insn, ea) > 0:
                for i in range(6):
                    op = insn[i]
                    if op.type == o_void:
                        break
                    if op.type == o_near and seg.start_ea <= op.addr < seg.end_ea \
                            and not idc.is_code(idc.get_full_flags(op.addr)):
                        todo.append(op.addr)
            nxt = idc.next_head(ea, seg.end_ea)
            if nxt == idc.BADADDR or nxt <= ea:
                break
            ea = nxt
        if not todo:
            break
        for tgt in todo:
            if idc.is_code(idc.get_full_flags(tgt)):
                continue
            # the final data pass may already have wrapped it in a dword/array
            # item; a branch target cannot be data, so unwrap just that address
            # (only when it decodes - create_insn does the checking)
            head = ida_bytes.get_item_head(tgt)
            if head != ida_idaapi_badaddr() and head != tgt:
                ida_bytes.del_items(head, ida_bytes.DELIT_SIMPLE |
                                    ida_bytes.DELIT_EXPAND,
                                    ida_bytes.get_item_size(head))
            elif ida_bytes.is_unknown(ida_bytes.get_full_flags(tgt)) is False:
                ida_bytes.del_items(tgt, ida_bytes.DELIT_SIMPLE,
                                    ida_bytes.get_item_size(tgt))
            if idc.create_insn(tgt):
                created += 1
    return created


def link_switch_tables():
    """Give every recognised jump table an incoming data reference.

    This pass is **additive only**: it creates one dref per switch table and
    changes nothing else.  It never classifies code or data, never creates a
    function and never deletes an item, so it cannot hide a decoder failure -
    unlike a "cleanup" pass, which is exactly why no such pass exists here.

    It has to run after the analysis queues drain: the kernel rebuilds the
    table after ``ev_is_switch`` returns (which is also why
    ``ev_create_switch_xrefs`` is never called for this module), and any
    reference added during analysis is discarded by that rebuild.

    Returns the number of tables linked.
    """
    n = 0
    # Scan the code segment instead of idautils.Functions(): a dispatch can sit
    # in a tail chunk or outside any function (fx-991CNX 0xA422), and those
    # tables still need their incoming reference.
    seg = ida_segment.getnseg(0)
    ea = seg.start_ea
    while ea < seg.end_ea:
        ins = ida_ua.insn_t()
        if ida_ua.decode_insn(ins, ea) > 0:
            name = C.MNEMONICS[ins.itype][0]
            if name in ("B", "BL") and ins[0].type == o_reg:
                si = ida_nalt.switch_info_t()
                if ida_nalt.get_switch_info(si, ea) \
                        and si.jumps != ida_idaapi_badaddr():
                    load = _find_switch_load(ea, si.jumps)
                    if load is not None:
                        try:
                            ida_xref.add_dref(load, si.jumps, ida_xref.dr_R)
                            n += 1
                        except Exception:
                            pass
        nxt = idc.next_head(ea, seg.end_ea)
        if nxt == idc.BADADDR or nxt <= ea:
            break
        ea = nxt
    return n


def _block_start(ea, limit=256):
    """First address of the basic block that contains ea.

    A block starts at a function entry or at an address that some branch
    targets.  Used instead of a fixed "look N instructions back" window: the
    dispatch sequence of a switch can have an unrelated branch inside it
    (fx-991CNX 0x25E40) and can be arbitrarily long, while a fixed window both
    misses real cases and wanders into unrelated blocks.
    """
    f = ida_funcs.get_func(ea)
    lo = f.start_ea if f is not None else 0
    cur = ea
    for _ in range(limit):
        if cur == lo:
            return cur
        for x in idautils.XrefsTo(cur):
            if x.frm == cur:
                continue
            if x.type in (ida_xref.fl_JN, ida_xref.fl_JF,
                          ida_xref.fl_CN, ida_xref.fl_CF):
                return cur
        prev = idc.prev_head(cur)
        if prev == idc.BADADDR or prev < lo:
            return cur
        cur = prev
    return cur


def _find_switch_load(jumpea, table):
    """Address of the "L ERn, table[ERm]" that indexes this switch table.

    The load sits in the same basic block as the dispatch, so the search goes
    back to the block start instead of a fixed number of instructions.
    """
    lo = _block_start(jumpea)
    ea = jumpea
    while True:
        ea = idc.prev_head(ea)
        if ea == idc.BADADDR or ea < lo:
            return None
        ins = ida_ua.insn_t()
        if ida_ua.decode_insn(ins, ea) <= 0:
            return None
        if C.MNEMONICS[ins.itype][0] == "L" and ins[1].type == o_displ \
                and ins[1].addr == table:
            return ea
    return None


# --------------------------------------------------------------------------
# device map (read from the netnode the loader filled in)
# --------------------------------------------------------------------------
def get_memmap():
    prof = "auto"
    try:
        node = ida_netnode.netnode(NETNODE)
        v = node.supstr(NET_PROFILE)
        if v:
            prof = v
    except Exception:
        pass
    if prof in C.PROFILES:
        return C.PROFILES[prof], prof
    # auto: derive from the code segment size
    try:
        seg = ida_segment.get_first_seg()
        size = 0
        while seg is not None:
            if ida_segment.get_segm_class(seg) in ("CODE", None) or seg.type == ida_segment.SEG_CODE:
                size = max(size, seg.end_ea - seg.start_ea)
            seg = ida_segment.get_next_seg(seg.start_ea)
        if size:
            return C.profile_for_size(size), "auto"
    except Exception:
        pass
    return C.PROFILES["flat"], "flat"


def get_code_limit():
    try:
        node = ida_netnode.netnode(NETNODE)
        v = node.supval(NET_CODELIM)
        if v:
            return int.from_bytes(v, "little")
    except Exception:
        pass
    return None


class nxu8_processor_base(processor_t):
    """Common implementation for both cores."""

    flag = ida_idp.PRN_HEX | ida_idp.PR_RNAMESOK
    cnbits = 8
    dnbits = 8
    segreg_size = 0
    real_width = (0, 0, 0, 0)
    codestart = []
    retcodes = []
    instruc_start = 0
    instruc = None          # filled by init_instructions

    def __init__(self):
        processor_t.__init__(self)
        self._check_features()
        self.init_instructions()
        self.init_registers()
        self.memmap = None
        self.memmap_name = None
        self.code_limit = None
        self._tables_linked = False


    @staticmethod
    def _check_features():
        """The CF_* bits must match ida_idp exactly; a wrong CF_USE1 (which
        happens to be CF_STOP in IDA) silently breaks the whole flow."""
        pairs = (("CF_USE1", C.CF_USE1), ("CF_USE2", C.CF_USE2),
                 ("CF_USE3", C.CF_USE3), ("CF_USE4", C.CF_USE4),
                 ("CF_CHG1", C.CF_CHG1), ("CF_CHG2", C.CF_CHG2),
                 ("CF_CHG3", C.CF_CHG3), ("CF_CHG4", C.CF_CHG4),
                 ("CF_JUMP", C.CF_JUMP), ("CF_CALL", C.CF_CALL),
                 ("CF_STOP", C.CF_STOP), ("CF_SHFT", C.CF_SHFT))
        bad = []
        for name, mine in pairs:
            theirs = getattr(ida_idp, name, None)
            if theirs is not None and theirs != mine:
                bad.append("%s: core=%#x ida=%#x" % (name, mine, theirs))
        if bad:
            print("nxu8: instruction feature bits do not match IDA: " + ", ".join(bad))
        return not bad

    # ---------------- setup ----------------
    def init_instructions(self):
        self.instruc = [{"name": n.lower(), "feature": f, "cmt": c}
                        for (n, f, c) in C.MNEMONICS]
        self.instruc_end = len(self.instruc)
        for i, (name, _f, _c) in enumerate(C.MNEMONICS):
            setattr(self, "itype_" + name.replace("<", "_").replace(">", "_"), i)
        self.icode_return = C.ITYPE["RT"]

    def init_registers(self):
        self.reg_names = list(REG_NAMES)
        for name in REG_NAMES:
            setattr(self, "ireg_" + name, REG_IDX[name])
        self.reg_first_sreg = REG_IDX["CSR"]
        self.reg_last_sreg = REG_IDX["DSR"]
        self.reg_code_sreg = REG_IDX["CSR"]
        self.reg_data_sreg = REG_IDX["DSR"]

    def _refresh_map(self):
        if self.memmap is None:
            self.memmap, self.memmap_name = get_memmap()
            self.code_limit = get_code_limit()

    # ---------------- notifications ----------------
    def notify_newprc(self, nprc, ptype):
        self.memmap = None
        self._tables_linked = False
        return 0

    def notify_newfile(self, fname):
        self.memmap = None
        self._tables_linked = False
        return 0

    def notify_oldfile(self, fname):
        self.memmap = None
        self._tables_linked = False
        return 0

    # NOTE: there is deliberately no post-analysis *cleanup* hook here.
    # Dangling code (is_code without a function) and data holes inside a
    # function body are SYMPTOMS of a decoder or reference-model defect, not
    # noise to be swept away: a pass that creates functions for orphaned runs
    # or turns unreferenced fragments back into data would hide exactly the
    # failures the tests are meant to surface.
    def ev_auto_queue_empty(self, type):
        """Attach the jump table references once the analysis is finished.

        The only thing this does is add a dref per switch table (see
        link_switch_tables); it does not classify code or data.

        It must run on AU_FINAL only: the kernel rebuilds each jump table late
        in the analysis, and every earlier point (including the first 3000
        queue-empty notifications) sees no switch info yet.  This is also why
        ev_create_switch_xrefs is never called for this module - the kernel
        does the table build itself and drops references added before it.
        """
        try:
            if type != getattr(ida_auto, "AU_FINAL", 200):
                return 0
        except Exception:
            if type != 200:
                return 0
        if self._tables_linked:
            return 0
        self._tables_linked = True
        if os.environ.get("NXU8_NO_LINK"):
            # Diagnostic: measure whether ev_create_switch_xrefs' own dref
            # survives the kernel's table rebuild, i.e. whether this pass is
            # still needed at all.
            return 0
        try:
            n = link_switch_tables()
            if n:
                print("nxu8: linked %d jump table(s) to their loading insn" % n)
        except Exception as e:
            print("nxu8: link_switch_tables failed: %s" % e)
        # try:
        #     n = promote_branch_targets()
        #     if n:
        #         print("nxu8: promoted %d branch target(s) to code" % n)
        # except Exception as e:
        #     print("nxu8: promote_branch_targets failed: %s" % e)
        return 0

    # ---------------- decode ----------------
    def _rd(self, ea, n):
        return ida_bytes.get_bytes(ea, n)

    def ev_ana_insn(self, insn):
        self._refresh_map()
        ea = insn.ea
        d = C.decode(self._rd, ea, self.memmap)
        if d is None:
            return False
        # A direct branch/call to an address that is not part of the loaded
        # program memory is not a valid instruction for this image: the byte
        # pattern is data (e.g. a table at the end of a function) that happens
        # to look like "B <outside>".
        for o in d.ops:
            if o.kind == C.K.MEM_CADR:
                seg = ida_segment.getseg(o.value)
                if seg is None or o.value >= seg.end_ea:
                    return False
        insn.itype = d.idx
        insn.size = d.size
        insn.auxpref = (d.dsr_kind & 3) | ((d.cond & 0xF) << 4) | ((d.dsr_value & 0xFF) << 8)
        if d.dsr_kind == 2:
            insn.auxpref |= (d.dsr_reg & 0xF) << 16
        self.fill_operands(insn, d)
        return True

    def fill_operands(self, insn, d):
        for i, o in enumerate(d.ops[:6]):
            self.fill_operand(insn[i], o, d)
        # IDA creates the code/data references from o_near/o_mem operands.

    def fill_operand(self, op, o, d):
        k = o.kind
        op.specval = k
        if k in (C.K.R, C.K.ER, C.K.XR, C.K.QR):
            op.type = o_reg
            op.reg = reg_of(k, o.reg)
            op.dtype = self._dtype(o.size)
        elif k in (C.K.CR, C.K.CER, C.K.CXR, C.K.CQR, C.K.PSW, C.K.EPSW,
                   C.K.ECSR, C.K.ELR, C.K.LR, C.K.EA, C.K.SP, C.K.CSR,
                   C.K.DSR, C.K.PC):
            op.type = o_reg
            op.reg = reg_of(k, o.reg)
            op.dtype = self._dtype(o.size)
        elif k == C.K.IMM:
            op.type = o_imm
            op.value = o.value & 0xFFFFFFFF if o.value >= 0 else o.value
            op.dtype = self._dtype(o.size)
        elif k == C.K.REG_BIT:
            op.type = o_reg
            op.reg = reg_of(C.K.R, o.reg)
            op.specflag1 = o.bit
            op.dtype = dt_byte
        elif k == C.K.MEM_EA:
            op.type = o_phrase
            op.reg = REG_IDX["EA"]
            op.dtype = self._dtype(o.size)
        elif k == C.K.MEM_EA_INC:
            op.type = o_phrase
            op.reg = REG_IDX["EA"]
            op.specflag1 = 1
            op.dtype = self._dtype(o.size)
        elif k == C.K.MEM_ER:
            op.type = o_phrase
            op.reg = reg_of(C.K.ER, o.reg)
            op.dtype = self._dtype(o.size)
        elif k == C.K.MEM_DISP16_ER:
            op.type = o_displ
            op.reg = reg_of(C.K.ER, o.reg)
            op.addr = o.value & 0xFFFF
            op.dtype = self._dtype(o.size)
        elif k == C.K.MEM_DISP6_BP:
            op.type = o_displ
            op.reg = REG_IDX["ER12"]
            op.addr = o.value & 0xFFFF
            op.dtype = self._dtype(o.size)
        elif k == C.K.MEM_DISP6_FP:
            op.type = o_displ
            op.reg = REG_IDX["ER14"]
            op.addr = o.value & 0xFFFF
            op.dtype = self._dtype(o.size)
        elif k == C.K.MEM_DADR:
            op.type = o_mem
            op.addr = self._data_addr(o.value, d)
            op.dtype = self._dtype(o.size)
        elif k == C.K.MEM_BIT:
            op.type = o_mem
            op.addr = self._data_addr(o.value, d)
            op.specflag1 = o.bit
            op.dtype = dt_byte
        elif k == C.K.MEM_RADR:
            op.type = o_near
            op.addr = o.value
            op.dtype = dt_word
        elif k == C.K.MEM_CADR:
            op.type = o_near
            op.addr = o.value
            op.dtype = dt_dword
        else:
            op.type = o_void

    def _dtype(self, size):
        return {1: dt_byte, 2: dt_word, 4: dt_dword, 8: dt_qword}.get(size, dt_byte)

    def _data_addr(self, value, d):
        """Static data address -> IDB address (see resolve_data_addr)."""
        return resolve_data_addr(self.memmap, value, d.dsr_kind, d.dsr_value)

    # ---------------- emulation / xrefs ----------------
    def _reg_name(self, reg):
        if 0 <= reg < len(REG_NAMES):
            return REG_NAMES[reg]
        return ""

    def _resolve_call_table(self, insn):
        """Resolve the compiler's *computed* call table through a register.

        fx-991CNX 0x1781C is the canonical shape::

            CMP   R2, #0Ah
            BGT   ...
            SLL   R2, #1
            MOV   R4, #46h        ; low byte of the base
            MOV   R5, #2Eh        ; high byte
            ADD   R4, R2
            ADDC  R5, #0
            L     ER4, [ER4]      ; 16 bit entry, segment relative
            BL    ER4

        The entries are offsets inside the *current* CSR, so the real target is
        ``(insn_seg << 16) | entry``.  Nothing in the instruction stream says
        where the table is, which is why neither IDA nor Ghidra recovers it: the
        base is materialised in registers.

        The index can be added in two ways, both scaling by two::

            SLL Rk,#1 ; ADD Rlo,Rk ; ADDC Rhi,#0       ; 0x1781C, 0x119AA, 0x12B4A
            ADD Rlo,Rk; ADDC Rhi,#0   (twice)          ; 0x16A92

        Returns a dict ``{"base", "load", "index", "targets", "count"}``:

        * ``count`` is only set when the block *bound-checks the index*
          (``CMP Rk,#n`` on the index register itself - an unrelated ``CMP
          R2,#0F0h`` sits right in front of the 0x352C dispatch).  Then all
          ``n`` entries are validated and ``targets`` holds them.
        * without that bound the length is simply not in this code (the compiler
          derives the index from a sub-mode table elsewhere), so only the base is
          reported: ``targets`` is None and the caller adds one dref and a
          comment.  It must **not** guess a length - 0x3502..0x353C is 30
          consecutive plausible pointers that are really four 7-entry tables,
          and 0x303C's own ``CMP`` says 49 where the truth is 33.
        """
        if insn[0].type != o_reg:
            return None
        reg = insn[0].reg
        lo = _block_start(insn.ea)
        seq = []
        ea = lo
        while ea < insn.ea:
            i2 = ida_ua.insn_t()
            if ida_ua.decode_insn(i2, ea) <= 0:
                return None
            seq.append((ea, i2))
            ea += i2.size
        if not seq:
            return None

        # 1. the table load: L ERn, [ERm] with the branch register as target
        load = None
        for ea2, i2 in reversed(seq):
            if C.MNEMONICS[i2.itype][0] != "L":
                continue
            if i2[1].type == o_phrase and i2[0].type == o_reg \
                    and i2[0].reg == reg:
                load = (ea2, i2)
                break
            break                      # the load must be the last L in the block
        if load is None:
            return None
        ptr_name = self._reg_name(load[1][1].reg)
        if not ptr_name.startswith("ER"):
            return None
        er = int(ptr_name[2:])

        # 2. base: MOV R<2k>,#lo + MOV R<2k+1>,#hi, or MOV ERn,#imm16
        b0 = b1 = None
        base = None
        base_ea = None
        for ea2, i2 in reversed(seq):
            if ea2 >= load[0]:
                continue
            if C.MNEMONICS[i2.itype][0] != "MOV" or i2[1].type != o_imm:
                continue
            nm = self._reg_name(i2[0].reg)
            if nm == "ER%d" % er:
                base = i2[1].value & 0xFFFF
                base_ea = ea2
                break
            if not nm.startswith("R"):
                continue
            n = int(nm[1:])
            if (n & ~1) != er:
                continue
            if n & 1:
                b1 = i2[1].value & 0xFF
            else:
                b0 = i2[1].value & 0xFF
            if b0 is not None and b1 is not None:
                base = (b1 << 8) | b0
                base_ea = ea2
                break
        if base is None:
            return None

        # 3. index: the register pair is advanced by "ADD Rlo,Rk" + "ADDC
        #    Rhi,#0".  Two shapes exist:
        #      SLL Rk,#1 ; ADD Rlo,Rk ; ADDC Rhi,#0        (0x119AA, 0x12B4A ...)
        #      ADD Rlo,Rk ; ADDC Rhi,#0  (twice)           (0x16A92)
        #    Both scale the entry index by two.  The register added in is the
        #    *index register*; a CMP only counts as the table bound when it
        #    compares that register (fx-991CNX 0x12B1C has "CMP R2,#0F0h" right
        #    before the 0x352C dispatch and R2 has nothing to do with it).
        lo_reg = "R%d" % er
        adds = []                 # (ea, index register name)
        for ea2, i2 in seq:
            if not (base_ea < ea2 < load[0]):
                continue
            if C.MNEMONICS[i2.itype][0] == "ADD" \
                    and self._reg_name(i2[0].reg) == lo_reg \
                    and i2[1].type == o_reg:
                adds.append((ea2, self._reg_name(i2[1].reg)))
        if not adds:
            return None
        idx_regs = set(r for _e, r in adds)
        if len(idx_regs) != 1:
            return None
        idx_reg = idx_regs.pop()
        # "SLL Rk,#1" doubles the byte offset and may sit *before* the base is
        # materialised (0x1781C), so look at the whole block, not the window.
        scaled = False
        for ea2, i2 in seq:
            if ea2 < adds[0][0] and C.MNEMONICS[i2.itype][0] == "SLL" \
                    and i2[1].type == o_imm and (i2[1].value & 0xFF) == 1 \
                    and self._reg_name(i2[0].reg) == idx_reg:
                scaled = True
        index_txt = "%s*%d" % (idx_reg, 2 ** (1 if scaled else 0) * len(adds))

        # 4. bound: a CMP *of the index register*, before the index arithmetic.
        #    Without one the length simply is not encoded in this block (the
        #    compiler can bound the value elsewhere, e.g. by deriving it from a
        #    sub-mode table), so only the base can be recovered.
        n = None
        for ea2, i2 in seq:
            if ea2 >= adds[0][0]:
                break
            if C.MNEMONICS[i2.itype][0] == "CMP" and i2[1].type == o_imm \
                    and self._reg_name(i2[0].reg) == idx_reg:
                n = (i2[1].value & 0xFF) + 1

        # 5. read and validate: word, even, inside the image, and the
        #    segment-relative target must be decodable code
        seg = insn.ea & ~0xFFFF
        lim = ida_segment.getseg(insn.ea)
        if lim is None:
            return None
        res = {"base": base, "load": load[0], "index": index_txt,
               "targets": None, "count": None}
        if n is None or not (2 <= n <= 64):
            # base only: one valid entry is enough to tell a table from a
            # computed pointer, and nothing is created from this branch.
            raw = ida_bytes.get_bytes(base, 2)
            if not raw or len(raw) < 2:
                return None
            tgt = seg | (raw[0] | (raw[1] << 8))
            if (tgt & 1) or not (lim.start_ea <= tgt < lim.end_ea):
                return None
            if not _plausible_code(self._rd, tgt, lim.end_ea - lim.start_ea,
                                   steps=8):
                return None
            return res

        targets = []
        for i in range(n):
            raw = ida_bytes.get_bytes(base + 2 * i, 2)
            if not raw or len(raw) < 2:
                return None
            w = raw[0] | (raw[1] << 8)
            tgt = seg | w
            if (tgt & 1) or not (lim.start_ea <= tgt < lim.end_ea):
                return None
            if not _plausible_code(self._rd, tgt, lim.end_ea - lim.start_ea,
                                   steps=8):
                return None
            targets.append(tgt)
        res["targets"] = targets
        res["count"] = n
        return res

    def ev_emu_insn(self, insn):
        """Create all cross references for one instruction.

        Per operand kind:
          * o_mem (Dadr / bit address)  -> dr_R / dr_W, dr_O for LEA
          * o_near (Radr / Cadr)        -> fl_CN for BL, fl_JN otherwise
          * o_phrase / o_reg / o_imm    -> no reference (register indirect or
                                           a value, not an address)
          * o_displ ([reg+disp])        -> no reference in general: the
                                           displacement is an address for a
                                           table base but a member offset for
                                           "L ER2,0x20[ER0]", and nothing at
                                           this level can tell them apart
                                           without guessing.  A *verified*
                                           jump table gets its reference from
                                           ev_is_switch, which knows the base
                                           from the "L ... / B ERn" pattern.
          * SWI #n                      -> fl_CN to the handler taken from the
                                           vector table (0x80 + 2n)
          * every non-stopping insn     -> fl_F to the next instruction; without
                                           it IDA treats each instruction as
                                           isolated (no flow, no functions,
                                           "; ---" lines)
          * stops (B, BAL, RT, RTI, BRK, BC with the undefined condition 0xF)
                                        -> no fl_F
        """
        if os.environ.get("NXU8_NO_EMU"):
            return True

        feat = C.MNEMONICS[insn.itype][1]
        name = C.MNEMONICS[insn.itype][0]
        nxt = insn.ea + insn.size
        self._refresh_map()

        for i in range(6):
            op = insn[i]
            if op.type == o_void:
                break
            is_read = bool(feat & (C.CF_USE1 << i))
            is_write = bool(feat & (C.CF_CHG1 << i))
            dref = ida_xref.dr_R if is_read else ida_xref.dr_W
            if op.type == o_mem:
                # create_op_data forces a data item at the operand address.  Two
                # cases must not do that:
                #   * LEA only computes an address; the target is frequently
                #     code.  fx-991CNX reset+2 is "LEA word_BEE6" while 0xBEE6
                #     is "MOV ER12,ER0" - the forced '.dw' then blocked the
                #     fl_F from 0xBEE2, the code never appeared, and the hole
                #     broke the function tail around it.
                #   * a target that is already code (a re-analysis pass).
                if name == "LEA":
                    dref = ida_xref.dr_O
                else:
                    if not idc.is_code(idc.get_full_flags(op.addr)):
                        pass  # DIAG create_op_data disabled
                    if is_read and is_write:
                        dref = ida_xref.dr_W
                insn.add_dref(op.addr, op.offb, dref)
            elif op.type == o_near:
                # only reference targets that really exist in the code segment:
                # a "B Cadr" to CSR:offset outside the loaded ROM (e.g. 0Fh:7E02h
                # on a 256 KB image) must not produce an out-of-segment cref
                tseg = ida_segment.getseg(op.addr)
                if tseg is None or op.addr >= tseg.end_ea:
                    continue
                if name == "BL":
                    insn.add_cref(op.addr, op.offb, ida_xref.fl_CN)
                else:
                    insn.add_cref(op.addr, op.offb, ida_xref.fl_JN)

        # BL/B ERn through a *computed* table: the table base is materialised in
        # registers, so the entries are the only place the targets appear.  This
        # is an additive pass: it adds refs (and therefore functions), it never
        # reclassifies or deletes anything.
        #
        # Two outcomes (see _resolve_call_table):
        #   * the block bound-checks the index -> the whole table is known, so
        #     every entry becomes an offset item with a dref to its handler and
        #     a cref from the call;
        #   * the length is not encoded in the block -> only the base is
        #     recorded: one dref plus a comment.  No entry, no code and no
        #     function is created from a guessed count.
        if name in ("BL", "B") and insn[0].type == o_reg:
            try:
                tbl = self._resolve_call_table(insn)
            except Exception:
                tbl = None
            if tbl is not None:
                table = tbl["base"]
                targets = tbl["targets"]
                creftype = ida_xref.fl_CN if name == "BL" else ida_xref.fl_JN
                segbase = (insn.ea >> 16) << 16
                for i, tgt in enumerate(targets or ()):
                    entry = table + 2 * i
                    insn.add_cref(tgt, 0, creftype)
                    # The item has to exist before a dref can be attached to it:
                    # "add_dref(from=2E5A): no defined item at 'from'" was the
                    # last (still undefined) table entry.
                    try:
                        if not idc.is_code(idc.get_full_flags(entry)):
                            ida_bytes.create_data(entry, idc.FF_WORD, 2,
                                                  ida_idaapi_badaddr())
                            idc.op_plain_offset(entry, 0, segbase)
                    except Exception:
                        pass
                    try:
                        ida_xref.add_dref(entry, tgt, ida_xref.dr_O)
                    except Exception:
                        pass
                    # IDA renders a based offset as "target - base"; when the
                    # base address carries a name (0x10000 is a real function)
                    # the line reads "handler - sub_10000", which hides the CSR
                    # semantics.  Spell the entry out the way the manual does:
                    # 0x<csr>:<16 bit offset>.
                    try:
                        idc.set_cmt(entry, "-> 0x%X:%04X" % (tgt >> 16,
                                                            tgt & 0xFFFF), 1)
                    except Exception:
                        pass
                # The table must be referenced *from* the instruction that reads
                # it.  add_dref(frm, to, type) - writing it the other way round
                # (add_dref(table, 0, ...)) put a dref from the table to address
                # 0: the table then had no incoming reference at all in the GUI
                # and the vector word at 0 gained a bogus one.
                try:
                    ida_xref.add_dref(tbl["load"], table, ida_xref.dr_R)
                except Exception as e:
                    print("nxu8: cannot reference table %04X from %06X: %s"
                          % (table, tbl["load"], e))
                try:
                    if targets:
                        idc.set_cmt(insn.ea,
                                    "%s through a computed table at 0x%04X "
                                    "(%d entries, index %s, segment-relative: "
                                    "targets are 0x%X:xxxx)"
                                    % (name, table, len(targets), tbl["index"],
                                       insn.ea >> 16), 1)
                    else:
                        idc.set_cmt(insn.ea,
                                    "%s through a computed table at 0x%04X "
                                    "(index %s; the block does not bound the "
                                    "index, so the length is not encoded here - "
                                    "the entries are data, not this code)"
                                    % (name, table, tbl["index"]), 1)
                except Exception:
                    pass
            elif name == "BL":
                # "BL ERn" reuses the current CSR, so the callee always lives in
                # the instruction's own code segment.  Say so: the register value
                # alone looks like a bare 16 bit offset.
                try:
                    if not ida_bytes.get_cmt(insn.ea, 1):
                        idc.set_cmt(insn.ea,
                                    "CSR=%d: target = 0x%X:<%s>"
                                    % (insn.ea >> 16, insn.ea >> 16,
                                       self._reg_name(insn[0].reg)), 1)
                except Exception:
                    pass

        # SWI #n jumps to the handler stored in the vector table
        if name == "SWI" and insn[0].type == o_imm:
            slot = 0x80 + 2 * (insn[0].value & 0x3F)
            w = ida_bytes.get_bytes(slot, 2)
            if w and len(w) == 2:
                handler = w[0] | (w[1] << 8)
                seg = ida_segment.getseg(insn.ea)
                if seg is not None and seg.start_ea <= handler < seg.end_ea and (handler & 1) == 0:
                    insn.add_cref(handler, 0, ida_xref.fl_CN)

        # fall-through flow
        stop = insn_is_stop(insn)
        if not stop:
            seg = ida_segment.getseg(insn.ea)
            if seg is not None and nxt < seg.end_ea:
                insn.add_cref(nxt, 0, ida_xref.fl_F)

        # stack pointer simulation
        delta = insn_sp_delta(insn)
        if delta:
            try:
                f = ida_funcs.get_func(insn.ea)
                if f is not None:
                    ida_frame.add_func_auto_stkpnt(f.start_ea, nxt, delta)
            except Exception:
                pass
        return True

    # ---------------- printing ----------------
    def ev_out_mnem(self, ctx):
        insn = ctx.insn
        if insn.itype == C.ITYPE["BC"]:
            cond = (insn.auxpref >> 4) & 0xF
            name = C.COND_MNEM[C.COND_NAMES[cond]]
        else:
            name = C.MNEMONICS[insn.itype][0]
        # No size suffix: the manual defines one "L"/"ST" mnemonic and puts the
        # width in the register operand (R=1, ER=2, XR=4, QR=8 bytes), which is
        # also how the vendor assembler spells it.  "L ER4,[ER4]" is therefore a
        # 16 bit load by the operand, not by any suffix.
        ctx.out_line(name, ida_lines.COLOR_INSN)
        # pad to 8 characters like IDA does
        pad = 8 - len(name)
        for _ in range(max(pad, 0)):
            ctx.out_char(" ")
        ctx.out_char(" ")
        return 1

    def ev_out_insn(self, ctx):
        insn = ctx.insn
        ctx.out_mnemonic()
        n = 0
        for i in range(6):
            if insn[i].type == o_void:
                break
            if i:
                ctx.out_symbol(",")
                ctx.out_char(" ")
            self._print_dsr_prefix(ctx, insn, insn[i])
            ctx.out_one_operand(i)
            n += 1
        ctx.set_gen_cmt()
        ctx.flush_outbuf()
        return True

    def _print_dsr_prefix(self, ctx, insn, op):
        k = op.specval
        if k < C.K.MEM_EA or k > C.K.MEM_BIT:
            return
        kind = insn.auxpref & 3
        if kind == 0:
            return
        if kind == 1:
            val = (insn.auxpref >> 8) & 0xFF
            ctx.out_line("%02Xh:" % val, ida_lines.COLOR_KEYWORD)
        elif kind == 2:
            r = (insn.auxpref >> 16) & 0xF
            ctx.out_line("R%d:" % r, ida_lines.COLOR_KEYWORD)
        else:
            ctx.out_line("DSR:", ida_lines.COLOR_KEYWORD)

    def ev_out_operand(self, ctx, op):
        k = op.specval
        t = op.type
        if t == o_reg:
            ctx.out_register(reg_name(op.reg))
            if k == C.K.REG_BIT:
                ctx.out_symbol(".")
                ctx.out_long(op.specflag1, 10)
            return True
        if t == o_imm:
            ctx.out_symbol("#")
            v = op_signed_value(op)
            signed = v < 0 or (op.dtype == dt_word and (v & 0x8000))
            ctx.out_value(op, OOFW_IMM | OOF_SIGNED if signed else OOFW_IMM)
            return True
        if t == o_near:
            r = ctx.out_name_expr(op, op.addr, ida_idaapi_badaddr())
            if not r:
                ctx.out_tagon(ida_lines.COLOR_ERROR)
                ctx.out_btoa(op.addr, 16)
                ctx.out_tagoff(ida_lines.COLOR_ERROR)
            return True
        if t == o_mem:
            self._print_mem(ctx, op, op.addr)
            if k == C.K.MEM_BIT:
                ctx.out_symbol(".")
                ctx.out_long(op.specflag1, 10)
            return True
        if t == o_phrase:
            if op.reg == REG_IDX["EA"]:
                ctx.out_symbol("[")
                ctx.out_register(reg_name(op.reg))
                if op.specflag1 == 1:
                    ctx.out_symbol("+")
                ctx.out_symbol("]")
            else:
                ctx.out_symbol("[")
                ctx.out_register(reg_name(op.reg))
                ctx.out_symbol("]")
            return True
        if t == o_displ:
            # frame-pointer relative access: show the stack variable name
            if k != C.K.MEM_DISP6_BP and op.reg == REG_IDX[FRAME_POINTER]:
                d = op.addr - 0x10000 if op.addr & 0x8000 else op.addr
                if d:
                    f = ida_funcs.get_func(ctx.insn.ea) if ctx.insn else None
                    if f is not None:
                        nm = find_stkvar_name(f, d)
                        if nm:
                            ctx.out_line(nm, ida_lines.COLOR_DNAME)
                            return True
            # manual style: -0x40[FP] / 0x12[ER12]
            d = op.addr
            if d & 0x8000:
                d -= 0x10000
            ctx.out_line(("-0x%X" % -d) if d < 0 else ("0x%X" % d),
                         ida_lines.COLOR_NUMBER)
            ctx.out_symbol("[")
            if k == C.K.MEM_DISP6_BP:
                ctx.out_line("BP", ida_lines.COLOR_REG)
            elif k == C.K.MEM_DISP6_FP:
                ctx.out_line("FP", ida_lines.COLOR_REG)
            else:
                ctx.out_register(reg_name(op.reg))
            ctx.out_symbol("]")
            return True
        return False

    def ev_out_data(self, ctx, analyze_only):
        """Data items are left entirely to the kernel - deliberately.

        For this ISA the default is already correct: the item type gives
        ``.db``/``.dw``/``.dd``, ``op_plain_offset`` gives ``.dw handler`` with
        a cross reference for the vector table and the jump tables, and byte
        runs get their string form.  A specialization was attempted and
        dropped because IDA 9.5 does not expose the means to build one:

          * ``processor_t.out_data`` (the base implementation) is not a
            Python-visible attribute, so the default line cannot be produced
            and then extended;
          * ``outctx_t.gencmt`` is not exposed at all, so a trailing comment
            cannot be queued;
          * ``ctx.out_line()`` called from ``out_data`` does not reach the
            item buffer - returning a positive count yields an empty line.

        The hook is kept, returning 0, so that the behaviour is explicit
        rather than an accidental absence.
        """
        return 0

    @staticmethod
    def _struct_member_at(head, delta):
        """Name of the struct member (or member+offset) at head + delta.

        IDA's out_name_expr renders a member only when the operand points at the
        item start, so an access to SFR_ScreenVRAM.alpha_sign would otherwise
        degrade to a bare address.
        """
        tif = ida_typeinf.tinfo_t()
        try:
            if not ida_nalt.get_tinfo(tif, head) or not tif.is_struct():
                return None
            idx, udm = tif.get_udm_by_offset(delta * 8)
            if udm is None:
                return None
            off = udm.offset // 8
            if off == delta:
                return udm.name
            if off < delta < off + udm.size // 8:
                return "%s+0x%X" % (udm.name, delta - off)
        except Exception:
            # never let operand printing die: a bare address is an acceptable
            # fallback, an empty operand is not
            return None
        return None

    def _print_mem(self, ctx, op, addr):
        """Print a memory address, keeping the bus visible (C:code / D:data)."""
        if addr >= C.DATA_BASE:
            # a struct member reads better than a raw address, and IDA will not
            # render one for us when the operand is not the item start
            head = ida_bytes.get_item_head(addr)
            if head != ida_idaapi_badaddr() and head != addr:
                head_name = ida_name.get_name(head)
                member = None
                if head_name:
                    try:
                        member = self._struct_member_at(head, addr - head)
                    except Exception:
                        member = None
                if member:
                    ctx.out_line(head_name + "." + member, ida_lines.COLOR_DNAME)
                    return True
            # named data (e.g. from tags.json) wins over the numeric form
            if ida_name.get_name(addr):
                r = ctx.out_name_expr(op, addr, ida_idaapi_badaddr())
                if r:
                    return True
            ctx.out_symbol("D")
            ctx.out_symbol(":")
            ctx.out_long(addr - C.DATA_BASE, 16)
        else:
            r = ctx.out_name_expr(op, addr, ida_idaapi_badaddr())
            if not r:
                ctx.out_tagon(ida_lines.COLOR_ERROR)
                ctx.out_btoa(addr, 16)
                ctx.out_tagoff(ida_lines.COLOR_ERROR)
        return True

    def ev_get_function_retsize(self, frsize, func_ea):
        # the return address lives in LR (or is popped by "POP PC"), it is not
        # pushed by the call itself
        ida_pro.int_pointer.frompointer(frsize).assign(0)
        return 1

    def ev_is_sane_insn(self, insn, no_crefs):
        """Is this instruction likely to appear in the program?

        Per the IDA documentation: ``no_crefs`` == 1 means the instruction has
        no code reference to it and the kernel merely tries to convert some
        unexplored bytes into an instruction; return < 0 to veto that.  This is
        what keeps fonts, tables and fill patterns from being disassembled: the
        decoder accepts almost every byte pair, so without this veto the kernel
        would happily turn the whole ROM into instructions.
        """
        name = C.MNEMONICS[insn.itype][0]
        # invalid/undefined encodings
        if name == "BC" and ((insn.auxpref >> 4) & 0xF) == 0xF:
            return -1
        seg = ida_segment.getseg(insn.ea)
        for i in range(6):
            op = insn[i]
            if op.type == o_void:
                break
            # a direct branch/call outside the loaded image cannot be code
            if op.type == o_near:
                if seg is None or op.addr < seg.start_ea or op.addr >= seg.end_ea:
                    return -1
        # Speculative conversion ("no code reference reaches this address, the
        # kernel is just trying the bytes"):
        #
        #   * inside a function it is allowed - the kernel uses it to fill a gap
        #     in a body it is building, and refusing it loses real code (a
        #     blanket veto on fx-991CNX left 44 holes, several of them plain
        #     "PUSH LR" prologues);
        #   * outside a function it is allowed only for a PUSH, because that is
        #     how some functions are discovered at all - their entry has no
        #     cref, and a blanket veto cost 162 functions on fx-991CNX;
        #   * any other byte outside a function is refused: decoding an
        #     unexplored byte pair nearly always succeeds, so allowing it
        #     invents instructions inside tables, fonts and fill patterns, which
        #     is where the dangling "code with no reference at all" came from.
        if no_crefs:
            if ida_funcs.get_func(insn.ea) is None:
                if C.MNEMONICS[insn.itype][0] != "PUSH":
                    return -1
        return 1

    def ev_is_cond_insn(self, insn):
        name = C.MNEMONICS[insn.itype][0]
        if name == "BC" and ((insn.auxpref >> 4) & 0xF) != 0xE:
            return 1
        return -1

    def ev_is_call_insn(self, insn):
        return 1 if C.MNEMONICS[insn.itype][0] == "BL" else -1

    def ev_is_ret_insn(self, insn, flags):
        return 1 if insn_is_stop(insn) and not (C.MNEMONICS[insn.itype][1] & C.CF_JUMP) else -1

    def ev_is_indirect_jump(self, insn):
        name = C.MNEMONICS[insn.itype][0]
        if name in ("B", "BL") and insn[0].type == o_reg:
            return 1
        return -1

    def ev_may_be_func(self, insn, state):
        """Function start probability (1..100).  A PUSH is the usual prologue
        in this ABI (PUSH LR / PUSH ER..)."""
        name = C.MNEMONICS[insn.itype][0]
        if name == "PUSH":
            return 100
        return 0

    def ev_is_basic_block_end(self, insn, call_insn_stops_block):
        """A conditional branch ends a basic block; so does a stop instruction
        (B/BAL/RT/RTI/BRK/POP PC).  No delay slots on this core."""
        if insn_is_stop(insn):
            return 1
        if C.MNEMONICS[insn.itype][0] == "BC":
            return 1
        return -1

    def ev_calc_spdelta(self, spdelta, insn):
        """SP change of one instruction, used by the stack view and by the
        decompiler to keep track of the frame."""
        d = insn_sp_delta(insn)
        if d is None:
            return 0
        try:
            spdelta.assign(d)
        except Exception:
            try:
                spdelta.val = d
            except Exception:
                return 0
        return 1

    def ev_get_frame_retsize(self, frsize, pfn):
        return self.ev_get_function_retsize(frsize, pfn.start_ea)

    # ---------------- stack frame ----------------
    def ev_create_func_frame(self, pfn):
        """Build the frame from the prologue (see define_frame).

        Locals live below FP at negative displacements, incoming stack
        arguments above it at positive ones, so both become real stack
        variables and the listing shows "var_6" instead of "0xFFFFFFFA[FP]".
        """
        try:
            return 1 if define_frame(pfn) else 0
        except Exception as e:
            print("nxu8: create_func_frame(%#x) failed: %s" % (pfn.start_ea, e))
            return 0

    # ---------------- calling convention ----------------
    # Measured on 3366 BL sites (tools/abi_probe.py):
    #   * arguments are set up in ER0, ER2 (occasionally R0/R1/R2/R3 for
    #     sub-word parameters) -> the first two word arguments live in
    #     ER0 and ER2, further ones are pushed on the stack
    #   * the result is read back from R0 / ER0
    #   * ER4..ER14 are callee saved: prologues push XR4 (ER4..ER6) and
    #     QR8 (ER8..ER14) when they need those registers
    ARG_REGS = ("ER0", "ER2")
    RET_REGS = ("ER0",)

    def ev_get_cc_regs(self, regs, cc):
        try:
            arg = regs.argregs
            ret = regs.retregs
        except Exception:
            return 0
        try:
            arg.clear()
            ret.clear()
            for name in self.ARG_REGS:
                arg.push_back(REG_IDX[name])
            for name in self.RET_REGS:
                ret.push_back(REG_IDX[name])
            regs.nregs = len(REG_NAMES)
            # registers a call may destroy: everything except the callee saved
            # set ER4..ER14 and the stack pointer
            spoils = 0
            keep = set([REG_IDX[FRAME_POINTER], REG_IDX[BASE_POINTER],
                        REG_IDX["SP"]])
            for name in ("ER4", "ER6", "ER8", "ER10", "ER12"):
                keep.add(REG_IDX[name])
            for r in range(len(REG_NAMES)):
                if r not in keep:
                    spoils |= (1 << r)
            regs.spoils = spoils
        except Exception:
            pass
        return 1

    def ev_calc_arglocs(self, fti):
        """Assign the first word arguments to ER0/ER2, the rest to the stack.

        The frame/stack layout for the remaining arguments is left to IDA:
        they are pushed by the caller, which matches the [FP+16] style reads
        seen in real code.
        """
        try:
            n = fti.size()
        except Exception:
            return 0
        nreg = len(self.ARG_REGS)
        for i in range(n):
            try:
                arg = fti[i]
                size = arg.type.get_size()
                if size <= 0:
                    size = 2
                if i < nreg and size <= 2:
                    arg.argloc.set_reg1(REG_IDX[self.ARG_REGS[i]])
                else:
                    # stack argument: offset is filled in by IDA
                    arg.argloc.set_stkoff(0)
            except Exception:
                return 0
        return 1

    def ev_calc_retloc(self, retloc, rettype, cc):
        try:
            size = rettype.get_size()
        except Exception:
            size = 2
        if size <= 0:
            return 0
        try:
            retloc.set_reg1(REG_IDX[self.RET_REGS[0]])
        except Exception:
            return 0
        return 1

    # ---------------- switch tables ----------------
    def ev_is_switch(self, si, insn):
        """Recognise the nX-U8 switch idiom.

        The Casio compiler emits a table of 16 bit absolute code addresses and
        dispatches through a register:

            CMP  R0, #0Ah            ; bounds check
            BGT  default
            SLL  R0, #1              ; index -> byte offset
            L    ER0, 0x5D4A[ER0]    ; target = table[index]
            B    ER0

        so the table base is the displacement of the load and the index
        register is the one the load adds.  fx-991CNX has 15 such indirect
        jumps; the alternative form (base assembled with MOV R,#lo / R,#hi)
        is left to the kernel.
        """
        if os.environ.get("NXU8_NO_SWITCH"):
            return 0            # diagnostic: is IDA's own detection enough?
        if C.MNEMONICS[insn.itype][0] not in ("B", "BL"):
            return 0
        if insn[0].type != o_reg or insn[0].specval != C.K.ER:
            return 0
        jumped = insn[0].reg
        f = ida_funcs.get_func(insn.ea)
        lo = f.start_ea if f is not None else 0

        ea = insn.ea
        for _ in range(8):
            ea = idc.prev_head(ea)
            if ea == idc.BADADDR or ea < lo:
                return 0
            ins = ida_ua.insn_t()
            if ida_ua.decode_insn(ins, ea) <= 0:
                return 0
            name = C.MNEMONICS[ins.itype][0]
            if name == "L" and ins[0].type == o_reg and ins[0].reg == jumped \
                    and ins[1].type == o_displ:
                # a DSR prefix means the displacement is an offset inside a
                # data segment, not a code table base
                if ins.auxpref & 3:
                    return 0
                base = ins[1].addr
                if base >= C.DATA_BASE or base == 0 or (base & 1):
                    return 0
                idx_reg = ins[1].reg
                seg_base = insn.ea & ~0xFFFF
                ncases, _last = scan_switch_table(base, insn.ea, idx_reg,
                                                  seg_base)
                if ncases <= 0:
                    return 0
                try:
                    si.jumps = base
                    si.ncases = ncases
                    # entries are 16 bit offsets inside the segment of the
                    # dispatching code (see scan_switch_table)
                    si.elbase = seg_base
                    si.regnum = idx_reg
                    si.startea = insn.ea
                    si.lowcase = 0
                    si.ind_lowcase = 0
                    si.set_jtable_element_size(2)
                    si.set_jtable_size(ncases)
                    # The entries are 16 bit offsets inside the segment of the
                    # dispatching code, and "B ERn" keeps CSR, so the target is
                    # seg_base | entry.  SWI_ELBASE is what makes IDA add
                    # si.elbase to every element - setting elbase without the
                    # flag is silently ignored.
                    if seg_base:
                        si.elbase = seg_base
                        si.flags |= ida_nalt.SWI_ELBASE
                    else:
                        si.elbase = 0
                except Exception:
                    return 0
                # NOTE: the table is deliberately NOT built here.  ev_is_switch
                # may be called more than once per jump while the kernel settles
                # on a switch, and building the table from an early, still-wrong
                # si writes .dw items over whatever that range covers - which is
                # how fx-999CNCW lost the real code at 0x3FC2A ("BL 0x3441C"
                # turned into ".dw 0F301h" with no switch left owning it).  The
                # kernel builds the table itself and link_switch_tables() adds
                # the reference to it after the analysis is finished.
                return 1
            if name in ("B", "BL", "BAL", "RT", "RTI", "BRK", "BC"):
                return 0
        return 0

    def ev_calc_switch_cases(self, casevec, targets, insn_ea, si):
        """Targets of a switch table whose entries are segment-relative.

        The table holds 16 bit offsets, so the real target is
        ``(insn_ea & ~0xFFFF) | entry``.  IDA's own table walk would read the
        entries as absolute addresses and put the code in the wrong segment, so
        the switch is marked custom and the targets are produced here.
        """
        try:
            base = si.jumps
            n = si.ncases
        except Exception:
            return 0
        if not base or n <= 0:
            return 0
        seg_base = insn_ea & ~0xFFFF
        ok = 0
        for i in range(n):
            w = ida_bytes.get_word(base + 2 * i)
            if w is None:
                break
            target = seg_base | w
            if (target & 1) or not (0x100 <= target < C.CODE_SIZE):
                break
            try:
                if casevec is not None:
                    inner = ida_xref.casevec_t()
                    inner.push_back(i)
                    casevec.push_back(inner)
                if targets is not None:
                    targets.push_back(target)
                ok += 1
            except Exception:
                return 1 if ok else 0
        return 1 if ok else 0

    def ev_create_switch_xrefs(self, jumpea, si):
        """Create the switch table, then reference it from the loading insn.

        The reference is added *after* create_switch_table(): building the
        table redefines the items over its range, and a dref attached to the
        table start before that does not survive.
        """
        ok = 0
        try:
            ok = 1 if ida_xref.create_switch_table(jumpea, si) else 0
        except Exception:
            ok = 0
        try:
            load_ea = _find_switch_load(jumpea, si.jumps)
            if load_ea is not None:
                ida_xref.add_dref(load_ea, si.jumps, ida_xref.dr_R)
        except Exception as e:
            print("nxu8: switch table dref failed: %s" % e)
        return ok

    def ev_set_proc_options(self, options, confidence):
        opts = (options or "").strip()
        if not opts:
            return ida_idp.IDPOPT_OK
        for part in opts.replace(";", ",").split(","):
            part = part.strip()
            if not part:
                continue
            if "=" in part:
                key, val = part.split("=", 1)
            else:
                key, val = part, ""
            if key.lower() in ("profile", "map") and val in C.PROFILES:
                try:
                    node = ida_netnode.netnode(NETNODE)
                    node.supstr("profile", val)
                except Exception:
                    return ida_idp.IDPOPT_ERNAME
                self.memmap = None
            else:
                return ida_idp.IDPOPT_ERNAME
        return ida_idp.IDPOPT_OK

    # ---------------- misc ----------------
    def ev_get_autocmt(self, insn):
        kind = insn.auxpref & 3
        if kind == 1:
            return "data segment %02Xh" % ((insn.auxpref >> 8) & 0xFF)
        if kind == 2:
            return "data segment from R%d" % ((insn.auxpref >> 16) & 0xF)
        if kind == 3:
            return "data segment from DSR"
        return None


def ida_idaapi_badaddr():
    import ida_idaapi
    return ida_idaapi.BADADDR


# --------------------------------------------------------------------------
class nxu8_processor_t(nxu8_processor_base):
    id = 0x8101
    psnames = ["nxu8"]
    plnames = ["LAPIS nX-U8/100"]
    assembler = {
        "flag": 0,
        "uflag": 0,
        "name": "nX-U8/100 assembler",
        "header": ["; nX-U16/100 module"],
        "origin": ".org",
        "end": ".end",
        "cmnt": ";",
        "ascsep": '"',
        "accsep": "'",
        "esccodes": '"\'',
        "a_ascii": ".ascii",
        "a_byte": ".db",
        "a_word": ".dw",
        "a_dword": ".dd",
        "a_qword": ".dq",
        "a_float": ".float",
        "a_double": ".double",
        "a_bss": ".ds %s",
        "a_equ": "equ",
        "a_seg": "seg",
        "a_curip": "$",
        "a_public": "",
        "a_weak": "",
        "a_extrn": ".extern",
        "a_comdef": "",
        "a_align": ".align",
        "lbrace": "(",
        "rbrace": ")",
        "a_mod": "%",
        "a_band": "&",
        "a_bor": "|",
        "a_xor": "^",
        "a_bnot": "~",
        "a_shl": "<<",
        "a_shr": ">>",
        "a_sizeof_fmt": "size %s",
        "flag2": 0,
        "a_include_fmt": '.include "%s"',
    }


class nxu16_processor_t(nxu8_processor_base):
    id = 0x8102
    psnames = ["nxu16"]
    plnames = ["LAPIS nX-U16/100"]
    assembler = nxu8_processor_t.assembler


def PROCESSOR_ENTRY_NXU8():
    return nxu8_processor_t()


def PROCESSOR_ENTRY_NXU16():
    return nxu16_processor_t()
