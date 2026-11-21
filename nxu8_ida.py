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
import ida_xref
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
        return int(insn[1].value)
    if name == "MOV" and insn[0].specval == C.K.SP:
        return None          # SP <- ERm, not statically known
    return 0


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


# --------------------------------------------------------------------------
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
        return 0

    def notify_newfile(self, fname):
        self.memmap = None
        return 0

    def notify_oldfile(self, fname):
        self.memmap = None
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
        """Resolve a static data address to an IDB address.

        The full 24 bit data address (DSR:offset) is resolved through the device
        map, so data segments that the MMU aliases onto program/code memory
        (SEGCON / ROM window, e.g. data seg 8..13 on ClassWiz II) point into the
        code segment and produce code references.
        """
        seg = 0
        if d.dsr_kind == 1:
            seg = d.dsr_value & 0xFF
        daddr = (seg << 16) | (value & 0xFFFF)
        return self.memmap.resolve(daddr)[1]

    # ---------------- emulation / xrefs ----------------
    def ev_emu_insn(self, insn):
        """Create all cross references for one instruction.

        Per instruction class:
          * data operands           -> dr_R / dr_W into the data segment, or
                                       into the code segment for ROM-window
                                       addresses (already resolved by the
                                       loader/profile)
          * BL (direct)             -> fl_CN to the callee
          * B / BAL / BC (direct)   -> fl_JN to the branch target
          * SWI #n                  -> fl_CN to the handler taken from the
                                       vector table (0x80 + 2n)
          * every non-stopping insn -> fl_F to the next instruction; without it
                                       IDA treats each instruction as isolated
                                       (no flow, no functions, "; ---" lines)
          * stops (B, BAL, RT, RTI, BRK, BC with the undefined condition 0xF)
                                    -> no fl_F
        """
        feat = C.MNEMONICS[insn.itype][1]
        name = C.MNEMONICS[insn.itype][0]
        nxt = insn.ea + insn.size

        for i in range(6):
            op = insn[i]
            if op.type == o_void:
                break
            is_read = bool(feat & (C.CF_USE1 << i))
            is_write = bool(feat & (C.CF_CHG1 << i))
            dref = ida_xref.dr_R if is_read else ida_xref.dr_W
            if op.type == o_mem:
                insn.create_op_data(op.addr, op)
                if name == "LEA":
                    dref = ida_xref.dr_O
                elif is_read and is_write:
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
            signed = op.value < 0 or (op.dtype == dt_word and (op.value & 0x8000))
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

    def _print_mem(self, ctx, op, addr):
        """Print a memory address, keeping the bus visible (C:code / D:data)."""
        if addr >= C.DATA_BASE:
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
        # speculative conversion only: reject runs of identical words
        # (fill patterns / tables) and lone words surrounded by data
        if no_crefs:
            raw = ida_bytes.get_bytes(insn.ea, 6)
            if raw and len(raw) == 6:
                w0 = raw[0] | (raw[1] << 8)
                if (raw[2] | (raw[3] << 8)) == w0 and (raw[4] | (raw[5] << 8)) == w0:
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

    def ev_set_proc_options(self, options, confidence):
        """Accept ``-pnxu16:profile=flat`` style processor options."""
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
