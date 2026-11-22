# -*- coding: utf-8 -*-
"""nX-U8/100 and nX-U16/100 instruction set core (no IDA dependency).

Instruction encodings follow CasioEmuMsvc's disassembler, which is validated
against real ROMs; the LAPIS manuals (FEUZ0317A0-U8-INST-05 and
FEUL-U16-100-INST-03) are the authority for the memory model used here:

  * two independent buses: program/code space (1 MB, byte addressed, 16
    physical segments of 32 kilowords) and data space (16 MB, 256 segments of
    64 kB).  The same address reads different content on each bus.
  * the ROM window is a range inside data segment #0 where data reads are
    redirected to program/code space; its bounds are device specific.
  * a DSR prefix word (0xE3pp / 0x90dF / 0xFE9F) selects the data physical
    segment of the immediately following memory access.  It is folded into
    that instruction here.

Both cores share the same instruction encodings (verified table by table in
the two manuals); they differ in pipeline, data bus width and timing only.
"""

CODE_BASE = 0x0000000
CODE_SIZE = 0x0100000
DATA_BASE = 0x01000000
DATA_SIZE = 0x1000000

# --------------------------------------------------------------------------
# operand kinds (kept in operand_t.specval by the IDA module)
# --------------------------------------------------------------------------
class K:
    NONE = 0
    R = 1            # byte general register
    ER = 2           # 16 bit general register
    XR = 3           # 32 bit general register
    QR = 4           # 64 bit general register
    CR = 5           # control register byte
    CER = 6
    CXR = 7
    CQR = 8
    PSW = 9
    EPSW = 10
    ECSR = 11
    ELR = 12
    LR = 13
    EA = 14
    SP = 15
    CSR = 16
    DSR = 17
    PC = 18
    IMM = 20         # immediate value
    MEM_EA = 30      # [EA]
    MEM_EA_INC = 31  # [EA+]
    MEM_ER = 32      # [ERm]
    MEM_DISP16_ER = 33
    MEM_DISP6_BP = 34
    MEM_DISP6_FP = 35
    MEM_DADR = 36    # direct address, data space
    MEM_RADR = 37    # pc relative
    MEM_CADR = 38    # 20 bit code address
    REG_BIT = 39     # Rn.bit
    MEM_BIT = 40     # Dadr.bit

# data-space operand kinds: only these are affected by a DSR prefix
DSR_OPERAND_KINDS = (K.MEM_EA, K.MEM_EA_INC, K.MEM_ER, K.MEM_DISP16_ER,
                     K.MEM_DISP6_BP, K.MEM_DISP6_FP, K.MEM_DADR,
                     K.MEM_BIT)

FLOW_NONE = 0
FLOW_BRANCH = 1
FLOW_CALL = 2
FLOW_RET = 4
FLOW_STOP = 8

# --------------------------------------------------------------------------
# mnemonics; the list index is the IDA itype
# --------------------------------------------------------------------------
# Instruction features.  These are IDA's insn_t feature bits (insn_t::CF_*);
# the values MUST match ida_idp exactly, otherwise the kernel misinterprets
# them (e.g. a wrong CF_USE1 == CF_STOP breaks the whole execution flow).
# nxu8_ida.py asserts them against ida_idp at load time.
CF_USE1, CF_USE2, CF_USE3, CF_USE4 = 0x0100, 0x0200, 0x0400, 0x0800
CF_CHG1, CF_CHG2, CF_CHG3, CF_CHG4 = 0x0004, 0x0008, 0x0010, 0x0020
CF_CALL, CF_STOP, CF_JUMP = 0x0002, 0x0001, 0x4000
CF_SHFT = 0x8000

MNEMONICS = [
    ("<undef>", 0, "undefined instruction"),
    ("MOV", CF_USE2 | CF_CHG1, "Move"),
    ("ADD", CF_USE1 | CF_USE2 | CF_CHG1, "Add"),
    ("ADDC", CF_USE1 | CF_USE2 | CF_CHG1, "Add with carry"),
    ("SUB", CF_USE1 | CF_USE2 | CF_CHG1, "Subtract"),
    ("SUBC", CF_USE1 | CF_USE2 | CF_CHG1, "Subtract with borrow"),
    ("CMP", CF_USE1 | CF_USE2, "Compare"),
    ("CMPC", CF_USE1 | CF_USE2, "Compare with borrow"),
    ("AND", CF_USE1 | CF_USE2 | CF_CHG1, "Logical AND"),
    ("OR", CF_USE1 | CF_USE2 | CF_CHG1, "Logical OR"),
    ("XOR", CF_USE1 | CF_USE2 | CF_CHG1, "Logical exclusive OR"),
    ("SLL", CF_USE1 | CF_USE2 | CF_CHG1 | CF_SHFT, "Shift left logical"),
    ("SLLC", CF_USE1 | CF_USE2 | CF_CHG1 | CF_SHFT, "Shift left logical through carry"),
    ("SRA", CF_USE1 | CF_USE2 | CF_CHG1 | CF_SHFT, "Shift right arithmetic"),
    ("SRL", CF_USE1 | CF_USE2 | CF_CHG1 | CF_SHFT, "Shift right logical"),
    ("SRLC", CF_USE1 | CF_USE2 | CF_CHG1 | CF_SHFT, "Shift right logical through carry"),
    ("MUL", CF_USE1 | CF_USE2 | CF_CHG1, "Multiply"),
    ("DIV", CF_USE1 | CF_USE2 | CF_CHG1, "Divide"),
    ("DAA", CF_USE1 | CF_CHG1, "Decimal adjust after addition"),
    ("DAS", CF_USE1 | CF_CHG1, "Decimal adjust after subtraction"),
    ("NEG", CF_USE1 | CF_CHG1, "Negate"),
    ("EXTBW", CF_USE1 | CF_CHG1, "Sign extend byte to word"),
    ("L", CF_USE2 | CF_CHG1, "Load"),
    ("ST", CF_USE1 | CF_USE2, "Store"),
    ("LEA", CF_CHG1, "Load effective address"),
    ("PUSH", CF_USE1, "Push"),
    ("POP", CF_CHG1, "Pop"),
    ("B", CF_USE1 | CF_JUMP | CF_STOP, "Branch (unconditional)"),
    ("BL", CF_USE1 | CF_CALL, "Branch with link"),
    ("BC", CF_USE1 | CF_JUMP, "Branch on condition"),
    ("BAL", CF_USE1 | CF_JUMP | CF_STOP, "Branch always"),
    ("SWI", CF_USE1, "Software interrupt"),
    ("BRK", CF_STOP, "Break"),
    ("RT", CF_STOP, "Return"),
    ("RTI", CF_STOP, "Return from interrupt"),
    ("NOP", 0, "No operation"),
    ("EI", 0, "Enable interrupts"),
    ("DI", 0, "Disable interrupts"),
    ("SC", 0, "Set carry"),
    ("RC", 0, "Reset carry"),
    ("CPLC", 0, "Complement carry"),
    ("TB", CF_USE1, "Test bit"),
    ("SB", CF_USE1 | CF_CHG1, "Set bit"),
    ("RB", CF_USE1 | CF_CHG1, "Reset bit"),
    ("INC", CF_USE1 | CF_CHG1, "Increment memory"),
    ("DEC", CF_USE1 | CF_CHG1, "Decrement memory"),
    ("DSR", CF_CHG1, "Set data segment register"),
]
ITYPE = {name: i for i, (name, _, _) in enumerate(MNEMONICS)}

COND_NAMES = ["GE", "LT", "GT", "LE", "GES", "LTS", "GTS", "LES",
              "NE", "EQ", "NV", "OV", "PS", "NS", "AL", "UNDEF"]
COND_MNEM = {"GE": "BGE", "LT": "BLT", "GT": "BGT", "LE": "BLE",
             "GES": "BGES", "LTS": "BLTS", "GTS": "BGTS", "LES": "BLES",
             "NE": "BNE", "EQ": "BEQ", "NV": "BNV", "OV": "BOV",
             "PS": "BPS", "NS": "BNS", "AL": "BAL", "UNDEF": "BC"}
COND_ALIAS = {"NC": "GE", "CY": "LT", "NZ": "NE", "Z": "EQ", "ZF": "EQ"}


def sign8(v):
    return v - 0x100 if v & 0x80 else v


def sign7(v):
    return v - 0x80 if v & 0x40 else v


def sign6(v):
    return v - 0x40 if v & 0x20 else v


# --------------------------------------------------------------------------
class Op(object):
    __slots__ = ("kind", "reg", "value", "bit", "size")

    def __init__(self, kind, reg=-1, value=0, bit=-1, size=1):
        self.kind, self.reg, self.value, self.bit, self.size = kind, reg, value, bit, size

    def __repr__(self):
        return "Op(k=%d,r=%d,v=%#x,b=%d)" % (self.kind, self.reg, self.value, self.bit)


class Insn(object):
    __slots__ = ("ea", "size", "idx", "mnem", "ops", "flow", "cond",
                 "dsr_kind", "dsr_value", "dsr_reg", "raw")

    def __init__(self):
        self.ea = 0
        self.size = 0
        self.idx = 0
        self.mnem = ""
        self.ops = []
        self.flow = FLOW_NONE
        self.cond = -1
        self.dsr_kind = 0
        self.dsr_value = 0
        self.dsr_reg = -1
        self.raw = b""

    def __repr__(self):
        return "<%s %s @%#x>" % (self.mnem, self.ops, self.ea)


# --------------------------------------------------------------------------
class MemMap(object):
    """Data-space -> code-space aliasing (the ROM window) plus RAM ranges."""

    def __init__(self, name="flat", romwin=None, ram=None):
        self.name = name
        self.romwin = romwin or []      # [(data_start, size, code_start)]
        self.ram = ram or []            # [(start, size)]

    def to_code(self, daddr):
        for start, size, cstart in self.romwin:
            if start <= daddr < start + size:
                return cstart + (daddr - start)
        return None

    def resolve(self, daddr):
        """Static data address -> ('code'|'data', idb_address)"""
        c = self.to_code(daddr)
        if c is not None:
            return ("code", CODE_BASE + c)
        return ("data", DATA_BASE + daddr)

    def __repr__(self):
        return "MemMap(%s)" % self.name


PROFILES = {
    # CasioEmuMsvc Peripheral/ROMWindow.cpp : HW_ES_PLUS
    # RAM ranges from GetRamBaseAddr/GetRamSize (Peripheral/BatteryBackedRAM.cpp)
    "u8-esplus": MemMap("u8-esplus",
                        romwin=[(0x00000, 0x08000, 0x00000),
                                (0x10000, 0x10000, 0x10000),
                                (0x20000, 0x10000, 0x20000),
                                (0x80000, 0x10000, 0x00000)],
                        ram=[(0x8000, 0x0E00)]),
    # HW_CLASSWIZ (ClassWiz gen1: fx-991CN X ...)
    "u16-classwiz": MemMap("u16-classwiz",
                           romwin=[(0x00000, 0x0D000, 0x00000),
                                   (0x10000, 0x10000, 0x10000),
                                   (0x20000, 0x10000, 0x20000),
                                   (0x30000, 0x10000, 0x30000),
                                   (0x50000, 0x10000, 0x00000)],
                           ram=[(0xD000, 0x2000)]),
    # HW_CLASSWIZ_II (ClassWiz gen2: CW), real hardware mapping
    "u16-classwiz2": MemMap("u16-classwiz2",
                            romwin=[(0x00000, 0x09000, 0x00000),
                                    (0x10000, 0x10000, 0x10000),
                                    (0x20000, 0x10000, 0x20000),
                                    (0x30000, 0x10000, 0x30000),
                                    (0x40000, 0x10000, 0x40000),
                                    (0x50000, 0x10000, 0x50000),
                                    (0x70000, 0x02000, 0x5E000),
                                    (0x80000, 0x10000, 0x00000),
                                    (0x90000, 0x10000, 0x10000),
                                    (0xA0000, 0x10000, 0x20000),
                                    (0xB0000, 0x10000, 0x30000),
                                    (0xC0000, 0x10000, 0x40000),
                                    (0xD0000, 0x10000, 0x50000),
                                    (0xF0000, 0x02000, 0x5E000)],
                            ram=[(0x9000, 0x6000)]),
    # nothing aliases: every data access is data memory
    "flat": MemMap("flat"),
}


def profile_name_for_size(size):
    if size <= 0x20000:
        return "u8-esplus"
    if size <= 0x40000:
        return "u16-classwiz"
    return "u16-classwiz2"


def profile_for_size(size, u16=True):
    return PROFILES[profile_name_for_size(size)]


# --------------------------------------------------------------------------
# interrupt vector table
# --------------------------------------------------------------------------
# Taken from the LAPIS device definition files shipped with LEXIDE-Omega:
#
#   ML610CASES.DCL  (U8DevTool\DTU8_tools\dtu8\Dcl)   ES PLUS era
#   ML620906.DCL    (u8dev\Target_definitions\Dcl)    [TARGET] GROUP=Casio Classwiz I
#   ML620909.DCL    (u8dev\Target_definitions\Dcl)    [TARGET] GROUP=Casio Classwiz II
#
# The DCL files carry the slot -> peripheral mapping in their "#DEFCODE" block
# under "VECTOR AREA".  Note that all three DCL files declare
#
#       #CORE "nX-U8/100"
#
# even for ML620906/ML620909: LEXIDE-Omega has no "nX-U16" architecture id, so
# the vendor files spell the core family that way.  The authoritative family flag
# is [CORE] FAMILY_ID in the matching .TRG file (U8 for ML610CASES, U16 for both
# ML620906 and ML620909), which is also what the silicon is.
#
# Slots 0x00..0x08 are fixed by the architecture (manual section "interrupt"):
#  0x00 initial stack pointer      0x02 reset
#  0x04 BRK                        0x06 NMICE (in-circuit emulator only)
#  0x08 NMI = watchdog timer       (the DCL names it WDTINT)
# 0x80..0xFE SWI0..SWI63           (SWI_VECTOR region in the DCL)
VECTOR_HEAD = {
    0x00: "sp_init",
    0x02: "reset",
    0x04: "brk",
    0x06: "nmice",
    0x08: "wdtint",
}

# ML610CASES (nX-U8/100, ES PLUS): 27 maskable sources
VECTORS_U8 = {
    0x10: "p00int", 0x12: "p01int", 0x14: "p02int", 0x16: "p03int",
    0x18: "p04int", 0x1A: "p05int",
    0x20: "sio0int",
    0x24: "sadint",
    0x2C: "i2c1int", 0x2E: "i2c0int",
    0x30: "tm0int", 0x32: "tm1int", 0x34: "tm4int", 0x36: "tm5int",
    0x40: "ua0int", 0x42: "ua1int",
    0x58: "tm2int", 0x5A: "tm3int", 0x5C: "tm6int", 0x5E: "tm7int",
    0x60: "pw0int", 0x62: "pw1int",
    0x6A: "t128hint",
    0x6E: "t32hint",
    0x70: "t16hint",
    0x76: "t2hint",
}

# ML620906 / ML620909 (nX-U16/100, ClassWiz I and II): identical tables,
# 47 maskable sources.
VECTORS_U16 = {
    0x10: "exi0int", 0x12: "exi1int", 0x14: "exi2int", 0x16: "exi3int",
    0x18: "exi4int", 0x1A: "exi5int", 0x1C: "exi6int", 0x1E: "exi7int",
    0x20: "sio0int", 0x22: "siof0int",
    0x26: "i2c1int",
    0x28: "ua0int", 0x2A: "ua1int", 0x2C: "uaf0int", 0x2E: "uaf1int",
    0x30: "i2cf0int", 0x32: "i2cf1int",
    0x3A: "loscint", 0x3C: "vlsint", 0x3E: "md0int",
    0x40: "sadint", 0x42: "radint",
    0x48: "cmp0int", 0x4A: "cmp1int",
    0x50: "tm0int", 0x52: "tm1int", 0x54: "tm2int", 0x56: "tm3int",
    0x58: "tm4int", 0x5A: "tm5int", 0x5C: "tm6int", 0x5E: "tm7int",
    0x60: "ftm0int", 0x62: "ftm1int", 0x64: "ftm2int", 0x66: "ftm3int",
    0x68: "rtc1int", 0x6A: "al11int", 0x6E: "tm1kint",
    0x70: "ltb0int", 0x72: "ltb1int", 0x74: "ltb2int", 0x76: "lcdfrint",
    0x78: "rtc2int", 0x7A: "al12int", 0x7C: "rtc0int", 0x7E: "al10int",
}

PROFILE_VECTORS = {
    "u8-esplus": VECTORS_U8,
    "u16-classwiz": VECTORS_U16,
    "u16-classwiz2": VECTORS_U16,
    "flat": VECTORS_U16,
}

# device-name table for the profile -> DCL mapping (for comments / reports)
PROFILE_DEVICE = {
    "u8-esplus": "ML610CASES",
    "u16-classwiz": "ML620906",
    "u16-classwiz2": "ML620909",
    "flat": "ML620906",
}


def vector_names(profile):
    """Full slot -> name map for a device profile."""
    table = dict(VECTOR_HEAD)
    table.update(PROFILE_VECTORS.get(profile, VECTORS_U16))
    for n in range(64):
        table[0x80 + 2 * n] = "swi%d" % n
    return table


def vector_name(profile, ea):
    return vector_names(profile).get(ea, "vec_%02X" % ea)


# --------------------------------------------------------------------------
# DSR prefix recognition
# --------------------------------------------------------------------------
def dsr_prefix(w0):
    if (w0 & 0xFF00) == 0xE300:
        return (1, w0 & 0xFF, -1)          # 0xE3 pp : segment immediate
    if (w0 & 0xF00F) == 0x900F:
        return (2, 0, (w0 >> 4) & 0xF)     # 0x90 dF : segment from Rd
    if w0 == 0xFE9F:
        return (3, 0, -1)                  # use current DSR
    return None


# --------------------------------------------------------------------------
# L/ST families
# --------------------------------------------------------------------------
# kind_code (low nibble) -> (register kind, width)
LS_CLASS = {0: (K.R, 1), 1: (K.R, 1),
            2: (K.ER, 2), 3: (K.ER, 2),
            4: (K.XR, 4), 5: (K.XR, 4),
            6: (K.QR, 8), 7: (K.QR, 8)}


def _reg_op(rkind, n):
    if rkind == K.R:
        return Op(K.R, reg=n & 0xF, size=1)
    if rkind == K.ER:
        if n & 1:
            return None
        return Op(K.ER, reg=n, size=2)
    if rkind == K.XR:
        if n & 3:
            return None
        return Op(K.XR, reg=n, size=4)
    if n & 7:
        return None
    return Op(K.QR, reg=n, size=8)


def _ls_form(w0):
    """Return (rkind, width, is_store, op_kind, extra) for an L/ST pattern."""
    hi = (w0 >> 12) & 0xF
    b76 = (w0 >> 6) & 3
    n4 = (w0 >> 8) & 0xF
    # Disp6[BP]/[FP]: high nibble D = byte class, B = word class;
    # bits 7..6 = 00/01 (load BP/FP) or 10/11 (store BP/FP)
    if hi in (0xB, 0xD):
        rkind, width = (K.R, 1) if hi == 0xD else (K.ER, 2)
        if rkind == K.ER and (n4 & 1):
            return None
        is_store = b76 >= 2
        k = K.MEM_DISP6_BP if (b76 & 1) == 0 else K.MEM_DISP6_FP
        return (rkind, width, is_store, k, sign6(w0 & 0x3F))
    # Disp16[ERm]: low nibble 8/9, high nibble 9 = byte class, A = word class
    if (w0 & 0xF) in (8, 9):
        is_store = bool(w0 & 1)
        if hi == 0x9:
            rkind, width = K.R, 1
        elif hi == 0xA:
            rkind, width = K.ER, 2
        else:
            return None
        return (rkind, width, is_store, K.MEM_DISP16_ER, ((w0 >> 5) & 7) * 2)
    kc = w0 & 0xF
    if kc not in LS_CLASS:
        return None
    rkind, width = LS_CLASS[kc]
    is_store = (kc & 1) == 1
    low = w0 & 0xFF
    # [EA] / [EA+]
    if hi == 0x9 and low == 0x30 | kc:
        return (rkind, width, is_store, K.MEM_EA, 0)
    if hi == 0x9 and low == 0x50 | kc:
        return (rkind, width, is_store, K.MEM_EA_INC, 0)
    # direct address: 9 n 1 <kc>
    if hi == 0x9 and low == 0x10 | kc and rkind in (K.R, K.ER):
        return (rkind, width, is_store, K.MEM_DADR, 0)
    # [ERm]: 9 n m <kc> (bit 4 clear, byte/word only)
    if hi == 0x9 and (w0 & 0x1F) == kc and rkind in (K.R, K.ER):
        return (rkind, width, is_store, K.MEM_ER, ((w0 >> 5) & 7) * 2)
    return None


# --------------------------------------------------------------------------
def decode(rd, ea, memmap=None):
    """Decode one instruction at ea.  rd(ea, n) -> bytes|None."""
    if ea & 1:
        return None
    raw = rd(ea, 6)
    if not raw or len(raw) < 2:
        return None
    w0 = raw[0] | (raw[1] << 8)
    w1 = (raw[2] | (raw[3] << 8)) if len(raw) >= 4 else None

    pfx = dsr_prefix(w0)
    if pfx is not None:
        sub = _decode_one(raw[2:], ea + 2, memmap)
        if sub is not None and any(o.kind in DSR_OPERAND_KINDS for o in sub.ops):
            sub.ea = ea
            sub.size += 2
            sub.dsr_kind, sub.dsr_value, sub.dsr_reg = pfx
            sub.raw = raw[:sub.size]
            return sub
        ins = Insn()
        ins.ea, ins.size = ea, 2
        ins.idx = ITYPE["DSR"]
        ins.mnem = "DSR"
        if pfx[0] == 1:
            ins.ops = [Op(K.IMM, value=pfx[1], size=1)]
        elif pfx[0] == 2:
            ins.ops = [Op(K.R, reg=pfx[2], size=1)]
        else:
            ins.ops = [Op(K.DSR, size=1)]
        ins.raw = raw[:2]
        return ins
    return _decode_one(raw, ea, memmap)


def _decode_one(raw, ea, memmap):
    if len(raw) < 2:
        return None
    w0 = raw[0] | (raw[1] << 8)
    w1 = (raw[2] | (raw[3] << 8)) if len(raw) >= 4 else None
    n4 = (w0 >> 8) & 0xF
    m4 = (w0 >> 4) & 0xF
    op = w0 & 0xF
    hi = (w0 >> 12) & 0xF

    def mk(name, ops, size, flow=FLOW_NONE, cond=-1):
        ins = Insn()
        ins.ea, ins.size = ea, size
        ins.idx = ITYPE[name]
        ins.mnem = name
        ins.ops = ops
        ins.flow = flow
        ins.cond = cond
        ins.raw = raw[:size]
        return ins

    def need1():
        return w1 is not None

    # ---------------- fixed 16 bit encodings ----------------
    FIXED = {
        0xFFFF: ("BRK", [], FLOW_STOP),
        0xFE1F: ("RT", [], FLOW_RET),
        0xFE0F: ("RTI", [], FLOW_STOP),
        0xFE8F: ("NOP", [], FLOW_NONE),
        0xFE2F: ("INC", [Op(K.MEM_EA)], FLOW_NONE),
        0xFE3F: ("DEC", [Op(K.MEM_EA)], FLOW_NONE),
        0xFECF: ("CPLC", [], FLOW_NONE),
        0xED08: ("EI", [], FLOW_NONE),
        0xEBF7: ("DI", [], FLOW_NONE),
        0xED80: ("SC", [], FLOW_NONE),
        0xEB7F: ("RC", [], FLOW_NONE),
        0xF00C: ("LEA", [Op(K.MEM_DADR, value=0)], FLOW_NONE),   # placeholder
    }
    if w0 in FIXED:
        name, ops, fl = FIXED[w0]
        if name == "LEA":
            if not need1():
                return None
            return mk("LEA", [Op(K.MEM_DADR, value=w1, size=2)], 4, fl)
        return mk(name, list(ops), 2, fl)

    # ---------------- L / ST ----------------
    lf = _ls_form(w0)
    if lf is not None:
        rkind, width, is_store, okind, extra = lf
        dst = _reg_op(rkind, n4)
        if dst is None:
            return None
        if okind == K.MEM_ER:
            obj = Op(K.MEM_ER, reg=extra, size=width)
        elif okind == K.MEM_DISP16_ER:
            if not need1():
                return None
            obj = Op(K.MEM_DISP16_ER, reg=extra, value=w1, size=width)
        elif okind in (K.MEM_DISP6_BP, K.MEM_DISP6_FP):
            obj = Op(okind, disp=extra, size=width) if False else Op(okind, value=extra, size=width)
        elif okind == K.MEM_DADR:
            if not need1():
                return None
            obj = Op(K.MEM_DADR, value=w1, size=width)
        else:
            obj = Op(okind, size=width)
        size = 4 if okind in (K.MEM_DADR, K.MEM_DISP16_ER) else 2
        if size == 4 and not need1():
            return None
        return mk("ST" if is_store else "L", [dst, obj], size)

    # ---------------- two-operand byte register ops (8 n m op) ----------------
    if hi == 0x8 and op <= 0xE:
        NAMES = {0x0: "MOV", 0x1: "ADD", 0x2: "AND", 0x3: "OR", 0x4: "XOR",
                 0x5: "CMPC", 0x6: "ADDC", 0x7: "CMP", 0x8: "SUB",
                 0x9: "SUBC", 0xA: "SLL", 0xB: "SLLC", 0xC: "SRL",
                 0xD: "SRLC", 0xE: "SRA"}
        if op in NAMES:
            return mk(NAMES[op], [Op(K.R, reg=n4, size=1),
                                  Op(K.R, reg=m4, size=1)], 2)

    # ---------------- immediate byte ops (op n imm8) ----------------
    if hi in (0x0, 0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7):
        NAMES = {0x0: "MOV", 0x1: "ADD", 0x2: "AND", 0x3: "OR", 0x4: "XOR",
                 0x5: "CMPC", 0x6: "ADDC", 0x7: "CMP"}
        return mk(NAMES[hi], [Op(K.R, reg=n4, size=1),
                              Op(K.IMM, value=w0 & 0xFF, size=1)], 2)

    # ---------------- shift by immediate: 9 n 0www A..E ----------------
    if hi == 0x9 and (w0 & 0x80) == 0 and op in (0xA, 0xB, 0xC, 0xD, 0xE):
        NAMES = {0xA: "SLL", 0xB: "SLLC", 0xC: "SRL", 0xD: "SRLC", 0xE: "SRA"}
        return mk(NAMES[op], [Op(K.R, reg=n4, size=1),
                              Op(K.IMM, value=(w0 >> 4) & 7, size=1)], 2)

    # ---------------- ER register ops ----------------
    if hi == 0xF and (n4 & 1) == 0:
        if op == 0x5 and (m4 & 1) == 0:
            return mk("MOV", [Op(K.ER, reg=n4, size=2), Op(K.ER, reg=m4, size=2)], 2)
        if op == 0x6 and (m4 & 1) == 0:
            return mk("ADD", [Op(K.ER, reg=n4, size=2), Op(K.ER, reg=m4, size=2)], 2)
        if op == 0x7 and (m4 & 1) == 0:
            return mk("CMP", [Op(K.ER, reg=n4, size=2), Op(K.ER, reg=m4, size=2)], 2)
        if op == 0x9:
            return mk("DIV", [Op(K.ER, reg=n4, size=2), Op(K.R, reg=m4, size=1)], 2)
        if op == 0x4:
            return mk("MUL", [Op(K.ER, reg=n4, size=2), Op(K.R, reg=m4, size=1)], 2)

    # ---------------- MOV/ADD ERn,#imm7 and ADD SP,#imm8 ----------------
    if hi == 0xE and (w0 & 0x100) == 0:
        v = sign7(w0 & 0x7F)
        name = "ADD" if (w0 & 0x80) else "MOV"
        return mk(name, [Op(K.ER, reg=n4, size=2), Op(K.IMM, value=v, size=2)], 2)
    if hi == 0xE:
        if (w0 & 0xFF00) == 0xE100:
            return mk("ADD", [Op(K.SP, size=2),
                              Op(K.IMM, value=sign8(w0 & 0xFF), size=2)], 2)
        if (w0 & 0xFF00) == 0xE900:
            return mk("MOV", [Op(K.PSW, size=1), Op(K.IMM, value=w0 & 0xFF, size=1)], 2)
        if (w0 & 0xFF00) == 0xE500 and (w0 & 0xC0) == 0:
            return mk("SWI", [Op(K.IMM, value=w0 & 0x3F, size=1)], 2)

    # ---------------- MOV to/from control registers ----------------
    if hi == 0xA:
        lowb = w0 & 0xFF
        # --- byte register encoded in bits 11..8 (nibble2 = n) ---
        if lowb == 0x03:
            return mk("MOV", [Op(K.R, reg=n4, size=1), Op(K.PSW, size=1)], 2)
        if lowb == 0x04:
            return mk("MOV", [Op(K.R, reg=n4, size=1), Op(K.EPSW, size=1)], 2)
        if lowb == 0x07:
            return mk("MOV", [Op(K.R, reg=n4, size=1), Op(K.ECSR, size=1)], 2)
        if lowb == 0x05 and (n4 & 1) == 0:
            return mk("MOV", [Op(K.ER, reg=n4, size=2), Op(K.ELR, size=2)], 2)
        if lowb == 0x0D and (n4 & 1) == 0:
            return mk("MOV", [Op(K.ELR, size=2), Op(K.ER, reg=n4, size=2)], 2)
        # --- byte register encoded in bits 7..4 (nibble3 = m, nibble2 = 0) ---
        if n4 == 0:
            if op == 0x0B:
                return mk("MOV", [Op(K.PSW, size=1), Op(K.R, reg=m4, size=1)], 2)
            if op == 0x0C:
                return mk("MOV", [Op(K.EPSW, size=1), Op(K.R, reg=m4, size=1)], 2)
            if op == 0x0F:
                return mk("MOV", [Op(K.ECSR, size=1), Op(K.R, reg=m4, size=1)], 2)
        # --- control register n,m ---
        if op == 0x0E:
            return mk("MOV", [Op(K.CR, reg=n4, size=1), Op(K.R, reg=m4, size=1)], 2)
        if op == 0x06:
            return mk("MOV", [Op(K.R, reg=n4, size=1), Op(K.CR, reg=m4, size=1)], 2)
        # --- stack pointer moves: "A n m A", register number 1 standing for SP
        #
        #       MOV ERn,SP  =  A n 1 A       e.g. 0xAE1A  MOV ER14,SP
        #       MOV SP,ERm  =  A 1 m A       e.g. 0xA1EA  MOV SP,ER14
        #
        # Register number 1 is odd and therefore never a valid ER index, which
        # is what makes it usable as the SP code.  The old code keyed off
        # "lowb == 0x1A", which pins m to 1 and made the MOV SP,ERm direction
        # unreachable - so every function epilogue failed to decode at that
        # instruction and IDA could not work out where the function ends.
        if op == 0x0A:
            if n4 == 0x1 and (m4 & 1) == 0:
                return mk("MOV", [Op(K.SP, size=2), Op(K.ER, reg=m4, size=2)], 2)
            if m4 == 0x1 and (n4 & 1) == 0:
                return mk("MOV", [Op(K.ER, reg=n4, size=2), Op(K.SP, size=2)], 2)

    # ---------------- coprocessor data transfers (F n x D) ----------------
    if hi == 0xF and op == 0xD:
        mode = (w0 >> 4) & 0xF
        TABLE = {
            0x0: (K.CR, 0), 0x1: (K.CR, 1),
            0x2: (K.CER, 0), 0x3: (K.CER, 1),
            0x4: (K.CXR, 0), 0x5: (K.CXR, 1),
            0x6: (K.CQR, 0), 0x7: (K.CQR, 1),
            0x8: (K.CR, 2), 0x9: (K.CR, 3),
            0xA: (K.CER, 2), 0xB: (K.CER, 3),
            0xC: (K.CXR, 2), 0xD: (K.CXR, 3),
            0xE: (K.CQR, 2), 0xF: (K.CQR, 3),
        }
        if mode in TABLE:
            k, m = TABLE[mode]
            scale = {K.CR: 1, K.CER: 2, K.CXR: 4, K.CQR: 8}[k]
            reg = n4
            obj = Op(K.MEM_EA if (m & 1) == 0 else K.MEM_EA_INC)
            if m < 2:
                return mk("MOV", [Op(k, reg=reg, size=scale), obj], 2)
            return mk("MOV", [obj, Op(k, reg=reg, size=scale)], 2)

    # ---------------- PUSH / POP ----------------
    if hi == 0xF and op == 0xE:
        mode = (w0 >> 4) & 0xF
        if mode == 0x0:
            return mk("POP", [Op(K.R, reg=n4, size=1)], 2)
        if mode == 0x1:
            return mk("POP", [Op(K.ER, reg=n4, size=2)], 2)
        if mode == 0x2 and (n4 & 3) == 0:
            return mk("POP", [Op(K.XR, reg=n4, size=4)], 2)
        if mode == 0x3 and (n4 & 7) == 0:
            return mk("POP", [Op(K.QR, reg=n4, size=8)], 2)
        if mode == 0x4:
            return mk("PUSH", [Op(K.R, reg=n4, size=1)], 2)
        if mode == 0x5:
            return mk("PUSH", [Op(K.ER, reg=n4, size=2)], 2)
        if mode == 0x6 and (n4 & 3) == 0:
            return mk("PUSH", [Op(K.XR, reg=n4, size=4)], 2)
        if mode == 0x7 and (n4 & 7) == 0:
            return mk("PUSH", [Op(K.QR, reg=n4, size=8)], 2)
        if mode == 0x8:
            # register_list = { a, p, s, l } in bits 0..3 (manual pattern
            # "1111_lepa_1000").  For POP the list means:
            #   bit0 a = EA
            #   bit1 p = PC + CSR   <- this is the return (CasioEmuMsvc
            #                          OP_POPL: "if (value & 2) reg_pc = Pop16()")
            #   bit2 s = PSW
            #   bit3 l = LR + LCSR
            # The compiler's non-leaf epilogue is "PUSH LR ... POP PC": it
            # saves the link and returns through the stack.  Treating bit1 as
            # LR (as this table used to) turned every such return into a plain
            # "POP LR" that fell through into the next function.
            ops = []
            if n4 & 1:
                ops.append(Op(K.EA, size=2))
            if n4 & 2:
                ops.append(Op(K.PC, size=3))
            if n4 & 4:
                ops.append(Op(K.PSW, size=1))
            if n4 & 8:
                ops.append(Op(K.LR, size=3))
            if ops:
                return mk("POP", ops, 2)
            return None
        if mode == 0xC:
            # same list for PUSH, but the exception side is pushed:
            #   bit1 e = ECSR + ELR, bit2 = EPSW, bit3 l = LR + LCSR
            ops = []
            if n4 & 1:
                ops.append(Op(K.EA, size=2))
            if n4 & 2:
                ops.append(Op(K.ELR, size=3))
            if n4 & 4:
                ops.append(Op(K.EPSW, size=1))
            if n4 & 8:
                ops.append(Op(K.LR, size=3))
            if ops:
                return mk("PUSH", ops, 2)
            return None

    # ---------------- bit access ----------------
    if hi == 0xA and (w0 & 0x80) == 0 and op in (0x0, 0x1, 0x2):
        NAMES = {0x0: "SB", 0x1: "TB", 0x2: "RB"}
        return mk(NAMES[op], [Op(K.REG_BIT, reg=n4, bit=(w0 >> 4) & 7, size=1)], 2)
    if hi == 0xA and (w0 & 0x80) == 0x80 and op in (0x0, 0x1, 0x2) and n4 == 0:
        if not need1():
            return None
        NAMES = {0x0: "SB", 0x1: "TB", 0x2: "RB"}
        return mk(NAMES[op], [Op(K.MEM_BIT, value=w1, bit=(w0 >> 4) & 7, size=1)], 4)

    # ---------------- LEA ----------------
    # LEA [ERm]     : F 0 (2m) A   (nibble2 == 0, bit4 == 0)
    # LEA Disp16[ERm]: F 0 (2m) B  + second word
    if hi == 0xF and (w0 & 0x0F00) == 0 and (w0 & 0x10) == 0 and (w0 & 0xF) in (0xA, 0xB):
        mm = (w0 >> 5) & 7
        if (w0 & 0xF) == 0xA:
            return mk("LEA", [Op(K.MEM_ER, reg=mm * 2, size=2)], 2)
        if not need1():
            return None
        return mk("LEA", [Op(K.MEM_DISP16_ER, reg=mm * 2, value=w1, size=2)], 4)

    # ---------------- B / BL ERn ----------------
    # B  ERn : F 0 (2m) 2
    # BL ERn : F 0 (2m) 3
    if hi == 0xF and (w0 & 0x0F00) == 0 and (w0 & 0x10) == 0 and (w0 & 0xF) in (0x2, 0x3):
        mm = (w0 >> 5) & 7
        name = "BL" if (w0 & 0xF) == 3 else "B"
        return mk(name, [Op(K.ER, reg=mm * 2, size=2)], 2,
                  FLOW_CALL if name == "BL" else FLOW_BRANCH)

    # ---------------- B / BL Cadr ----------------
    if hi == 0xF and (w0 & 0xF0) == 0 and (w0 & 0xF) in (0x0, 0x1):
        if not need1():
            return None
        target = ((w0 >> 8) & 0xF) << 16 | w1
        name = "BL" if (w0 & 0xF) == 1 else "B"
        return mk(name, [Op(K.MEM_CADR, value=target, size=2)], 4,
                  FLOW_CALL if name == "BL" else FLOW_BRANCH)

    # ---------------- Bcond Radr ----------------
    if hi == 0xC:
        cond = (w0 >> 8) & 0xF
        # PC relative inside the current code segment: only the 16 bit offset
        # changes (manual 3.2 / Bcond)
        target = (ea & ~0xFFFF) | ((ea + 2 + sign8(w0 & 0xFF) * 2) & 0xFFFF)
        # condition 0xE is the unconditional form, 0xF is undefined
        name = "BAL" if cond == 0xE else "BC"
        flow = FLOW_STOP if cond == 0xE else (FLOW_BRANCH if cond != 0xF else FLOW_NONE)
        return mk(name, [Op(K.MEM_RADR, value=target, size=2)], 2, flow, cond)

    # DAA / DAS / NEG : 8 n 1 F / 8 n 3 F / 8 n 5 F
    if (w0 & 0xF00F) == 0x800F and (m4 & 1):
        NAMES = {0x1: "DAA", 0x3: "DAS", 0x5: "NEG"}
        if m4 in NAMES:
            return mk(NAMES[m4], [Op(K.R, reg=n4, size=1)], 2)

    # EXT BW ERn: 8 (2n+1) m F   (source is a byte register, nibble3 even)
    if (w0 & 0xF00F) == 0x800F and (n4 & 1) and (w0 & 0x10) == 0:
        m = (w0 >> 5) & 7
        return mk("EXTBW", [Op(K.ER, reg=(n4 - 1) & 0xF, size=2),
                            Op(K.R, reg=(m * 2) & 0xF, size=1)], 2)

    return None


# --------------------------------------------------------------------------
# convenience for tests / tools
# --------------------------------------------------------------------------
def decode_buffer(buf, base=0, memmap=None):
    """Decode a whole buffer linearly; returns (list_of_insn, n_undefined)."""
    out, bad = [], 0
    ea = base
    end = base + len(buf)

    def rd(a, n):
        off = a - base
        if off < 0 or off + n > len(buf):
            return buf[off:off + n] if 0 <= off < len(buf) else None
        return buf[off:off + n]

    while ea < end:
        ins = decode(rd, ea, memmap)
        if ins is None:
            bad += 1
            out.append(None)
            ea += 2
        else:
            out.append(ins)
            ea += ins.size
    return out, bad
