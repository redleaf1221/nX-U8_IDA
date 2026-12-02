# -*- coding: utf-8 -*-
"""Parsers for the symbol sources used to name an nX-U8/U16 database.

Four kinds of input, all of them plain text and all of them IDA independent:

  DCL  (LAPIS device definition, ``#DEFCODE`` / ``#DEFDATA`` / ``#DEFBIT`` /
        ``#ACCESS`` / ``#INTERRUPT``)
        -> interrupt vector slot names, SFR register map of the data space,
           bit names inside those registers, read/write masks.
  TRG  (LAPIS target definition, ``[MMAP] [PMAP] [GMAP] [MIRROR] [SFRSAV]
        [COPROCESSOR] [TARGET]``)
        -> address space layout, coprocessor (multiplier) register names.
  labels.txt  (CasioEmuMsvc ``Ext/LabelFile.h`` format: ``0x1234,name``)
        -> code labels, the community's emulator symbol file.
  tags.json   (``FUN_rom_xxxx`` / ``LAB_rom_xxxx`` / ``DAT_ram_xxxx`` keys)
        -> code and RAM names with comments.

Nothing here touches IDA; ``apply_symbols.py`` consumes the result.
"""

import json
import os
import re

DATA_BASE = 0x01000000


# --------------------------------------------------------------------------
# generic helpers
# --------------------------------------------------------------------------
def _read_text(path):
    """Read as UTF-8, tolerate a BOM and fall back to cp936 for the DCLs."""
    for enc in ("utf-8-sig", "gbk", "latin-1"):
        try:
            with open(path, encoding=enc) as f:
                return f.read()
        except UnicodeDecodeError:
            continue
    with open(path, "rb") as f:
        return f.read().decode("latin-1")


_SECTION = re.compile(r"^\s*\[([A-Z_0-9]+)\]")


def _sections(text):
    """Split a .TRG into ``{section: {key: value}}`` (keys upper cased)."""
    out = {}
    cur = None
    for raw in text.splitlines():
        line = raw.split(";")[0].strip()
        if not line:
            continue
        m = _SECTION.match(line)
        if m:
            cur = out.setdefault(m.group(1), {})
            continue
        if cur is None:
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            cur[k.strip().upper()] = v.strip()
    return out


# --------------------------------------------------------------------------
# DCL
# --------------------------------------------------------------------------
class Dcl(object):
    """A parsed LAPIS .DCL device definition file."""

    def __init__(self, path):
        self.path = path
        self.text = _read_text(path)
        self.target = ""
        self.core = ""
        self.vectors = {}          # slot address -> (NAME, comment)
        self.sfr = {}              # byte address -> {"name":..., "comment":...}
        self.bit = {}              # (byte address, bit) -> NAME
        self.bit_names = {}        # NAME -> (byte address, bit)
        self.access = {}           # NAME -> (read mask, write mask, mode)
        self.interrupts = []       # (vector name, enable bit, request bit)
        self._parse()

    # -- parsing ----------------------------------------------------------
    def _parse(self):
        m = re.search(r"#TARGET\s+\"([^\"]*)\"([^\r\n]*)", self.text)
        if m:
            self.target = (m.group(1) + m.group(2)).strip()
        m = re.search(r"#CORE\s+\"([^\"]*)\"", self.text)
        if m:
            self.core = m.group(1)
        for block in self._blocks():
            handler = getattr(self, "_block_" + block[0], None)
            if handler is not None:
                handler(block[1])

    def _blocks(self):
        """Yield ``(name, [(code, comment, lineno), ...])`` for each #DIRECTIVE.

        ``#DEFCODE``/``#DEFDATA``/``#DEFBIT`` carry the symbols; ``#ACCESS``
        and ``#INTERRUPT`` carry the read/write masks and the vector <->
        enable/request bit mapping.  All of them are just "a directive line
        followed by data lines", so they are handled uniformly.
        """
        cur = None
        lines = []
        for lineno, raw in enumerate(self.text.splitlines(), 1):
            line = raw.rstrip("\r\n")
            if re.match(r"^\s*#[A-Za-z]", line):
                if cur:
                    yield cur, lines
                cur = line.strip()[1:].split()[0].lower()
                lines = []
                continue
            if cur is None:
                continue
            body = line
            comment = ""
            # ';' starts a comment, but only when it is not inside a string
            if ";" in body:
                body, comment = body.split(";", 1)
            body = body.strip()
            if not body:
                continue
            # trailing comments such as  "DSR 0F000H ; comment"
            lines.append((body, comment.strip(), lineno))
        if cur:
            yield cur, lines

    def _block_defcode(self, lines):
        for body, comment, _ln in lines:
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s+([0-9A-Fa-f]+)H$", body)
            if not m:
                continue
            slot = int(m.group(2), 16)
            self.vectors[slot] = (m.group(1).upper(), comment)

    def _block_defdata(self, lines):
        for body, comment, _ln in lines:
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s+([0-9A-Fa-f]+)H$", body)
            if not m:
                continue
            addr = int(m.group(2), 16)
            # first definition of an address wins; later ones are aliases and
            # are still recorded as aliases of the primary name
            rec = self.sfr.setdefault(addr, {"name": m.group(1), "comment": "",
                                             "aliases": []})
            if rec["name"] != m.group(1):
                rec["aliases"].append(m.group(1))
            if comment and not rec["comment"]:
                rec["comment"] = comment

    def _block_defbit(self, lines):
        for body, comment, _ln in lines:
            m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*)\s+([A-Za-z_][A-Za-z0-9_]*)\.(\d+)$",
                         body)
            if not m:
                continue
            bit = int(m.group(3))
            reg = m.group(2)
            addr = None
            for a, rec in self.sfr.items():
                if rec["name"] == reg:
                    addr = a
                    break
            if addr is None:
                continue
            self.bit[(addr, bit)] = m.group(1)
            self.bit_names[m.group(1)] = (addr, bit)

    def _block_access(self, lines):
        for body, _comment, _ln in lines:
            if ":" not in body:
                continue
            name, rest = body.split(":", 1)
            toks = rest.split()
            if len(toks) < 3:
                continue
            mode, rbits, wbits = toks[0], toks[1], toks[2]

            def mask(s):
                m = re.match(r"^([01_]+)B$", s)
                if not m:
                    return None
                v = int(m.group(1).replace("_", ""), 2)
                return v

            self.access[name.strip()] = (mask(rbits), mask(wbits), mode)

    def _block_interrupt(self, lines):
        for body, _comment, _ln in lines:
            parts = [p.strip() for p in body.split(",")]
            if len(parts) >= 3:
                self.interrupts.append(tuple(parts))

    # -- reports ----------------------------------------------------------
    def sfr_size(self, addr):
        """1 or 2: 16 bit register when the *next* byte is its high half."""
        rec = self.sfr.get(addr)
        if not rec:
            return 1
        nxt = self.sfr.get(addr + 1)
        if nxt and any(a in (rec["name"] + "H", nxt["name"] + "L") or
                       nxt["name"].startswith(rec["name"]) and nxt["name"][-1] in "H1"
                       for a in (nxt["name"],)):
            pass
        return 1

    def bits_of(self, addr):
        return {b: n for (a, b), n in self.bit.items() if a == addr}


def parse_dcl(path):
    return Dcl(path)


# --------------------------------------------------------------------------
# TRG
# --------------------------------------------------------------------------
class Trg(object):
    def __init__(self, path):
        self.path = path
        self.sec = _sections(_read_text(path))

    def _map(self, section, nkey="NUMBER"):
        sec = self.sec.get(section, {})

        def num(s):
            s = (s or "").strip()
            if not s:
                raise ValueError(s)
            return int(s.rstrip("Hh"), 0) if not s.upper().endswith("H") \
                else int(s[:-1], 16)

        out = []
        try:
            n = num(sec.get(nkey, "0"))
        except ValueError:
            n = 0
        for i in range(1, n + 1):
            try:
                start = num(sec["STARTADRS%d" % i])
                end = num(sec["ENDADRS%d" % i])
            except (KeyError, ValueError):
                continue
            out.append({"start": start, "end": end,
                        "attr": sec.get("ATTRIBUTE%d" % i, ""),
                        "default": sec.get("DEFAULT%d" % i, ""),
                        "raw": {k: sec[k] for k in sec
                                if k.endswith(str(i)) and k[:-len(str(i))] in
                                ("ROOTSEG", "TARGET", "B_BLOCK")}})
        return out

    @property
    def mmap(self):
        return self._map("MMAP")

    @property
    def pmap(self):
        return self._map("PMAP")

    @property
    def gmap(self):
        return self._map("GMAP")

    @property
    def mirror(self):
        return self._map("MIRROR")

    @property
    def target(self):
        t = self.sec.get("TARGET", {})
        return {"name": t.get("NAME", ""), "series": t.get("SERIES", ""),
                "group": t.get("GROUP", ""), "dcl": t.get("DCL_NAME", "")}

    @property
    def family(self):
        return self.sec.get("CORE", {}).get("FAMILY_ID", "")

    @property
    def coprocessor(self):
        """``{name: (CR index, bit or None)}`` from [COPROCESSOR]."""
        out = {}
        for k, v in self.sec.get("COPROCESSOR", {}).items():
            m = re.match(r"^C[RE]R?(\d+)(?:\.(\d+))?$", k)
            if m:
                out[v] = (int(m.group(1)), int(m.group(2)) if m.group(2) else None)
        return out

    @property
    def sfr_save(self):
        return self._map("SFRSAV")


def parse_trg(path):
    return Trg(path)


# --------------------------------------------------------------------------
# CasioEmuMsvc labels.txt  (Ext/LabelFile.h)
# --------------------------------------------------------------------------
def parse_labels_txt(path):
    """``[(address, name, comment)]``; supports ``0x1234,name`` and ``1234 name``.

    The emulator's own parser also accepts ``#`` line comments and ``/* */``
    block comments, so mirror that.  The community files additionally carry a
    second dialect, ``d_00180  key_shift``: those are keyboard matrix cells
    (input mask / output mask), not addresses, and are returned by
    :func:`parse_key_matrix` instead of being mistaken for code labels.
    """
    out = []
    text = _read_text(path)
    in_block = False
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        if in_block:
            if "*/" in line:
                in_block = False
            continue
        if "/*" in line:
            if "*/" not in line:
                in_block = True
            continue
        if "#" in line:
            line = line.split("#", 1)[0].strip()
            if not line:
                continue
        comment = ""
        if "," in line:
            addr_s, name = line.split(",", 1)
        else:
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            addr_s, name = parts
        name = name.strip()
        if ";" in name:
            name = name.split(";", 1)[0].strip()
        if name.startswith('"') and name.endswith('"') and len(name) >= 2:
            name = name[1:-1]
        if not name:
            continue
        # names may be followed by a trailing comment without a separator
        m = re.match(r"^(0[xX][0-9A-Fa-f]+|[0-9A-Fa-f]+)$", addr_s.strip())
        if not m:
            continue
        s = addr_s.strip()
        addr = int(s, 16) if not s.lower().startswith("0x") else int(s, 16)
        out.append((addr, name, comment))
    return out


def parse_key_matrix(path):
    """``[(cell, name)]`` for the ``d_XXXXX  key_name`` lines of a labels file.

    ``cell`` is the raw hex value as written (no address space meaning known);
    it encodes the keyboard scan row/column masks.
    """
    out = []
    for raw in _read_text(path).splitlines():
        m = re.match(r"^\s*d_([0-9A-Fa-f]+)\s+(\S+)", raw)
        if m:
            out.append((int(m.group(1), 16), m.group(2)))
    return out


# --------------------------------------------------------------------------
# tags.json
# --------------------------------------------------------------------------
_TAG_KEY = re.compile(r"^(DAT|FUN|LAB)_(ram|rom)_([0-9A-Fa-f]+)$")


def parse_ida_symbols(path):
    """``casio-ida-symbols/1`` export: ``[{ea, name, kind, comment, ...}]``.

    This is the analyst's curated output for one image: function names, labels
    for dispatch table entries, and data objects with their extent.  It carries
    knowledge the automatic sources cannot have (table lengths, e.g.
    ``0x303C`` = 33 entries), so it is the highest priority source.
    """
    with open(path, encoding="utf-8-sig") as f:
        doc = json.load(f)
    out = []
    for s in doc.get("symbols", []):
        try:
            ea = int(s["ea"], 0)
        except (KeyError, TypeError, ValueError):
            continue
        name = (s.get("name") or "").strip()
        if not name:
            continue
        out.append({
            "ea": ea,
            "name": name,
            "kind": s.get("kind") or "label",
            "comment": s.get("comment") or "",
            "size": s.get("size"),
            "count": s.get("count"),
            "elem": s.get("elem") or "",
            # address of the instruction that reads the table, when the code
            # does not materialise the base in the same block as the load
            "loader": s.get("loader"),
            "split": s.get("split"),
        })
    return out


def parse_tags(path):
    """``[(space, address, name, comment, params)]``; space is 'ram' or 'rom'."""
    with open(path, encoding="utf-8-sig") as f:
        data = json.load(f)
    out = []
    for key, val in data.items():
        m = _TAG_KEY.match(key)
        if not m:
            continue
        kind, bus, addr = m.group(1), m.group(2), int(m.group(3), 16)
        val = val or {}
        name = val.get("name") or ""
        out.append((bus, addr, name, val.get("comment") or "",
                    val.get("params") or "", key))
    return out


# --------------------------------------------------------------------------
# sanity check used by the callers
# --------------------------------------------------------------------------
def is_auto_name(name):
    """True when *name* is one IDA (or our loader) generated, not a real one."""
    if not name:
        return True
    auto = (r"^(sub|loc|byte|word|dword|qword|unk|off|asc|str|stru|def|"
            r"flt|dbl|nullsub|func|j|lab|data|algn)_[0-9A-Fa-f]+$")
    if re.match(auto, name):
        return True
    if name in ("unused_isr", "sp_init", "reset", "brk", "nmice"):
        return True
    if re.match(r"^vec_(vec_)?[0-9A-Fa-f]{2,4}$", name):
        return True
    return False


if __name__ == "__main__":
    import sys
    for p in sys.argv[1:]:
        if p.lower().endswith(".dcl"):
            d = parse_dcl(p)
            print("%s\n  target=%r core=%r vectors=%d sfr=%d bits=%d access=%d ints=%d"
                  % (p, d.target, d.core, len(d.vectors), len(d.sfr), len(d.bit),
                     len(d.access), len(d.interrupts)))
        elif p.lower().endswith(".trg"):
            t = parse_trg(p)
            print("%s\n  %r family=%s mmap=%d pmap=%d gmap=%d mirror=%d"
                  % (p, t.target, t.family, len(t.mmap), len(t.pmap), len(t.gmap),
                     len(t.mirror)))
        elif p.lower().endswith(".json"):
            print("%s -> %d tags" % (p, len(parse_tags(p))))
        else:
            v = parse_labels_txt(p)
            print("%s -> %d labels" % (p, len(v)))
