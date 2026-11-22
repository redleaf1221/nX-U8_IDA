#!/usr/bin/env python3
# -*- coding: utf-8 -*-
r"""Robust parser and normalizer for the nX-U8 disassembly text dumps.

The dumps are produced by a third party disassembler and are line oriented,
with a fixed-ish column layout::

    000000   00 F0 FE 93        B       00h:0A978h
    000006   6E 00              MOV     R0, #110
    00193A   33 F3              Unrecognized command
    001926   FF 03              MOV     R3, #255

Columns, left to right: a six hex digit address, two or four hex bytes (each
byte written as two hex digits and separated by a single space), a mnemonic and
finally the operands.  A run of two or more spaces separates the columns.

The naive regex ``^([0-9A-Fa-f]{6})\s+((?:[0-9A-Fa-f]{2}(?:\s+|$))+)\s*(.*)$``
is unsafe: ``BC`` is itself two hex digits, so a greedy byte run swallows the
mnemonic of a ``BC <cond>, <target>`` line.  The byte field is therefore matched
lazily and only accepted when the two-space column gap follows it, so the byte
count (2 or 4) is recovered exactly.  A token based fallback covers dumps that
use a single space before the mnemonic.

Public API
----------
Rec                       one parsed record: ea, data, mnemonic, operands, raw
SkippedLine               one line that could not be parsed (blank lines too)
SpanIssue                 an address gap or overlap between two records
AlignmentError            raised by iter_spans(..., strict=True)
parse_file(path)          -> list[Rec]; the module level ``skipped`` is refilled
parse_text(text)          -> list[Rec] (same, for an in-memory string)
iter_spans(path)          yields (start_ea, size, Rec) and collects SpanIssues
check_alignment(path)     -> list[SpanIssue]
find_alignment_issues(r)  -> list[SpanIssue] for an iterable of Rec
norm(rec)                 -> (MNEMONIC, canonical operand string)
normalize_operands(m, o)  operand canonicalisation used by norm()
normalize_condition(t)    nX-U8/100 condition alias -> canonical condition name
is_pseudo(mnemonic)       True for "Unrecognized command" / "Wrong format ..."
read_text(path)           decode a dump (UTF-8, optional BOM, any newlines)

Usage::

    python disas_txt.py <disas.txt> [more.txt ...]
"""

from __future__ import annotations

import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable, Iterator, Sequence

__all__ = [
    "Rec",
    "SkippedLine",
    "SpanIssue",
    "AlignmentError",
    "HEX6_RE",
    "skipped",
    "parse_file",
    "parse_text",
    "read_text",
    "iter_spans",
    "check_alignment",
    "find_alignment_issues",
    "norm",
    "normalize_mnemonic",
    "normalize_operands",
    "normalize_condition",
    "is_pseudo",
    "MNEMONICS",
    "COND_NAMES",
    "COND_INDEX",
    "COND_ALIASES",
    "CONDITIONAL_MNEMONICS",
]

# ---------------------------------------------------------------------------
# records
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class Rec:
    """One parsed disassembly line.

    ``data`` keeps the bytes in the order they are printed in the file (which is
    also the order they appear in the ROM image).  ``raw`` is the original line
    without its line terminator.
    """

    ea: int
    data: bytes
    mnemonic: str
    operands: str
    raw: str

    @property
    def size(self) -> int:
        """Instruction size in bytes (normally 2 or 4)."""
        return len(self.data)

    @property
    def end_ea(self) -> int:
        """Address of the first byte after this instruction."""
        return self.ea + len(self.data)


@dataclass(frozen=True)
class SkippedLine:
    """A line that could not be turned into a :class:`Rec` (blank lines too)."""

    line_no: int
    raw: str
    reason: str


@dataclass(frozen=True)
class SpanIssue:
    """An address discontinuity between two consecutive records.

    ``delta`` is ``record.ea - (previous.ea + previous.size)``: positive means a
    gap (bytes in the dump are missing), negative means an overlap (the same
    address was disassembled twice).  ``index`` is the zero based index of the
    offending record in the parsed record list.
    """

    kind: str  # "gap" or "overlap"
    ea: int
    prev_ea: int
    prev_size: int
    delta: int
    index: int

    @property
    def size(self) -> int:
        """Magnitude of the discontinuity in bytes."""
        return abs(self.delta)


class AlignmentError(Exception):
    """Raised by :func:`iter_spans` in strict mode on the first discontinuity."""

    def __init__(self, issue: SpanIssue) -> None:
        super().__init__(
            "%s at 0x%06X: previous 0x%06X+%d, delta %+d"
            % (issue.kind, issue.ea, issue.prev_ea, issue.prev_size, issue.delta)
        )
        self.issue = issue


# ---------------------------------------------------------------------------
# line grammar
# ---------------------------------------------------------------------------

#: A line starts with a six hex digit address (public, used for coverage stats).
HEX6_RE = re.compile(r"^[0-9A-Fa-f]{6}")

_ADDR_RE = re.compile(r"^(?P<ea>[0-9A-Fa-f]{6})(?P<gap>[ \t]+)(?P<rest>\S.*)$")

# The byte field is matched lazily: one byte then up to three more, each
# separated by exactly one space, and the match is only valid if a run of two
# or more spaces (the column gap) follows it.  Lazy matching is what keeps a
# "BC" mnemonic from being eaten as a third/fourth byte.
_BYTES_RE = re.compile(
    r"^(?P<bytes>[0-9A-Fa-f]{2}(?: [0-9A-Fa-f]{2}){0,3}?)"
    r"(?P<gap>[ \t]{2,})(?P<tail>.*)$"
)

_BYTE_RE = re.compile(r"[0-9A-Fa-f]{2}\Z")
_FIELD_SEP_RE = re.compile(r"[ \t]{2,}")

#: Mnemonics seen in the dumps; only the single-space fallback needs this list.
MNEMONICS = frozenset(
    """
    BRK MOV BC BL ADD CMP L ST PUSH AND ADDC B POP CMPC OR XOR LEA SUB RT TB
    SUBC SLL MUL SLLC DAA SRL DAS SRLC SB RB INC DIV SRA DEC NOP EI SWI NEG
    EXTBW RTI RC SC DI DSR<- DSR
    """.split()
)

_PSEUDO_PREFIXES = ("UNRECOGNIZED", "WRONG FORMAT")

#: Lines skipped by the most recent :func:`parse_file` / :func:`parse_text` call.
skipped: list[SkippedLine] = []


def is_pseudo(mnemonic: str) -> bool:
    """True for the pseudo entries ("Unrecognized command", "Wrong format ...")."""
    text = mnemonic.strip().upper()
    return text.startswith(_PSEUDO_PREFIXES)


def _split_byte_field(rest: str) -> tuple[str, str] | None:
    """Split the text right after the address into ``(bytes, tail)``.

    Returns ``None`` when no byte field can be recognised.  The primary path
    relies on the two-or-more-space column gap produced by the disassembler; the
    fallback handles a single-space layout by stopping at the first token that
    is a known mnemonic or not a two digit hex byte.
    """
    match = _BYTES_RE.match(rest)
    if match is not None:
        return match.group("bytes"), match.group("tail")

    tokens = rest.split(" ")
    if not tokens or _BYTE_RE.match(tokens[0]) is None:
        return None
    count = 1
    while count < 4 and count < len(tokens):
        token = tokens[count]
        if token.upper() in MNEMONICS:
            break
        if _BYTE_RE.match(token) is None:
            break
        count += 1
    tail = " ".join(tokens[count:]).strip()
    if not tail:
        return None
    return " ".join(tokens[:count]), tail


def _parse_line(line: str) -> tuple[Rec | None, str]:
    """Parse one line; return ``(record, "")`` or ``(None, reason)``."""
    match = _ADDR_RE.match(line)
    if match is None:
        return None, "no six hex digit address"

    fields = _split_byte_field(match.group("rest"))
    if fields is None:
        return None, "no byte field followed by a column gap"
    byte_text, tail = fields

    parts = _FIELD_SEP_RE.split(tail, maxsplit=1)
    mnemonic = parts[0].strip()
    operands = parts[1].strip() if len(parts) > 1 else ""
    if len(parts) == 1:
        # Single-space dump: there is no column gap after the mnemonic, so split
        # a bare mnemonic from its operands at the first space.  Multi-word
        # pseudo entries ("Unrecognized command") are left untouched.
        head, _, rest = tail.partition(" ")
        if rest.strip() and head.upper() in MNEMONICS:
            mnemonic, operands = head.strip(), rest.strip()

    if not mnemonic:
        return None, "empty mnemonic field"

    try:
        data = bytes.fromhex(byte_text)
    except ValueError:  # pragma: no cover - the regex only admits hex digits
        return None, "invalid hex byte field"
    if not data:
        return None, "empty byte field"

    if len(data) > 4:  # pragma: no cover - the regex caps this already
        return None, "more than four bytes in the byte field"

    return (
        Rec(
            ea=int(match.group("ea"), 16),
            data=data,
            mnemonic=mnemonic,
            operands=operands,
            raw=line,
        ),
        "",
    )


# ---------------------------------------------------------------------------
# parsing entry points
# ---------------------------------------------------------------------------


def read_text(path: str | Path) -> str:
    """Read a dump as UTF-8, tolerating a byte order mark."""
    return Path(path).read_text(encoding="utf-8-sig")


def parse_text(text: str, *, skipped_out: list[SkippedLine] | None = None) -> list[Rec]:
    """Parse dump text into records.

    Every line that does not match the grammar (blank lines included) is
    appended to the module level :data:`skipped` list, and to ``skipped_out``
    when one is supplied, instead of aborting the parse.
    """
    skipped.clear()
    records: list[Rec] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if not line.strip():
            skipped.append(SkippedLine(line_no=line_no, raw=line, reason="blank line"))
            continue
        record, reason = _parse_line(line)
        if record is None:
            skipped.append(SkippedLine(line_no=line_no, raw=line, reason=reason))
        else:
            records.append(record)
    if skipped_out is not None:
        skipped_out.extend(skipped)
    return records


def parse_file(path: str | Path, *, skipped_out: list[SkippedLine] | None = None) -> list[Rec]:
    """Parse a disassembly text file into a list of :class:`Rec`."""
    return parse_text(read_text(path), skipped_out=skipped_out)


# ---------------------------------------------------------------------------
# contiguity / alignment checks
# ---------------------------------------------------------------------------


def find_alignment_issues(records: Iterable[Rec]) -> list[SpanIssue]:
    """Return every address gap or overlap between consecutive records."""
    issues: list[SpanIssue] = []
    previous: Rec | None = None
    for index, record in enumerate(records):
        if previous is not None:
            expected = previous.ea + previous.size
            delta = record.ea - expected
            if delta:
                issues.append(
                    SpanIssue(
                        kind="gap" if delta > 0 else "overlap",
                        ea=record.ea,
                        prev_ea=previous.ea,
                        prev_size=previous.size,
                        delta=delta,
                        index=index,
                    )
                )
        previous = record
    return issues


def iter_spans(
    path: str | Path,
    *,
    issues: list[SpanIssue] | None = None,
    strict: bool = False,
) -> Iterator[tuple[int, int, Rec]]:
    """Yield ``(start_ea, size, record)`` for every record in *path*.

    Consecutive records are verified to be contiguous.  Discontinuities are
    appended to *issues* when a list is given, and raise :class:`AlignmentError`
    immediately when *strict* is true.  The generator is lazy, so *issues* is
    only complete once iteration has finished.
    """
    previous: Rec | None = None
    for index, record in enumerate(parse_file(path)):
        if previous is not None:
            delta = record.ea - (previous.ea + previous.size)
            if delta:
                issue = SpanIssue(
                    kind="gap" if delta > 0 else "overlap",
                    ea=record.ea,
                    prev_ea=previous.ea,
                    prev_size=previous.size,
                    delta=delta,
                    index=index,
                )
                if issues is not None:
                    issues.append(issue)
                if strict:
                    raise AlignmentError(issue)
        yield record.ea, record.size, record
        previous = record


def check_alignment(path: str | Path) -> list[SpanIssue]:
    """Parse *path* and return all gaps/overlaps between consecutive records."""
    issues: list[SpanIssue] = []
    for _ in iter_spans(path, issues=issues):
        pass
    return issues


# ---------------------------------------------------------------------------
# normalisation
# ---------------------------------------------------------------------------

#: The sixteen 4-bit condition codes of the nX-U8/100, in encoding order.
#: Index 0xF is architecturally undefined and is rendered as ``UNDEF``.
COND_NAMES = (
    "GE",
    "LT",
    "GT",
    "LE",
    "GES",
    "LTS",
    "GTS",
    "LES",
    "NE",
    "EQ",
    "NV",
    "OV",
    "PS",
    "NS",
    "AL",
    "UNDEF",
)

COND_INDEX = {name: index for index, name in enumerate(COND_NAMES)}

#: Aliases found in third party disassembly text -> canonical condition name.
COND_ALIASES = {
    "NC": "GE",
    "CY": "LT",
    "NZ": "NE",
    "Z": "EQ",
    "ZF": "EQ",
    "AL": "AL",
    "F": "UNDEF",
    "0XF": "UNDEF",
    "<UNRECOGNIZED>": "UNDEF",
    "<UNDEFINED>": "UNDEF",
    "UNDEF": "UNDEF",
    "UNDEFINED": "UNDEF",
}

#: Mnemonics whose first operand is a condition.
CONDITIONAL_MNEMONICS = frozenset({"BC"})

_WS_RE = re.compile(r"\s+")
_COMMA_RE = re.compile(r"\s*,\s*")
_BANK_RE = re.compile(r"\b([0-9A-F]+)H:([0-9A-F]+)H\b")
_DOLLAR_HEX_RE = re.compile(r"\$([0-9A-F]+)")
_HEX_RE = re.compile(r"\b([0-9A-F]+)H\b")
_PREFIXED_HEX_RE = re.compile(r"\b0X([0-9A-F]+)\b")
# Guard both cases of letters: a digit inside "0x..." or inside an identifier
# (register names, bit indices after '.') must not be read as a decimal.
_DEC_RE = re.compile(r"(?<![0-9A-Za-z_.])(\d+)(?![0-9A-Za-z_])")


def normalize_mnemonic(mnemonic: str) -> str:
    """Uppercase a mnemonic and collapse its internal whitespace."""
    return _WS_RE.sub(" ", mnemonic.strip()).upper()


def normalize_condition(token: str) -> str:
    """Map a condition alias to its canonical nX-U8/100 name.

    ``NC``/``CY``/``NZ``/``Z``/``ZF`` become ``GE``/``LT``/``NE``/``EQ``/``EQ``;
    the undefined code 0xF (printed as ``<Unrecognized>``) becomes ``UNDEF``.
    An unknown token is returned uppercased unchanged.
    """
    text = token.strip().upper()
    if not text:
        return ""
    alias = COND_ALIASES.get(text)
    if alias is not None:
        return alias
    return text


def normalize_operands(mnemonic: str, operands: str) -> str:
    """Canonicalise an operand string.

    All numbers become ``0x%X`` (hex ``...h`` and decimal literals alike, the
    ``#`` immediate marker is dropped, ``$`` prefixes and ``h`` suffixes are
    removed), registers are uppercased and whitespace around commas is
    normalised.  Memory forms (``[ER0]``, ``-08h[FP]``, ``00h:09D22h``,
    ``R12.0``) keep their textual shape; a leading ``bank:offset`` pair stays a
    pair of ``0x`` values.  For conditional branches the first operand is passed
    through :func:`normalize_condition`.
    """
    text = " ".join(operands.split())
    if not text:
        return ""
    text = text.upper()

    # bank:offset first, so the two halves stay one unit.
    text = _BANK_RE.sub(
        lambda m: "0x%X:0x%X" % (int(m.group(1), 16), int(m.group(2), 16)), text
    )
    text = _DOLLAR_HEX_RE.sub(lambda m: "0x%X" % int(m.group(1), 16), text)
    text = _HEX_RE.sub(lambda m: "0x%X" % int(m.group(1), 16), text)
    text = _PREFIXED_HEX_RE.sub(lambda m: "0x%X" % int(m.group(1), 16), text)
    text = _DEC_RE.sub(lambda m: "0x%X" % int(m.group(1), 10), text)

    # immediates: drop the '#' marker entirely
    text = text.replace("#", "").replace("$", "")

    if normalize_mnemonic(mnemonic) in CONDITIONAL_MNEMONICS:
        head, separator, rest = text.partition(",")
        text = normalize_condition(head) + separator + rest

    text = _COMMA_RE.sub(", ", text)
    return _WS_RE.sub(" ", text).strip()


def norm(rec: Rec) -> tuple[str, str]:
    """Return ``(MNEMONIC, canonical_operands)`` for *rec*."""
    mnemonic = normalize_mnemonic(rec.mnemonic)
    return mnemonic, normalize_operands(mnemonic, rec.operands)


# ---------------------------------------------------------------------------
# command line report
# ---------------------------------------------------------------------------


def _sample(records: Sequence[Rec], count: int) -> list[Rec]:
    """Pick *count* records spread evenly over the list."""
    if len(records) <= count:
        return list(records)
    if count <= 1:
        return [records[0]]
    last = len(records) - 1
    return [records[(index * last) // (count - 1)] for index in range(count)]


def _report(path: str | Path) -> None:
    text = read_text(path)
    lines = text.splitlines()
    records = parse_text(text)

    hex_lines = sum(1 for line in lines if HEX6_RE.match(line))
    blank_lines = sum(1 for item in skipped if item.reason == "blank line")
    unmatched = [item for item in skipped if HEX6_RE.match(item.raw)]
    issues = find_alignment_issues(records)
    gaps = sum(1 for issue in issues if issue.kind == "gap")
    overlaps = sum(1 for issue in issues if issue.kind == "overlap")
    histogram = Counter(norm(record)[0] for record in records)

    print("=" * 78)
    print("file            : %s" % path)
    print("records         : %d" % len(records))
    if records:
        print(
            "ea range        : 0x%06X .. 0x%06X   (end 0x%06X)"
            % (
                min(record.ea for record in records),
                max(record.ea for record in records),
                max(record.end_ea for record in records),
            )
        )
    print("gaps / overlaps : %d / %d" % (gaps, overlaps))
    print("hex-start lines : %d   unmatched: %d" % (hex_lines, len(unmatched)))
    print(
        "skipped lines   : %d   (blank: %d, unparsable: %d)"
        % (len(skipped), blank_lines, len(skipped) - blank_lines)
    )
    if len(records) + len(unmatched) != hex_lines:
        print(
            "WARNING: %d hex-start lines but %d records + %d unmatched"
            % (hex_lines, len(records), len(unmatched))
        )
    if unmatched:
        print("unmatched hex-start examples:")
        for item in unmatched[:5]:
            print("  line %d: %s" % (item.line_no, item.raw))
    other_skips = [
        item
        for item in skipped
        if item.reason != "blank line" and not HEX6_RE.match(item.raw)
    ]
    if other_skips:
        print("other skipped lines: %d" % len(other_skips))
        for item in other_skips[:5]:
            print("  line %d: %s  [%s]" % (item.line_no, item.raw, item.reason))

    print()
    print("mnemonic histogram (top %d, normalised):" % min(30, len(histogram)))
    for name, count in histogram.most_common(30):
        print("  %7d  %s" % (count, name))

    print()
    print("sample normalised records (%d):" % min(10, len(records)))
    for record in _sample(records, 10):
        mnemonic, operands = norm(record)
        print("  raw  %s" % record.raw.rstrip())
        print("       -> %s%s" % (mnemonic, (" " + operands) if operands else ""))


def main(argv: Sequence[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]
    if not argv:
        print("usage: python disas_txt.py <disas.txt> [more.txt ...]")
        return 2
    try:
        sys.stdout.reconfigure(errors="backslashreplace")  # type: ignore[attr-defined]
    except Exception:
        pass
    status = 0
    for path in argv:
        try:
            _report(path)
        except (OSError, UnicodeDecodeError) as exc:
            print("error: %s: %s" % (path, exc), file=sys.stderr)
            status = 1
    return status


if __name__ == "__main__":
    raise SystemExit(main())
