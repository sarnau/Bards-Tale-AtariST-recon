#!/usr/bin/env python3
"""Rewrite the reconstructed assembly in the syntax Mark Williams' as accepts.

src/*.s is written for GNU as, because that is what the repository can run and
check against the program.  The link that matters runs on an emulated ST with
MWC 1.0.4's own assembler, and it wants a different spelling of the same
instructions: no % on registers, $ rather than # for an immediate, / rather
than | for a comment, and -- the two that are not cosmetic -- a NUMERIC mask
where GNU as takes a register list, and .s where it takes .b for a short
branch.  There is no .text and no .skip; the assembler starts in text and
reserves space with .byte.

Every C identifier the compiler emits carries a trailing underscore, so the
assembly has to spell it that way to be talking about the same symbol, and the
sixteen-character truncation applies here too -- both come from verify_c.

What comes out is checked the same way as everything else: assemble it with
AS.PRG and the bytes have to be the program's.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import gen_c
from verify_c import LINK_NAMES

OUT = ROOT / "mwc"

# The routines src/libarchive.s holds are the archives' own; the link pulls
# them from LIBC, LIBVDI and LIBAES and gets the same bytes, so they are not
# translated.  src/start.s is CRTSG.O for the same reason.  src/archbss.s is the
# same case once more: it holds linea0.o's own 16-byte bss, which the Mark
# Williams link takes from LIBC.A along with linea0's code -- it exists only so
# a link that assembles src/ has somewhere to put what the archive would have
# supplied.  Translating it would offer LD a second definition of la_init.
SKIP = {"libarchive.s", "start.s", "archbss.s"}

# Instructions this assembler gets wrong, matched against the GNU as line.
# Both were found by comparing whole objects, not instructions -- each one
# emits its opcode word, silently drops the rest and reports nothing, so a
# per-instruction check sees two bytes against two bytes and calls it a match.
#
#   movep       every a0@(d) spelling loses the displacement (and errors);
#               0(a0) assembles a different opcode altogether.
#   move #x,sr  the immediate is dropped.  move sr,-(sp) and move (sp)+,sr
#               are fine -- they have no extension word to lose.
#
# So the original build cannot have written these mnemonics either.  They go
# in as the words they are.
CANNOT_ASSEMBLE = (r"^\tmovep", r"^\tmove\.[wl]\t#\S+,%(?:sr|ccr)\b")


def plain_immediate(code):
    """A gen_c.immediate_form() macro call, back as the instruction it stands for.

    src/*.s spells ten sites through macros because GNU as ALWAYS folds an
    immediate source into ORI/CMPI/ADDI and the program has the OR/CMP/ADD
    forms.  This assembler does not fold: `cmp.w $0x2,d2` gives B47C, which is
    what the program has, so the macros are a GNU as crutch like the .set above
    and they come out here.  Checked, not assumed -- AS.PRG's isr.o and digi.o
    are the program's bytes at all ten, and verify_mwc.py compares the whole
    object end to end.
    """
    m = re.match(r"^(\w+)_([bwl])_imm (\d),(\S+)$", code)
    if not m:
        return None
    op, size, dn, imm = m.groups()
    return "%s.%s\t#%s,%%d%s" % (op, size, imm, dn)


def mask(regs, predecrement):
    """A movem register list as the number the assembler wants.

    Bit 0 is d0 and bit 15 is a7, except into -(sp), where the hardware walks
    the list backwards and the mask is reversed with it.
    """
    bits = 0
    for part in regs.replace("%", "").split("/"):
        lo, _, hi = part.partition("-")
        names = [lo] if not hi else None
        if names is None:
            first, last = ord(lo[1]), ord(hi[1])
            names = ["%s%d" % (lo[0], n) for n in range(first - 48, last - 48 + 1)]
        for n in names:
            i = int(n[1]) + (8 if n[0] == "a" else 0)
            bits |= 1 << (15 - i if predecrement else i)
    return bits


OLD_SPELLING = [("moveml", "movem.l"), ("movel", "move.l"), ("movew", "move.w"),
                ("moveb", "move.b"), ("tstb", "tst.b"), ("tstw", "tst.w"),
                ("tstl", "tst.l"), ("negl", "neg.l"), ("subl", "sub.l"),
                ("addl", "add.l"), ("cmpl", "cmp.l")]


def instruction(text, names, literal=None):
    """One line of GNU as, in Mark Williams' spelling."""
    # gapcode.py writes the tails it decodes in the older Motorola spellings,
    # so normalise those before anything tries to read the operands
    for old, new in OLD_SPELLING:
        text = re.sub(r"^%s\b" % old, new, text)
    text = re.sub(r"^(addq|subq|moveq|addi|subi|andi|ori|eori|cmpi|btst|bset"
                  r"|bclr|bchg|lsl|lsr|asl|asr|rol|ror|roxl|roxr)([bwl])\b",
                  r"\1.\2", text)
    # link takes no size letter here, and a word of data is .word
    text = re.sub(r"^link\.w\b", "link", text)
    text = re.sub(r"^(btst|bset|bclr|bchg)\.b\b", r"\1", text)
    # A move to or from sr/ccr takes no size letter.  Given one, this
    # assembler emits the opcode word, drops the immediate and says nothing --
    # which a per-instruction check cannot see, because both sides are then
    # two bytes.  Only comparing the whole region catches it.
    text = re.sub(r"^move\.[wl](?=\s+\S*\b(?:sr|ccr)\b)", "move", text)
    text = re.sub(r"^move\.[wl](?=\s+(?:sr|ccr)\b)", "move", text)
    text = re.sub(r"^\.short\b", ".word", text)
    text = re.sub(r"%(sp|pc|[ad][0-7])@\(([^)]*)\)", r"\2(%\1)", text)
    text = re.sub(r"%(sp|pc|[ad][0-7])@\+", r"(%\1)+", text)
    text = re.sub(r"%(sp|pc|[ad][0-7])@-", r"-(%\1)", text)
    text = re.sub(r"%(sp|pc|[ad][0-7])@", r"(%\1)", text)
    # a short branch is .s here, and a long one has no suffix at all
    text = re.sub(r"^(b(?:ra|sr|hi|ls|cc|cs|ne|eq|vc|vs|pl|mi|ge|lt|gt|le))"
                  r"(?:\.b|s)\b", r"\1.s", text)
    text = re.sub(r"^(b(?:ra|sr|hi|ls|cc|cs|ne|eq|vc|vs|pl|mi|ge|lt|gt|le))\.w\b",
                  r"\1", text)
    # movem takes a number, not a list -- and only movem does, so anchor on it
    m = re.match(r"^(movem\.[lw])\s+(%[ad][0-7][-/%ad0-7]*),(\S+)$", text)
    if m:
        text = "%s\t$0x%04x,%s" % (m.group(1),
                                   mask(m.group(2), m.group(3).startswith("-(")),
                                   m.group(3))
    m = re.match(r"^(movem\.[lw])\s+(\S+),(%[ad][0-7][-/%ad0-7]*)$", text)
    if m:
        text = "%s\t%s,$0x%04x" % (m.group(1), m.group(2), mask(m.group(3), False))
    text = re.sub(r"%(?=[ad][0-7]\b|sp\b|pc\b|sr\b|ccr\b)", "", text)
    text = text.replace("#", "$")
    text = re.sub(r":[lw]\b", "", text)              # no forced address sizes
    text = re.sub(r"\.L(q?[0-9A-F]{8})", r"L\1", text)
    # A name outside the program is a hardware register -- MFP_IERB and the
    # rest are #defines in the C, not objects -- so it has to go in as the
    # address it is.  Left as a symbol the assembler makes it an undefined
    # external and the link would resolve it to nothing.
    for name, addr in sorted((literal or {}).items(), key=lambda kv: -len(kv[0])):
        text = re.sub(r"\b%s\b" % re.escape(name), "0x%x" % addr, text)
    for long_, short in sorted(LINK_NAMES.items(), key=lambda kv: -len(kv[0])):
        text = re.sub(r"\b%s\b" % re.escape(long_), short, text)
    return re.sub(r"\b(%s)\b" % "|".join(sorted(map(re.escape, names), key=len,
                                                reverse=True)),
                  r"\1_", text) if names else text


def convert(path, names, literal):
    # .set exists in src/*.s only to stop GNU as folding a move.l of a small
    # constant into a moveq.  This assembler does not fold, so the constant
    # goes back inline and the directive -- which it has no spelling for --
    # disappears.
    # where each annotated instruction stops, so a literal is the right length
    at = [int(m.group(1), 16) for m in
          (re.search(r"\|\s+([0-9A-F]{8})\s", l) for l in path.read_text().splitlines())
          if m]
    ends = dict(zip(at, at[1:]))
    consts, out, in_macro = {}, [], [False]
    for line in path.read_text().splitlines():
        m = re.match(r"^\t\.set\t(\S+),(\S+)$", line.partition("|")[0].rstrip())
        if m:
            consts[instruction(m.group(1), names, literal)] = m.group(2)
    for line in path.read_text().splitlines():
        # gen_c.immediate_form()'s macro block, comments and all: a GNU as
        # crutch this assembler does not need -- see plain_immediate().
        if in_macro[0] or line in gen_c.IMM_MACROS or line.startswith("\t.macro"):
            in_macro[0] = not line.startswith("\t.endm") and (
                in_macro[0] or line.startswith("\t.macro"))
            continue
        code, sep, note = line.partition("|")
        code = code.rstrip()
        if not code:
            out.append(("/" + note).replace("|", "/") if sep else "")
            continue
        if code.strip() == ".text" or re.match(r"^\t\.set\t", code):
            continue
        m = re.match(r"^\t\.globl\t(\S+)$", code)
        if m:
            out.append("\t.globl\t%s" % instruction(m.group(1), names, literal))
            continue
        m = re.match(r"^(\.L[0-9A-F]{8}|\w+):$", code)
        if m:
            out.append("%s:" % instruction(m.group(1), names, literal))
            continue
        if code.startswith("\t"):
            back = plain_immediate(code.strip())
            if back:
                code = "\t" + back
            # This assembler cannot encode movep.  Every a0@(d) spelling gives
            # the right opcode word and then drops the displacement with an
            # error, and 0(a0) gives the wrong opcode outright -- so the
            # original build cannot have written the mnemonic either.  The
            # three in the sound driver go in as the words they are.
            at = re.match(r"\s*([0-9A-F]{8})\s", note) if sep else None
            if at and any(re.match(pat, code) for pat in CANNOT_ASSEMBLE):
                a = int(at.group(1), 16)
                raw = gen_c.PRG.read_bytes()[a - gen_c.TEXT_BASE + gen_c.FILE_HDR:
                                             ends[a] - gen_c.TEXT_BASE + gen_c.FILE_HDR]
                out.append("\t%-38s/ %s" % (
                    ".word\t" + ",".join("0x%04x" % int.from_bytes(raw[i:i + 2], "big")
                                         for i in range(0, len(raw), 2)),
                    code.strip()))
                continue
            body = instruction(code.strip(), names, literal)
            out.append("\t%-38s%s" % (body, ("/" + note).replace("|", "/").rstrip()
                                       if sep else ""))
            continue
        out.append(code)
    text = "\n".join(out).rstrip() + "\n"
    for name, value in consts.items():
        text = re.sub(r"\$%s\b" % re.escape(name), "$" + value, text)
    # Nothing GNU as invents may reach this file.  These two modules assemble
    # to the program's bytes end to end (verify_mwc.py), and the way that gets
    # broken is a new crutch in src/*.s coming through untranslated -- which is
    # exactly what the immediate-form macros did until they were caught by a
    # hand-read diff rather than by anything here.
    left = [l for l in text.splitlines()
            if re.match(r"\s*\.(macro|endm|set|skip)\b", l) or "_imm " in l]
    assert not left, "%s: GNU as directives reached the MWC output:\n%s" % (
        path.name, "\n".join(left))
    return text


def main():
    import struct
    tlen, dlen, blen = struct.unpack_from(">III", gen_c.PRG.read_bytes(), 2)
    lo = gen_c.TEXT_BASE
    hi = lo + tlen + dlen + blen
    literal = {n: a for a, n, _, _, _ in gen_c.load_globals()
               if not lo <= a < hi}
    names = {n for _, n, _ in gen_c.load_functions()}
    names |= {n for _, n, _, _, _ in gen_c.load_globals()} - set(literal)
    # The shortened spellings too: the rename runs before the underscore is
    # appended, so g_dungeon_palette is already g_dungeon_pal by then and the
    # long name no longer matches.  Without this the assembly asks the linker
    # for g_dungeon_pal and globals.o offers g_dungeon_pal_.
    names |= set(LINK_NAMES.values())
    # ...and anything the assembly exports, which it exports because the C
    # calls it: p_00020170 is a slot inside an interrupt routine that gem.c
    # patches, and it is a C identifier there like any other.
    for f in (ROOT / "src").glob("*.s"):
        names |= set(re.findall(r"^\t\.globl\t(\S+)$", f.read_text(), re.M))
    OUT.mkdir(exist_ok=True)
    for path in sorted((ROOT / "src").glob("*.s")):
        if path.name in SKIP:
            continue
        text = convert(path, names, literal)
        (OUT / path.name).write_text(text)
        print("  %-14s %4d lines" % (path.name, text.count("\n")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
