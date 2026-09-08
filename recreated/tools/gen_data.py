#!/usr/bin/env python3
"""Recreate the program's data.

The code was the easy half.  A program is its tables too, and The Bard's Tale is
mostly tables: 34,346 bytes of initialised data, another 4,548 sitting among the
code, and 35,018 bytes of uninitialised space.

The hard part of writing data back out is the pointers.  A GEMDOS PRG keeps every
absolute address relative to zero and carries a table of the places the loader has
to fix up, so the binary already says exactly which longwords are addresses -- and
every one of them has to come back as a reference to a symbol, not a number,
because this build's code is a different size and nothing lands where it used to.

Of the 8,479 relocations, 6,072 point at a symbol exactly, 2,166 point inside one,
and the remaining 241 are the fourteen jump tables.  Those are the only entries
that cannot be written back: they point into the middle of a function, at a
`case` label, and this build's functions have a different shape.  Nothing reads
them any more -- the switch statements were put back together from the tables, so
the search they fed is gone -- so their pointer slots are emitted as zero and
labelled as such.

    data.s   the initialised data: the four runs among the code, then the whole
             data segment, laid out exactly as the original has it
    bss.s    the uninitialised data, labels and gaps both

The layout inside each blob is the original's, byte for byte, so anything that
reaches data by an offset from somewhere else still arrives.
"""
import re, sys, struct, bisect, pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_c
import cdata

ROOT = gen_c.ROOT
SRC = ROOT / "src"


def segments(raw):
    tlen, dlen, blen, slen = struct.unpack_from(">IIII", raw, 2)
    t0 = gen_c.TEXT_BASE
    return (t0, t0 + tlen), (t0 + tlen, t0 + tlen + dlen), \
           (t0 + tlen + dlen, t0 + tlen + dlen + blen), slen


def reloc_sites(raw, tlen, dlen, slen):
    """Every longword the loader fixes up, as an address."""
    pos = gen_c.FILE_HDR + tlen + dlen + slen
    first = struct.unpack_from(">I", raw, pos)[0]
    pos += 4
    if first == 0:
        return set()
    out, at = set(), gen_c.FILE_HDR + first
    out.add(gen_c.TEXT_BASE + at - gen_c.FILE_HDR)
    while pos < len(raw):
        b = raw[pos]
        pos += 1
        if b == 0:
            break
        if b == 1:                       # skip 254 bytes and fix nothing
            at += 254
            continue
        at += b
        out.add(gen_c.TEXT_BASE + at - gen_c.FILE_HDR)
    return out


def symbol_table():
    funcs = gen_c.load_functions()
    names, is_func = {}, set()
    for addr, name, _ in funcs:
        names[addr] = name
        is_func.add(addr)
    for addr, name, _, _, _ in gen_c.load_globals():
        names.setdefault(addr, gen_c.RENAME[addr][1] if addr in gen_c.RENAME else name)
    return names, is_func


PRINTABLE = re.compile(rb"[ -~]")


def gutter(chunk):
    return "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in chunk)


def named_elsewhere():
    """Every identifier the rest of the program mentions.

    A label here that nothing outside data.s names does not need to be global:
    the references inside data.s resolve within the file, and the linker does
    not need to see it.  Read from the sources rather than from the database,
    so a global that stops being used stops being exported.
    """
    text = ""
    for f in sorted(SRC.glob("*.c")):
        body = re.sub(r"/\*.*?\*/", " ", f.read_text(), flags=re.S)
        text += "\n" + re.sub(r"//[^\n]*", " ", body)
    for n in ("isr.s", "digi.s", "library.s", "start.s"):
        f = SRC / n
        if f.exists():
            # `|` starts a comment in gas, and these files carry the original
            # instruction after one; a name mentioned there is not a use
            text += "\n" + "\n".join(l.partition("|")[0] for l in
                                      f.read_text().splitlines())
    return set(re.findall(r"\b[A-Za-z_]\w*\b", text))


# a label the database never named, or a jump table the C no longer dispatches
# through -- as opposed to a global with a name of its own
ANON = re.compile(r"^(d_[0-9A-F]{8}|jt_[A-Za-z_0-9]+)$")


# Bytes that belong to no C variable and that nothing reaches: what is left of
# the strings the C now carries as its own literals.  Taken one region at a
# time, each checked before it goes in -- the whole tail has to be text, every
# run of it has to appear a second time in the built program (the C literal),
# and no code may reach into the range.
TRIMMED = [
    # after g_trap_name_ptrs, which is char *[8] and correct: the trap and
    # magic-mouth text, 53 runs, every one of them already in the program twice
    (0x31FC2, 0x3303E),
    # after g_spell_handlers, which is void *[82] and correct -- dispatch_spell
    # clamps its index to 0x51, the last entry.  What follows is the combat
    # text: " casts a spell", " but it fizzles!", "The party disbelieves!"
    (0x2C2E0, 0x2C66E),
    # after g_race_attr_min, which is BT_RACE_ATTR[7] -- seven races of five
    # attributes -- and correct: roll_attribute indexes it as
    # (&g_race_attr_min[race].bSt)[attrib], and its callers pass attrib as a
    # literal 0 to 4, so the furthest it reaches is 6*5+4 = 34.  The tail is
    # the guild's own text: "Thou art in the Guild of Adventurers.", the menu
    (0x2C69B, 0x2C8FA),
]


def prune_dead_labels(lines):
    """Drop the anonymous labels nothing names any more.

    A d_XXXXXXXX label exists so a pointer somewhere can be written as a symbol
    rather than as a number.  Where the C side now carries the string as a
    literal, nothing points at it and the name is noise.  A jt_ label names a
    jump table the original dispatched a switch through, and the C has real
    switch statements now, so nothing indexes one either.

    Only the name goes: the bytes stay exactly where they are, so nothing that
    reaches data by an offset from a neighbour can notice.
    """
    used = set()
    for line in lines:
        m = re.match(r"^\t\.(?:long|word|byte)\s+(.*)$", line)
        if m:
            used |= set(re.findall(r"[A-Za-z_]\w*", m.group(1)))
    used |= named_elsewhere()

    out, gone = [], 0
    for line in lines:
        m = re.match(r"^(d_[0-9A-F]{8}|jt_\w+):", line)
        if not m or m.group(1) in used:
            out.append(line)
            continue
        gone += 1
        if out and out[-1] == "\t.globl\t%s" % m.group(1):
            out.pop()
        if out and out[-1] == "":
            out.pop()
    return out, gone


class Emitter:
    def __init__(self, image, names, is_func, relocs, sizes, spans=()):
        self.image, self.names, self.is_func = image, names, is_func
        self.relocs, self.sizes = relocs, sizes
        self.spans = list(spans)
        self.span_lo = [a for a, _ in self.spans]
        self.starts = sorted(names)
        self.exported = named_elsewhere()
        self.out = []
        self.dead = self.resolved = 0

    def in_code(self, addr):
        i = bisect.bisect_right(self.span_lo, addr) - 1
        return i >= 0 and self.spans[i][0] <= addr < self.spans[i][1]

    def byte(self, addr):
        return self.image[addr - gen_c.TEXT_BASE + gen_c.FILE_HDR]

    def long(self, addr):
        return struct.unpack_from(">I", self.image,
                                  addr - gen_c.TEXT_BASE + gen_c.FILE_HDR)[0]

    def reference(self, target):
        """A relocated longword, written as the symbol it points at."""
        if self.in_code(target) and target not in self.names:
            return None                       # a case label inside a function
        i = bisect.bisect_right(self.starts, target) - 1
        if i < 0:
            return None
        base = self.starts[i]
        off = target - base
        return self.names[base] + (" + %d" % off if off else "")

    def label(self, addr):
        name = self.names.get(addr)
        if not name:
            return
        self.out.append("")
        if name in self.exported:
            self.out.append("\t.globl\t%s" % name)
        # a global the C side retypes says so here too, rather than keeping the
        # raw shape the database inferred for its storage
        kind = self.sizes.get(addr, "")
        if name in gen_c.GLOBAL_TYPE:
            kind = "%s, %s of storage" % (gen_c.GLOBAL_TYPE[name][1].replace("const ", "").split()[0], kind)
        self.out.append("%s:\t\t\t| %08X  %s" % (name, addr, kind))

    def run(self, lo, hi):
        """Emit [lo, hi) exactly as it is, with the pointers put back."""
        addr, pending = lo, []

        def flush():
            while pending:
                chunk, del_ = pending[:16], pending[16:]
                self.out.append("\t.byte\t%s\t| %s"
                                % (",".join("0x%02x" % b for b in chunk),
                                   gutter(chunk)))
                pending[:] = del_

        while addr < hi:
            if addr != lo and addr in self.names:
                flush()
                self.label(addr)
            if addr in self.relocs and addr + 4 <= hi:
                flush()
                ref = self.reference(self.long(addr))
                if ref is None:
                    self.dead += 1
                    self.out.append("\t.long\t0\t\t| a jump table's target, "
                                    "and nothing reads it now")
                else:
                    self.resolved += 1
                    self.out.append("\t.long\t%s" % ref)
                addr += 4
                continue
            pending.append(self.byte(addr))
            addr += 1
        flush()


def code_spans():
    """Where the instructions are, so everything else is data."""
    import extents
    return sorted(extents.load().values())


def gaps(lo, hi, spans):
    out, cur = [], lo
    for a, b in spans:
        if a > cur:
            out.append((cur, a))
        cur = max(cur, b)
    if cur < hi:
        out.append((cur, hi))
    return out


def span_list(names, decls, types):
    """(start, end, name, element size) for every global C declares."""
    cspans = []
    for a, n in names.items():
        d = decls.get(n)
        if not d:
            continue
        parsed = cdata.parse_decl(d, n)
        if not parsed:
            continue
        _, base, dims, stars = parsed
        w = types.width(base, "*" if stars else "")
        if not w:
            continue
        # scalars count too: a four-byte long with a label invented two bytes
        # into it is cut to two bytes and stops being writable as C
        span = w
        for k in dims:
            span *= k
        if span > 1:
            # the subscript steps by the outer element: g_cast_row_text is
            # char[7][37], so [1] is 37 bytes in, not one
            cspans.append((a, a + span, n, span // dims[0] if dims else w))
    return cspans


def main():
    raw = gen_c.PRG.read_bytes()
    image = gen_c.relocated()
    text, data, bss, slen = segments(raw)
    relocs = reloc_sites(raw, text[1] - text[0], data[1] - data[0], slen)
    names, is_func = symbol_table()
    sizes = {a: ("%s[%d]" % (t, s) if s > 1 else t)
             for a, _, t, s, _ in gen_c.load_globals()}

    spans = code_spans()
    # the tails that belong to a routine are emitted with it, not here
    import extents
    spans = sorted(spans + [list(v) for v in extents.claimed_gaps().values()])
    holes = gaps(text[0], text[1], spans)

    # A pointer can land on a string the database never named.  Those get a
    # label of their own so the table that points at them still can.
    em = Emitter(image, names, is_func, relocs, sizes, spans)
    decls = {}
    for m in re.finditer(r"^extern\s+([^;()]+);", (ROOT / "include" / "bt.h").read_text(), re.M):
        mm = re.search(r"\b(\w+)\s*((?:\[\d+\])*)\s*$", m.group(1))
        if mm:
            decls[mm.group(1)] = m.group(1)
    funcs = {a: n for a, n, _ in gen_c.load_functions()}
    types = cdata.Types((ROOT / "include" / "bt.h").read_text())
    # where each declared global starts and stops, so a pointer into the middle
    # of one is written as an offset into it
    cspans = span_list(names, decls, types)
    extra = 0
    for site in sorted(relocs):
        target = em.long(site)
        if target in names or em.in_code(target):
            continue
        if any(a <= target < b for a, b in holes) or data[0] <= target < data[1]:
            # an anonymous label the C side has since given a real name
            # a target inside a global C declares is written as an offset into
            # it, so it does not need a label -- and inventing one here would
            # cut that global short and stop it being written as C at all
            if any(lo < target < hi for lo, hi, _, _ in cspans):
                continue
            names[target] = (gen_c.RENAME[target][1] if target in gen_c.RENAME
                             else "d_%08X" % target)
            extra += 1
    # cspans again, now that the extra labels and their renames exist: some
    # globals -- g_cast_rows, g_cursor_element -- only get their name here
    cspans = span_list(names, decls, types)
    for a in [x for x in names if re.match(r"d_[0-9A-F]{8}$", names[x])]:
        if any(lo < a < hi for lo, hi, _, _ in cspans):
            del names[a]      # inside a global C declares; it is an offset

    em.starts = sorted(names)

    em.out += ["| The Bard's Tale (Atari ST) -- the initialised data.",
               "|",
               "| GENERATED by tools/gen_data.py.  The bytes are the program's own.",
               "| Every longword the loader relocates is written as the symbol it",
               "| points at, because this build's code is a different size and nothing",
               "| lands where it used to.",
               "|",
               "| A label of the form d_0002F6EA is one this needed and the database",
               "| did not have: a string, usually, that a table points at.",
               "",
               "\t.data",
               "\t.balign\t2"]

    # isr.s carries its own data, so the whole of that module's range is one
    # file and can be checked against the program in one piece
    OWNED = [(0x2015A, 0x214BE)]
    holes = [(a, b) for a, b in holes
             if not any(lo <= a and b <= hi for lo, hi in OWNED)]

    # the modules that carry their own data own their whole range, so none of
    # it is emitted here as well
    owned = [(0x10000, 0x10054), (0x2015A, 0x214BE),
             (0x2A950, 0x2AD30), (0x2AD30, 0x2B3F6)]
    holes = [(a, b) for a, b in holes
             if not any(lo <= a and b <= hi for lo, hi in owned)]

    # What is left between the functions is the switch machinery, and so is the
    # front of the data segment: the tables the original dispatched through,
    # and the arms they jumped to -- `jsr <routine>; bra <back>`.  Those
    # switches are switch statements in the C now, and nothing reaches any of
    # it: no live source names one of the labels, nothing outside the block
    # points into it, and the only things that name the arms are the tables,
    # which nothing names either.
    #
    # It comes off the front, which is what makes it safe to take: every global
    # that stays moves by the same amount, so anything that reaches one by an
    # offset from a neighbour still arrives.
    dead_head = min(a for a in names
                    if data[0] <= a < data[1] and not ANON.match(names[a]))
    unreached = sum(b - a for a, b in holes) + dead_head - data[0]
    for a, n in names.items():
        if data[0] <= a < dead_head or any(lo <= a < hi for lo, hi in holes):
            assert n not in em.exported, "%s is reached after all" % n
    holes = []

    em.out.append("")
    em.out.append("| %d bytes of data lying between the functions, in %d runs."
                  % (sum(b - a for a, b in holes), len(holes)))
    for lo, hi in holes:
        em.label(lo)
        em.run(lo, hi)

    em.out.append("")
    em.out.append("| The data segment from %08X: %d bytes, laid out as the "
                  "original has it." % (dead_head, data[1] - dead_head))
    # the globals that can be written as C are written as C
    starts = sorted(names)
    ends = {a: (starts[i + 1] if i + 1 < len(starts) else data[1])
            for i, a in enumerate(starts)}
    # a global stops where the orphaned bytes after it begin, not at the next
    # label: the bytes between are not emitted at all any more
    for lo, hi in TRIMMED:
        for a in starts:
            if a < lo < ends[a]:
                ends[a] = lo
    strs = {}
    for a in starts:
        if data[0] <= a < data[1] and ANON.match(names[a]):
            bs = bytes(em.byte(x) for x in range(a, ends[a]))
            if cdata.is_string(bs):
                strs[a] = bs[:bs.index(0) + 1][:-1] if 0 in bs else bs
    cdefs, handled, inlined = cdata.build(em.byte, em.long, names, ends, relocs, decls,
                                 funcs, dead_head, data[1], strs, types, cspans)
    # An INITIALISED global can be the archives' too -- LIBC's _ctype is theirs,
    # bytes and all -- so the same rule the bss loop applies below applies here:
    # declare it, never define it, or the archive's copy is pulled in as well.
    archived = {names[a] for a in gen_c.FROM_ARCHIVE_GLOBALS if a in names}
    cdefs = [d for d in cdefs
             if not any(re.match(r"^[\w \*]*\b%s\s*[\[=;]" % re.escape(n), d)
                        for n in archived)]
    # A run of names whose only readers were tables is dead now that those
    # tables carry the text inline: emitting it would put every race name in
    # the program twice.  Nothing names it, so nothing needs it.
    # not named_elsewhere(): that reads globals.c, where the definition itself
    # would count as a use
    used = set()
    for f in sorted(SRC.glob("*.c")):
        if f.name == "globals.c":
            continue
        body = re.sub(r"/\*.*?\*/", " ", f.read_text(), flags=re.S)
        used |= set(re.findall(r"[A-Za-z_]\w*", re.sub(r"//[^\n]*", " ", body)))
    for n in ("isr.s", "digi.s", "library.s", "start.s"):
        used |= set(re.findall(r"[A-Za-z_]\w*", "\n".join(
            l.partition("|")[0] for l in (SRC / n).read_text().splitlines())))
    used |= set(re.findall(r"[A-Za-z_]\w*",
                           "\n".join(d.split("=", 1)[1] for d in cdefs if "=" in d)))
    keep, dropped = [], 0
    for d in cdefs:
        m = re.match(r"^(?:const |volatile )*char\s+(\w+)\s*[\[=]", d)
        if m and m.group(1) not in used:
            dropped += 1
            continue
        keep.append(d)
    cdefs = keep

    banner = [
        "/* The Bard's Tale (Atari ST) -- the initialised globals, as C.",
        " *",
        " * GENERATED by tools/gen_data.py.  The values are the program's own;",
        " * only the way of saying them changed, from .byte directives under a",
        " * label to the declaration bt.h already gives them.",
        " */",
        '#include "bt.h"',
        "",
    ]
    text = "\n".join(banner + cdefs) + "\n"
    (SRC / "globals.c").write_text(text)
    # globals.c did not exist when the emitter worked out what to export, and a
    # table that moved into it still names the labels it points at
    em.exported |= set(re.findall(r"[A-Za-z_]\w*", "\n".join(cdefs)))


    # what is left is whatever falls between the pieces that went elsewhere;
    # each surviving run gets its own opening label, because Emitter.run leaves
    # the label at its own first address to the caller
    at = dead_head
    for lo, hi in sorted(set(tuple(x) for x in list(TRIMMED) + list(handled.items()))):
        if hi <= at or not dead_head <= lo < hi <= data[1]:
            continue
        if lo > at:
            em.label(at)
            em.run(at, lo)
        at = hi
    if at < data[1]:
        em.label(at)
        em.run(at, data[1])
    trimmed = sum(hi - lo for lo, hi in TRIMMED)
    em.out, unnamed = prune_dead_labels(em.out)
    # Nothing in data.s has a label any more -- every global is a C definition
    # -- so nothing can name a byte of it and no global sits next to it to be
    # reached by an offset.  data.o defined no symbols at all.  It goes.
    if (SRC / "data.s").exists():
        (SRC / "data.s").unlink()

    # The uninitialised globals are C too: a definition with no initialiser is
    # a tentative one, which the compiler puts in .bss and zeroes, exactly what
    # the .space directives were doing.
    bdefs, bcount = [], 0
    for a in sorted(a for a in names if bss[0] <= a < bss[1]):
        if a in gen_c.FROM_ARCHIVE_GLOBALS:
            continue
        n = names[a]
        d = decls.get(n)
        if not d:
            continue
        bdefs.append("%s;" % d.strip())
        bcount += 1
    out = "\n".join(banner + cdefs
                    + ["", "/* Uninitialised: the loader zeroes these. */", ""]
                    + bdefs) + "\n"
    # A row of a two-dimensional buffer is already a pointer to its first
    # byte, so &name[n] would point at the whole row and be the wrong type.
    # Same address either way; not the same spelling.
    for name in ("g_hp_text", "g_cast_row_text"):
        out = re.sub(r"&%s\[(\d+)\](?!\[)" % name, r"%s[\1]" % name, out)
        out = re.sub(r"(?<![\w&])%s(?=[,}\s])" % name, "%s[0]" % name, out)
    (SRC / "globals.c").write_text(out)
    if (SRC / "bss.s").exists():
        (SRC / "bss.s").unlink()

    print("  data.s   %d bytes of data segment, from %08X"
          % (data[1] - dead_head, dead_head))
    print("           %d relocations written as symbols, %d of them needing a new "
          "label" % (em.resolved, extra))
    print("           %d jump-table slots zeroed; nothing reads them now" % em.dead)
    print("           %d anonymous labels dropped; nothing names them" % unnamed)
    print("           %d bytes of switch machinery left out; nothing reaches it"
          % unreached)
    print("           %d bytes of orphaned data left out, in %d region%s"
          % (trimmed, len(TRIMMED), "" if len(TRIMMED) == 1 else "s"))
    print("  globals.c %d globals written as C, %d bytes moved out of data.s"
          % (len(cdefs), sum(b - a for a, b in handled.items())))
    if dropped:
        print("           %d name runs left out; their tables carry the text now"
              % dropped)
    print("  globals.c %d uninitialised globals as well; bss.s is gone" % bcount)


if __name__ == "__main__":
    main()
