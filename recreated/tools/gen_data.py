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


# A label the database never named, or a jump table the C no longer dispatches
# through.  Named globals are never dropped however dead they look: the program
# reaches several of them by arithmetic from a neighbour -- digi_output_byte
# reads g_abDigi_vol_b and _vol_c as 0x100 and 0x200 off g_abDigi_vol_a -- and
# that only works while the layout between named globals is the original's.
ANON = re.compile(r"^(d_[0-9A-F]{8}|jt_[A-Za-z_0-9]+)$")


def reachable(names, relocs, em, nbytes):
    """The labels the program can still get to.

    gen_c.py turns every string and pointer constant the code uses into a C
    literal, so the copy here is needed only if something names it or if live
    data points at it.  What is left over is a second copy of something the C
    already carries -- 18KB of it, every string in the game twice.

    Only data propagates.  The original's code relocations still point at every
    string it ever printed, but that code is gone -- the C is the code now, and
    what it needs it names.  Following them would mark the whole segment live.
    """
    starts = sorted(names)
    by_name = {n: a for a, n in names.items()}
    src = "\n".join(p.read_text() for p in sorted(SRC.glob("*.c")))
    src += "\n".join((SRC / n).read_text()
                     for n in ("digi.s", "isr.s", "library.s", "start.s"))
    stack = [by_name[n] for n in set(re.findall(r"\b[A-Za-z_]\w*\b", src))
             if n in by_name]
    sites = sorted(relocs)
    live = set()
    while stack:
        a = stack.pop()
        if a in live:
            continue
        live.add(a)
        if a in em.is_func or em.in_code(a):
            continue
        i = bisect.bisect_left(starts, a)
        if i >= len(starts) or starts[i] != a:
            continue
        # at least to the next label, but a table can run past one: Ghidra
        # labelled the 8th and 15th entries of g_damage_msg_ptrs, and its
        # declared 84 bytes are what say the other fourteen pointers are real
        end = starts[i + 1] if i + 1 < len(starts) else a
        end = max(end, a + nbytes.get(a, 0))
        for site in sites[bisect.bisect_left(sites, a):
                          bisect.bisect_left(sites, end)]:
            j = bisect.bisect_right(starts, em.long(site)) - 1
            if j >= 0 and starts[j] not in live:
                stack.append(starts[j])
    return live


class Emitter:
    def __init__(self, image, names, is_func, relocs, sizes, spans=()):
        self.image, self.names, self.is_func = image, names, is_func
        self.relocs, self.sizes = relocs, sizes
        self.spans = list(spans)
        self.span_lo = [a for a, _ in self.spans]
        self.starts = sorted(names)
        self.out = []
        self.drop = {}                 # start -> the address just past it
        self.dropped = 0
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
        if not name or addr in self.drop:
            return
        self.out.append("")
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
            if addr in self.drop:
                flush()
                self.dropped += min(self.drop[addr], hi) - addr
                addr = self.drop[addr]
                continue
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
    extra = 0
    for site in sorted(relocs):
        target = em.long(site)
        if target in names or em.in_code(target):
            continue
        if any(a <= target < b for a, b in holes) or data[0] <= target < data[1]:
            # an anonymous label the C side has since given a real name
            names[target] = (gen_c.RENAME[target][1] if target in gen_c.RENAME
                             else "d_%08X" % target)
            extra += 1
    em.starts = sorted(names)

    # what nothing can reach any more, now that the C carries its own copies
    nbytes = {a: n for a, _, _, n, _ in gen_c.load_globals()}
    live = reachable(names, relocs, em, nbytes)
    starts = em.starts

    # An unnamed label can sit *inside* a named object -- Ghidra labelled two
    # interior entries of the 84-byte g_damage_msg_ptrs -- and dropping one of
    # those takes the middle out of a table that is very much alive.
    keep = []
    for a in live:
        if nbytes.get(a, 0) > 1:
            keep.append((a, a + nbytes[a]))
    keep.sort()
    keep_lo = [a for a, _ in keep]

    def interior(addr):
        i = bisect.bisect_right(keep_lo, addr) - 1
        return i >= 0 and keep[i][0] <= addr < keep[i][1]

    for i, a in enumerate(starts):
        if a in live or not ANON.match(names[a]) or interior(a):
            continue
        em.drop[a] = starts[i + 1] if i + 1 < len(starts) else a

    em.out += ["| The Bard's Tale (Atari ST) -- the initialised data.",
               "|",
               "| GENERATED by tools/gen_data.py.  The bytes are the program's own.",
               "| Every longword the loader relocates is written as the symbol it",
               "| points at, because this build's code is a different size and nothing",
               "| lands where it used to.",
               "|",
               "| A label of the form d_0002F6EA is one this needed and the database",
               "| did not have: a string, usually, that a table points at.",
               "|",
               "| Anything nothing can reach is left out.  gen_c.py inlines the strings",
               "| and pointer constants the code uses, so the copies here were dead",
               "| weight -- every string in the game was in the program twice.  Named",
               "| globals stay whatever the analysis says, because the layout between",
               "| them is what makes g_abDigi_vol_a + 0x100 find g_abDigi_vol_b.",
               "",
               "\t.data",
               "\t.balign\t2"]

    em.out.append("")
    em.out.append("| %d bytes of data lying between the functions, in %d runs."
                  % (sum(b - a for a, b in holes), len(holes)))
    for lo, hi in holes:
        em.label(lo)
        em.run(lo, hi)

    em.out.append("")
    em.out.append("| The data segment: %d bytes, laid out as the original has it."
                  % (data[1] - data[0]))
    em.label(data[0])
    em.run(data[0], data[1])
    (SRC / "data.s").write_text("\n".join(em.out) + "\n")

    out = ["| The Bard's Tale (Atari ST) -- the uninitialised data.",
           "|",
           "| GENERATED by tools/gen_data.py.  Labels and gaps both: the layout is",
           "| the original's, so anything that reaches a variable by an offset from",
           "| another one still arrives.",
           "",
           "\t.bss",
           "\t.balign\t2"]
    addr = bss[0]
    labelled = sorted(a for a in names if bss[0] <= a < bss[1])
    for a in labelled:
        if a > addr:
            out.append("\t.space\t%d" % (a - addr))
            addr = a
        out.append("")
        out.append("\t.globl\t%s" % names[a])
        kind = sizes.get(a, "")
        if names[a] in gen_c.GLOBAL_TYPE:
            kind = "%s, %s of storage" % (gen_c.GLOBAL_TYPE[names[a]][1].replace("const ", "").split()[0], kind)
        out.append("%s:\t\t\t| %08X  %s" % (names[a], a, kind))
    if bss[1] > addr:
        out.append("\t.space\t%d" % (bss[1] - addr))
    (SRC / "bss.s").write_text("\n".join(out) + "\n")

    print("  data.s   %d bytes between the functions, %d bytes of data segment"
          % (sum(b - a for a, b in holes), data[1] - data[0]))
    print("           %d relocations written as symbols, %d of them needing a new "
          "label" % (em.resolved, extra))
    print("           %d jump-table slots zeroed; nothing reads them now" % em.dead)
    print("           %d labels dropped, %d bytes nothing could reach"
          % (len(em.drop), em.dropped))
    print("  bss.s    %d bytes, %d labels" % (bss[1] - bss[0], len(labelled)))


if __name__ == "__main__":
    main()
