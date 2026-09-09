#!/usr/bin/env python3
"""Where Mark Williams' ld puts a common block, and why ours are not there.

    python3 tools/bss_layout.py <build dir>     what ld did with ours
    python3 tools/bss_layout.py --target        what the program's order demands

<build dir> is a staged build that has been through MAKE: the .o files and the
nm.txt the makefile asks for.

An uninitialised global in K&R C is a common, and MWC's compiler emits it as
one -- symbol type 0x1a with the size in the value field, where an undefined
external has the same type and a zero value.  So nothing about the bss layout
is decided by the C.  The linker allocates every common itself, and for a long
while the order looked arbitrary: our bss came out with the declarations in a
scatter, ascending in only 64 of 133 places, and neither declaration order,
bt.h order, first-reference order nor any hash of the name over any of those
came within a hundred of predicting it.

It is a hash, but of the linker's own table rather than the compiler's:

    bucket = sum of the bytes of the name AS STORED, mod 64

where "as stored" is the sixteen-byte field in the symbol table, so the
trailing underscore MWC appends counts, and a name long enough to fill the
field has lost it again.  Buckets are walked 0 to 63.  Within a bucket the
order is the reverse of the order the linker first saw the symbol, which is
what a chain built by pushing on the front gives back.  Each block starts on
an even address, and they are otherwise packed.

That predicts all 132 of our commons, to the byte.  It is the whole rule.

Which makes the bss layout a function of the names, and that is the useful
part: the program's bss order is evidence about what its globals were called.
A global's position fixes the character sum of its name mod 64, and the sums
we can choose -- LINK_NAMES already picks the spelling the linker sees.

--target turns that round and reads the constraint off the program.  Buckets can
only ascend, and five of the names are not ours -- LIBVDI reaches for contrl,
intin, intout, ptsin and ptsout by name, so those five sit at known buckets and
pin five points of the ascent:

    pos  4  intin   bucket  1        pos 33  ptsout  bucket 14
    pos  8  intout  bucket  2        pos 94  contrl  bucket 49
    pos 32  ptsin   bucket 13

which leaves every other common a range rather than a value.  The ends are the
tight part: the four ahead of intin must sum to 0 or 1, the three between intin
and intout to 1 or 2, and the twenty past contrl to 49 or more.  Of our 115
names 44 already sum into their range, by luck rather than by choice -- the
middle ranges are wide.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))

COMMON = 0x1A                   # ...and an undefined external, which has size 0
ENTRY = 22                      # 16 bytes of name, a type byte, a spare, a size


def midlong(b, o):
    """A long as x.out writes it: high word first, each word little-endian."""
    return (int.from_bytes(b[o:o + 2], "little") << 16) | \
           int.from_bytes(b[o + 2:o + 4], "little")


def symbols(path):
    """(name, type, value) for one object, in the order the file has them."""
    b = path.read_bytes()
    at = 0x30 + midlong(b, 0x08) + midlong(b, 0x14) + midlong(b, 0x18)
    return [(b[o:o + 16].split(b"\0")[0].decode("latin1"), b[o + 16],
             midlong(b, o + 18))
            for o in range(at, at + midlong(b, 0x24), ENTRY)]


def commons(where):
    """Every common, in the order the linker meets it, with its size."""
    order, seen, size = [], set(), {}
    for path in sorted(where.glob("*.o")):
        for name, kind, value in symbols(path):
            if name not in seen:
                seen.add(name)
                order.append(name)
            if kind == COMMON and value:
                size[name] = value
    return [(n, size[n], i) for i, n in enumerate(order) if n in size]


def predict(cs, base):
    """The rule: bucket ascending, reverse encounter within it, packed even."""
    out, at = [], base
    for name, size, seen in sorted(cs, key=lambda c: (sum(map(ord, c[0])) % 64,
                                                      -c[2])):
        at += at & 1
        out.append((at, name, size))
        at += size
    return out


# The five commons whose names are not ours.  LIBVDI's modules reach for
# contrl/intin/intout/ptsin/ptsout by those names and the program's own arrays
# are the ones they mean, so the spelling is fixed and so is the bucket.  They
# are what turns the program's bss order from a list into a constraint: their
# positions in it fix five points of the bucket numbering, and every other
# common has to fall between the ones on either side of it.
ANCHORS = {"intin": 1, "intout": 2, "ptsin": 13, "ptsout": 14, "contrl": 49}


def program_commons():
    """The program's commons in address order: (offset from bss, size, name).

    The commons start where the private bss ends -- 8408 bytes in, the four
    statics of gen_c.STATIC_BSS and then the archives' own 174 -- and run to the
    end of the segment with nothing unclaimed between them.
    """
    import gen_c
    import verify_prg as V
    prog = V.load(gen_c.PRG)
    base = prog["tlen"] + prog["dlen"]
    g = set()
    for a, n, _, sz, _ in gen_c.load_globals():
        if base <= a - gen_c.TEXT_BASE < base + prog["blen"]:
            g.add((a - gen_c.TEXT_BASE - base, sz,
                   gen_c.RENAME[a][1] if a in gen_c.RENAME else n))
    for e in gen_c.EXTRA_GLOBALS:
        if base <= e[0] - gen_c.TEXT_BASE < base + prog["blen"]:
            g.add((e[0] - gen_c.TEXT_BASE - base, e[3], e[1]))
    return [x for x in sorted(g) if x[0] >= 8408]


def target():
    """What each common's name has to sum to, and what ours sums to now.

    The rule walks buckets 0 to 63, so the bucket numbers along the program's
    own bss order can only ASCEND.  Five of the names are the archives' and
    cannot move, which pins five points of that ascent; between two anchors a
    common may be in any bucket from the one below to the one above, and the
    ends are the tight part -- everything ahead of intin is bucket 0 or 1, and
    everything past contrl is 49 or more.

    So this does not say what a global was called.  It says what the character
    sum of its name has to be, which is the part of the name the layout knows.
    """
    from verify_c import LINK_NAMES
    com = program_commons()
    at = {}
    for i, (_, _, n) in enumerate(com):
        short = LINK_NAMES.get(n, n)
        if short in ANCHORS:
            at[i] = ANCHORS[short]
    n = len(com)
    lo, hi, cur = [0] * n, [63] * n, 0
    for i in range(n):
        cur = at.get(i, cur)
        lo[i] = cur
    cur = 63
    for i in range(n - 1, -1, -1):
        cur = at.get(i, cur)
        hi[i] = cur
    print("  %d commons, from bss+8408 to the end of the segment" % n)
    print("  %-4s %-9s %-26s %-8s %s" % ("pos", "bss+", "name", "sums to", "needs"))
    ok = 0
    for i, (o, sz, name) in enumerate(com):
        b = sum(map(ord, (LINK_NAMES.get(name, name) + "_")[:16])) % 64
        fits = lo[i] <= b <= hi[i]
        ok += fits
        print("  %-4d %-9d %-26s %-8d %s%s%s"
              % (i, o, name, b,
                 lo[i] if lo[i] == hi[i] else "%d..%d" % (lo[i], hi[i]),
                 "" if fits else "   <-- out of range",
                 "" if i not in at else "   ANCHOR"))
    print("\n  %d of %d already sum into range; %d do not" % (ok, n, n - ok))
    print("  the tight ends are positions 0..8 and %d..%d" % (max(at), n - 1))
    return 0


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    if argv[1] == "--target":
        return target()
    where = pathlib.Path(argv[1])
    got = {}
    for line in (where / "nm.txt").read_text().splitlines():
        m = re.match(r"^([0-9A-Fa-f]{8}) (\S+) (\S+)$", line.strip())
        if m and m.group(2) == "BD":
            got[m.group(3)] = int(m.group(1), 16)
    trim = lambda n: n[:-1] if n.endswith("_") else n
    cs = [c for c in commons(where) if trim(c[0]) in got]
    if not cs:
        print("  no commons in %s -- is this a build directory?" % where)
        return 1
    # A common the archives define as well is allocated ahead of all of ours
    # -- gl_apid and ad_c sit at the very front of the bss, six bytes below
    # the first common globals.o supplies, and after the AES block was spelled
    # the archive's way the whole block moved down there with them.  They are
    # not ours to place, so they are set aside: anything ld put below where
    # the rule's first symbol landed came from an archive.
    first = min(cs, key=lambda c: (sum(map(ord, c[0])) % 64, -c[2]))[0]
    base = got[trim(first)]
    theirs = [c for c in cs if got[trim(c[0])] < base]
    if theirs:
        print("  %d allocated by an archive, ahead of ours: %s"
              % (len(theirs), ", ".join(sorted(trim(n) for n, _, _ in theirs))))
    cs = [c for c in cs if got[trim(c[0])] >= base]
    rows = predict(cs, base)
    right = sum(1 for at, n, _ in rows if got[trim(n)] == at)
    print("  %d commons, %d of them where the rule says" % (len(rows), right))
    for at, n, size in rows:
        if got[trim(n)] != at:
            print("     %-18s bucket %2d  rule says %08x, ld says %08x"
                  % (n, sum(map(ord, n)) % 64, at, got[trim(n)]))
    end = rows[-1][0] + rows[-1][2]
    print("  bss ends at %08x" % end)
    return 0 if right == len(rows) and check_total(where, base, end) else 1


def check_total(where, base, end):
    """Cross-check the placement against the segment sizes LD actually wrote.

    ld lays bss out as [every object's own BSSD][the commons], so the space
    below the first common is the archives' -- LIBAES header.o's 126 bytes of
    AES parameter blocks, LIBVDI vdi.o's 20, and four bytes each from LIBC's
    gemdos.o, bios.o and xbios.o -- and the commons have to finish exactly at
    the declared end.  When they finish SHORT, the missing bytes are commons ld
    allocated that the rule was never asked to place: a tentative definition
    here for something an archive object already defines in its own bss, which
    gets space twice under one name.  That cost 158 bytes until the thirteen
    went into gen_c.FROM_ARCHIVE_GLOBALS, and the shortfall is the only way to
    see it -- every symbol still lands where the rule says.
    """
    size = where / "size.txt"
    if not size.exists():
        print("  (no size.txt, so the total is unchecked)")
        return True
    n = [int(x) for x in re.match(r"\s*([\d+]+)", size.read_text()).group(1).split("+")]
    shri, prvi, bssi, shrd, prvd, bssd = n[:6]
    start = shri + prvi + shrd + prvd
    print("  bss runs %08x..%08x, %d bytes; the %d below the first common are"
          " the archives' own" % (start, start + bssd, bssd, base - start))
    if end == start + bssd:
        return True
    print("  *** the commons finish %d bytes SHORT of the declared end."
          % (start + bssd - end))
    print("  *** ld allocated common space the rule never placed -- look for a"
          " global declared")
    print("  *** here that an archive object already defines in its own BSSD,"
          " and add it to")
    print("  *** gen_c.FROM_ARCHIVE_GLOBALS.")
    return False


if __name__ == "__main__":
    sys.exit(main(sys.argv))
