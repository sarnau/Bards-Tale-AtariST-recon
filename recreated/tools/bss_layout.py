#!/usr/bin/env python3
"""Where Mark Williams' ld puts a common block, and why ours are not there.

    python3 tools/bss_layout.py <build dir>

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


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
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
