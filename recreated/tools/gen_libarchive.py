#!/usr/bin/env python3
"""Split mwc/library.s into the archive members MWC's linker actually pulls.

gen_mwc.py writes the game's own library routines (the ones no shipped
archive supplies) as one file, mwc/library.s.  The program itself was not
linked that way: sorting these routines in the library address range by
where they actually land, alongside gen_c.FROM_ARCHIVE's LIBC/LIBVDI/LIBAES
matches, shows strcmp arriving on its own, between LIBVDI's and LIBC's
members, which only happens when a linker pulls it from its own archive
member on demand.  strcmp is genuinely the game's own -- LIBC.A's shipped
strcmp.o links a frame and saves four registers, the program's is a 24-byte
leaf, confirmed different byte for byte -- so it is the only member left:

    STRCMP.O    strcmp

Everything else the database ever named in this file turned out to be a
shipped archive routine wearing a plausible functional name instead of its
own: an 8-byte "_cleanup" (LIBC's _finish.o), two 10-byte "vdi_set_*_mfdb"
setters (LIBVDI's iptr.o/iptr2.o), all ten "long math" routines (LIBC's
lldiv/lrdiv/llmul/lrmul/llrem/lrrem/vlmul/vrmul plus two internal-only
helpers), and all five "linea_*" Line-A dispatchers (LIBC.A ships one
member per Line-A opcode, and linea0/linea5/linea8/linea9/lineaa are these
five, byte for byte, relocation included -- linea_init's movem.l target,
which the database called "linea_regs", is linea0.o's own bss symbol
"la_init").  See gen_c.FUNCTION_RENAME for how each was confirmed and
gen_c.RENAME for the la_init global.  None of them reach this file any
more, or ever reach mwc/library.s at all: FROM_ARCHIVE routes them into
libarchive.s at the gen_c.py stage, before gen_mwc.py runs.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MWC = ROOT / "mwc"
OUT = ROOT / "mwc" / "libmine"

GROUPS = [
    ("strcmp.s", ["strcmp_"]),
]


def blocks(text):
    """{routine name: its lines, .globl through the blank line after it}."""
    out, cur, name = {}, [], None
    for line in text.splitlines():
        m = re.match(r"^\t\.globl\t(\S+)$", line)
        if m:
            if name:
                out[name] = cur
            name, cur = m.group(1), []
        if name is not None:
            cur.append(line)
    if name:
        out[name] = cur
    return out


def main():
    src = (MWC / "library.s").read_text()
    header = "\n".join(src.splitlines()[:8])  # the comment block gen_mwc.py carries over verbatim
    routines = blocks(src)
    seen = set()
    OUT.mkdir(exist_ok=True)
    for filename, names in GROUPS:
        missing = [n for n in names if n not in routines]
        if missing:
            raise SystemExit("gen_libarchive: %s missing from mwc/library.s: %s"
                              % (filename, missing))
        seen.update(names)
        body = "\n\n".join("\n".join(routines[n]) for n in names)
        (OUT / filename).write_text(header + "\n\n" + body + "\n")
        print("  %-14s %2d routine(s): %s" % (filename, len(names),
              ", ".join(n.rstrip("_") for n in names)))
    left = set(routines) - seen
    if left:
        raise SystemExit("gen_libarchive: mwc/library.s has routines no group "
                          "claims: %s -- add them to GROUPS" % sorted(left))
    return 0


if __name__ == "__main__":
    sys.exit(main())
