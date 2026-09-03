#!/usr/bin/env python3
"""Compare the switch tables MWC emitted with the program's, table by table.

    python3 tools/switch_layout.py <build dir>

<build dir> is a staged build that has been through MAKE, for its .o files.

MWC does not put a switch table in the text.  It emits it into a section of
its own -- the third length in the x.out header, at +0x14 -- and the linker
gathers every module's into one run at the front of the data segment, ahead
of the modules' own data.  The program has 1158 bytes of them there, in
fourteen tables, and globals.txt names each one jt_<function>.

Two shapes.  A sparse switch is (2-byte case, 4-byte target) repeated, sorted
by case, with the default last and its case field meaningless; that is the
type SWITCH_16BIT_VAL.  A dense one is targets alone, indexed after a
subtract and a range check, and is dword or pointer.  The dispatch reads

    subq.w  #1,d0 / cmpi.w #0x12,d0 / bhi default / lsl.w #2,d0 ...

so the entry count is in the instruction, not the table.

What this is for: the tables say where every case body starts, which makes
them the finest ruler we have over the text.  Comparing the DISTANCE between
sorted targets gives a case body's length in the program and in ours, and a
difference localises a codegen problem to one arm of one switch rather than
to a function of six hundred instructions.  Comparing the ORDER of those
targets says something else again -- MWC lays the bodies out in the order the
cases are written, so the program's order is the order the original source
wrote them, and get_tavern_name was found that way: eight blocks, all of them
the right size, permuted, because our cases were sorted and the original's
were not.  Putting them back in the program's order made it byte-exact.
"""
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import gen_c

SPARSE = "SWITCH_16BIT_VAL"


def sections(where):
    """Every module's switch section, concatenated in link order."""
    import stage_mwc
    out = bytearray()
    for i in range(len(stage_mwc.MODULES)):
        p = where / ("%02d.o" % i)
        if not p.exists():
            continue
        b = p.read_bytes()
        mid = lambda o: (int.from_bytes(b[o:o + 2], "little") << 16) | \
                        int.from_bytes(b[o + 2:o + 4], "little")
        if mid(0x14):
            at = 0x30 + mid(0x08) + mid(0x0C)
            out += b[at:at + mid(0x14)]
    return bytes(out)


def tables():
    """(name, offset into the run, bytes, sparse?) for each jt_ global."""
    img = gen_c.PRG.read_bytes()
    dlo = gen_c.TEXT_BASE + struct.unpack_from(">I", img, 2)[0]
    out = []
    for a, n, t, s, _ in sorted(gen_c.load_globals()):
        if n.startswith("jt_"):
            out.append((n[3:], a - dlo, s, t.startswith(SPARSE)))
    return out


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    mine = sections(pathlib.Path(argv[1]))
    img = gen_c.PRG.read_bytes()
    tlen = struct.unpack_from(">I", img, 2)[0]
    prog = gen_c.relocated()[gen_c.FILE_HDR + tlen:][:len(mine)]
    if len(mine) != len(prog):
        print("  our switch sections are %d bytes, the program's tables %d"
              % (len(mine), len(prog)))
    L = lambda b, o: int.from_bytes(b[o:o + 4], "big")
    W = lambda b, o: int.from_bytes(b[o:o + 2], "big")
    bad = 0
    print("  table                          entries  cases   blocks  order      sizes")
    for name, at, size, sparse in tables():
        step, skip = (6, 2) if sparse else (4, 0)
        P = [L(prog, at + i + skip) for i in range(0, size, step)]
        O = [L(mine, at + i + skip) for i in range(0, size, step)]
        cases = "n/a"
        if sparse:
            pc = [W(prog, at + i) for i in range(0, size, step)]
            oc = [W(mine, at + i) for i in range(0, size, step)]
            cases = "same" if pc == oc else "DIFFER"
        rp = sorted(range(len(P)), key=lambda k: P[k])
        ro = sorted(range(len(O)), key=lambda k: O[k])
        sp, so = sorted(set(P)), sorted(set(O))
        gp = [b - a for a, b in zip(sp, sp[1:])]
        go = [b - a for a, b in zip(so, so[1:])]
        order = "same" if rp == ro else "PERMUTED"
        if len(gp) != len(go):
            sizes = "block count differs"
        else:
            n = sum(1 for a, b in zip(gp, go) if a != b)
            sizes = "all equal" if not n else "%d of %d differ" % (n, len(gp))
        if cases == "DIFFER" or order != "same" or "differ" in sizes:
            bad += 1
        print("     %-28s %4d %8s %8d  %-9s  %s"
              % (name, len(P), cases, len(sp), order, sizes))
    print("\n  %d of %d tables have something to explain" % (bad, len(tables())))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
