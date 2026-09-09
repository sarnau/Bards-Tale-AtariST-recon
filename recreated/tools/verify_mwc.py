#!/usr/bin/env python3
"""Compare what MWC's assembler made of the staged assembly with the program.

Point this at a directory stage_mwc.py filled and MAKE assembled -- the object
names are worked out from stage_mwc's own lists, so 09.o and 15.o are read as
isr.s and digi.s and STRCMP.o as the library member it is.  A directory
somebody assembled by hand under the plain names works too.  Each object is
read as the x.out it is -- header 0x30 bytes, text length a little-endian word
at +10 -- and its text is compared with the bytes the program has for the same
routines.

Whole objects, not instructions.  A per-instruction check cannot see a
truncated instruction: given `move.w $0x2500,sr` this assembler emits the
opcode word, drops the immediate and reports nothing, and two bytes against
two bytes look like a match.  Comparing the object end to end catches it,
because everything after it is six bytes out of step.

A field the object leaves as a bare addend and the program carries relocated
is expected and counted, not reported.
"""
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import gen_c

HDR = 0x30                      # x.out header, ahead of the text


def routines(path):
    """(name, first address) for each routine in a generated .s, in order."""
    out, name, first = [], None, None
    for line in path.read_text().splitlines():
        m = re.match(r"^\t\.globl\t(\S+)", line)
        if m:
            if name and first is not None:
                out.append((name, first))
            name, first = m.group(1), None
            continue
        m = re.search(r"[|/]\s+([0-9A-F]{8})\s", line)
        if m and first is None:
            first = int(m.group(1), 16)
    if name and first is not None:
        out.append((name, first))
    return out


def expected(mod, src=None):
    """The program's bytes for that module, in the order the file has them.

    `src` is the file the routines come from.  For a whole module that is
    src/<mod>, the GNU as original; for an archive member it is the member
    itself, because src/ has no file of that name -- gen_libarchive.py cuts
    strcmp out of mwc/library.s and there was never a src/strcmp.s.
    """
    src = src or ROOT / "src" / mod
    here = routines(src)
    # every routine runs to the start of the next one in the program, which is
    # not always the next one in the file: library.s and libarchive.s interleave
    # ...and a module's last routine stops where the module does, not where the
    # next module's first routine happens to start: isr.s and digi.s keep data
    # after their last one.
    begins = {a for f in (ROOT / "src").glob("*.s") for _, a in routines(f)}
    starts = set(begins)
    starts |= {m[0] for m in gen_c.MODULES}
    starts.add(gen_c.TEXT_BASE + struct.unpack_from(">I", gen_c.PRG.read_bytes(), 2)[0])
    starts = sorted(starts)
    img = gen_c.PRG.read_bytes()
    # A module can keep data ahead of its first routine -- digi.s has eight
    # bytes there -- so start where the module starts.  Unless another file
    # owns that address: library.s begins at 0x2B218 because libarchive.s has
    # crys_if at the module's own start.
    mod_start = min([m[0] for m in gen_c.MODULES if m[1] == mod] or [here[0][1]])
    if here and here[0][1] > mod_start and mod_start not in begins:
        here.insert(0, ("", mod_start))
    out = bytearray()
    for _, a in here:
        end = next(s for s in starts if s > a)
        out += img[a - gen_c.TEXT_BASE + gen_c.FILE_HDR:
                   end - gen_c.TEXT_BASE + gen_c.FILE_HDR]
    return bytes(out)


def compare(want, got):
    """Walk both, allowing a 4-byte field the object holds as a bare addend."""
    i, relocs = 0, 0
    while i < len(want) and i < len(got):
        if want[i] == got[i]:
            i += 1
            continue
        for s in range(max(0, i - 3), i + 1):
            if s % 2 or s + 4 > len(got):
                continue
            if int.from_bytes(got[s:s + 4], "big") < 0x10000:
                i, relocs = s + 4, relocs + 1
                break
        else:
            return i, relocs
    return None, relocs


def staged():
    """(name, the .s the routines come from, the object names to look for).

    stage_mwc.py is the authority on both halves of this.  A module is copied
    up as 00.s..16.s in link order, so AS.PRG writes 09.o and 15.o, not isr.o
    and digi.o; a library member of ours is copied up under its own name in
    upper case, so strcmp.s becomes STRCMP.o.  Both spellings are offered,
    along with the plain <stem>.o, so this also reads a directory somebody
    assembled by hand.

    mwc/library.s is deliberately absent: gen_libarchive.py cuts it into the
    members under mwc/libmine, and it is those that are assembled and linked.
    Walking mwc/*.s alone had this tool asking for a library.o that no build
    has produced since the split, and reporting it as a failure every time.
    """
    import stage_mwc
    out = []
    for i, mod in enumerate(stage_mwc.MODULES):
        if not mod.endswith(".s"):
            continue
        out.append((mod, ROOT / "src" / mod,
                    [stage_mwc.objname(i) + ".o", mod[:-2] + ".o"]))
    for mod in stage_mwc.LIBMINE:
        src = ROOT / "mwc" / "libmine" / mod
        out.append((mod, src, ["%s.o" % mod[:-2].upper(), mod[:-2] + ".o"]))
    return out


def main(argv):
    d = pathlib.Path(argv[1]) if len(argv) > 1 else ROOT / "obj" / "mwc"
    if not d.is_dir():
        print("  no assembled objects in %s" % d)
        return 1
    bad = 0
    for mod, src, objs in staged():
        obj = next((d / o for o in objs if (d / o).exists()), None)
        if obj is None:
            print("  %-12s not assembled" % mod)
            bad += 1
            continue
        blob = obj.read_bytes()
        got = blob[HDR:HDR + int.from_bytes(blob[10:12], "little")]
        want = expected(mod, src)
        at, relocs = compare(want, got)
        if len(want) != len(got):
            print("  %-12s %5d bytes in the program, %d assembled" % (mod, len(want), len(got)))
            bad += 1
        elif at is not None:
            print("  %-12s %5d bytes; differs at +%d" % (mod, len(want), at))
            print("       program %s" % want[at - 6:at + 10].hex())
            print("       object  %s" % got[at - 6:at + 10].hex())
            bad += 1
        else:
            print("  %-12s %5d bytes, all of them the program's (%d relocated fields)"
                  % (mod, len(want), relocs))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
