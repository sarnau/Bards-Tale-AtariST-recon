#!/usr/bin/env python3
"""Report stack space the decompiler left unaccounted for.

Ghidra names a local after its own frame offset -- local_6 sits at fp-6,
asStack_194 at fp-0x194 -- so the declarations of a cached decompilation are
enough to lay the frame back out.  Where one local ends short of the next
one's start, the bytes between belong to something the decompiler did not
name.

Most of those gaps are two to four bytes of alignment and mean nothing.  The
one worth finding is an array collapsed to its first element: Ghidra types
the local by what it saw written and leaves the rest of the array as a gap,
and the C then writes through a scalar into whatever follows it.
create_character's class list was one of these -- an undefined4 with
twenty-eight bytes behind it, which the loop filled all eight entries of.

A gap alone is not a bug.  It only matters when the code reaches into it,
which means taking the address of the local before it:

    grep -nE '\\(&\\w+\\)\\[|\\(long\\)&\\w+ \\+' src/*.c

Run both.  This says where to look; that says whether it is being used.
"""
import re, sys, glob, pathlib

SIZE = {"char": 1, "byte": 1, "bool": 1, "undefined1": 1, "int8_t": 1,
        "uint8_t": 1, "BOOL8": 1, "short": 2, "ushort": 2, "undefined2": 2,
        "BOOL16": 2, "int": 2, "uint": 4, "long": 4, "ulong": 4,
        "undefined4": 4, "code": 4, "int3": 4, "undefined": 1,
        "BT_CHARACTER": 100, "BT_DIRENT": 17, "VDI_RECT": 8, "MFDB": 20}
ENUM2 = ("BT_INPUT", "BT_RACE", "BT_CLASS", "BT_FACING", "BT_MAZE_CELL",
         "BT_WALL_TYPE", "BT_STATUS", "BT_WALK_STEP", "BT_CITY_ACTION",
         "BT_ITEM", "BT_TUNE2")
ENUM1 = ("BT_SPELL", "BT_PICSET", "BT_TUNE", "BT_BPIC", "BT_CURSOR",
         "BT_COMBAT_ACTION", "BT_MONSTER_ATTACK", "BT_CHEST_TRAP", "BT_BUILDING")
SIZE.update(dict.fromkeys(ENUM2, 2))
SIZE.update(dict.fromkeys(ENUM1, 1))

DECL = re.compile(r"^  ([A-Za-z_]\w*)\s+(\*?)(\w*Stack_[0-9a-f]+|local_[0-9a-f]+)"
                  r"\s*((?:\[\d+\])*)\s*;")
OFF = re.compile(r"(?:Stack_|local_)([0-9a-f]+)$")


def frame(text):
    """The named locals of one decompilation, as (offset, name, type, size)."""
    out = []
    for line in text.split("\n"):
        m = DECL.match(line)
        if not m:
            continue
        ty, star, name, arr = m.groups()
        size = 4 if star else SIZE.get(ty)
        if size is None:
            continue
        for d in re.findall(r"\[(\d+)\]", arr):
            size *= int(d)
        out.append((int(OFF.search(name).group(1), 16), name, ty + star + arr, size))
    return sorted(out, key=lambda x: -x[0])


def main(paths, least):
    hits = 0
    for path in sorted(paths):
        text = pathlib.Path(path).read_text()
        m = re.search(r"^[\w][\w \*]*\b(\w+)\([^;{]*\)\s*\n\n\{", text, re.M)
        name = m.group(1) if m else pathlib.Path(path).stem
        items = frame(text)
        for (a, na, ta, sa), (b, nb, _, _) in zip(items, items[1:]):
            gap = a - b - sa
            if gap >= least:
                hits += 1
                print("%-26s %-18s %-14s %3d bytes, then %3d unexplained "
                      "before %s" % (name, na, ta, sa, gap, nb))
    print("\n%d gaps of %d bytes or more" % (hits, least))


if __name__ == "__main__":
    least = int(sys.argv[1]) if len(sys.argv) > 1 else 6
    main(glob.glob(".cache/*.c"), least)
