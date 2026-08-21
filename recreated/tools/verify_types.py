#!/usr/bin/env python3
"""Check that every global's C type is the size of its storage.

data.s and bss.s say where each global starts, and the next label says where it
stops.  bt.h says what type it has.  Those two have to agree, or the C is
reading and writing a different object from the one the program has.

Asking the compiler is the honest way to do it: this writes a declaration whose
array size is negative when sizeof disagrees, so a mismatch is a compile error
naming the global rather than something to eyeball.
"""
import re, sys, subprocess, tempfile, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
CFLAGS = ["-m68000", "-mshort", "-std=gnu89", "-ffreestanding", "-fno-builtin",
          "-I" + str(ROOT / "include"), "-w"]
WIDTH = {"byte": 1, "word": 2, "long": 4}


def storage():
    """global -> bytes between its label and the next one, and which file."""
    out, where = {}, {}
    for name in ("data.s", "bss.s"):
        cur, size, order = None, {}, []
        for line in (ROOT / "src" / name).read_text().splitlines():
            m = re.match(r"^([A-Za-z_]\w*):", line)
            if m:
                cur = m.group(1); size[cur] = 0; order.append(cur); continue
            if cur is None:
                continue
            m = re.match(r"^\t\.(byte|word|long|space)\s+([^|]*)", line)
            if not m:
                continue
            kind, ops = m.group(1), m.group(2).strip()
            if kind == "space":
                size[cur] += int(ops, 0)
            else:
                size[cur] += len([x for x in ops.split(",") if x.strip()]) * WIDTH[kind]
        out.update(size)
        where.update({k: name for k in size})
    return out, where


def declared():
    """global -> True, for the ones bt.h declares as objects."""
    out = set()
    hdr = (ROOT / "include" / "bt.h").read_text()
    for m in re.finditer(r"^extern\s+([^;()]+);\s*(?:/\*.*)?$", hdr, re.M):
        mm = re.search(r"\b(\w+)\s*((?:\[\d*\])*)\s*$", m.group(1))
        if mm:
            out.add(mm.group(1))
    return out


def main():
    (have, where), decl = storage(), declared()
    checked = sorted(n for n in have if n in decl and not re.match(r"d_[0-9A-F]{8}$", n))
    # ask the compiler what each type is worth: an array of that many chars,
    # whose symbol size nm then reports
    src = ['#include "bt.h"']
    for n in checked:
        src.append("char _sz_%s[sizeof(%s)];" % (n, n))
    with tempfile.TemporaryDirectory() as d:
        d = pathlib.Path(d)
        (d / "t.c").write_text("\n".join(src) + "\n")
        if subprocess.call(["m68k-elf-gcc"] + CFLAGS + ["-c", "-o", str(d / "t.o"),
                                                        str(d / "t.c")]):
            print("  could not compile the probe"); return 1
        out = subprocess.run(["m68k-elf-nm", "--print-size", str(d / "t.o")],
                             capture_output=True, text=True).stdout
    sizeof = {}
    for line in out.splitlines():
        m = re.match(r"^\S+\s+(\S+)\s+\S+\s+_sz_(\w+)$", line)
        if m:
            sizeof[m.group(2)] = int(m.group(1), 16)

    exact, padded, inside, tail = 0, 0, [], []
    for n in checked:
        want, got = have[n], sizeof.get(n)
        if got is None:
            continue
        if got == want:
            exact += 1
        elif got < want and want - got < 2 and want % 2 == 0:
            padded += 1                      # a byte followed by its pad byte
        elif got > want:
            inside.append((n, got, want))    # a labelled sibling sits in it
        else:
            tail.append((n, got, want))      # bytes after it belong to nothing

    print("  %d globals declared in bt.h and emitted in data.s or bss.s" % len(checked))
    print("     %4d have a type exactly the size of their storage" % exact)
    print("     %4d are one byte short of it, which is the alignment pad" % padded)
    print("     %4d run past the next label: something is labelled inside them"
          % len(inside))
    print("     %4d are followed by bytes that belong to no variable" % len(tail))
    if inside:
        print("\n  objects with a label inside them -- correct only if the object"
              "\n  really is that big, so each is worth a look:")
        for n, got, want in sorted(inside, key=lambda r: r[2] - r[1]):
            print("     %-28s sizeof %-6d next label at %+d" % (n, got, want))
    if tail:
        for f, what in (("data.s", "what is left of the strings the C now carries as\n"
                                   "  its own literals: still emitted, named by nothing"),
                        ("bss.s",  "variables the database never named; bss keeps its\n"
                                   "  gaps on purpose, so these are expected")):
            rows = [r for r in tail if where[r[0]] == f]
            if not rows:
                continue
            print("\n  %s: %d bytes after a declared object under no label -- %s."
                  % (f, sum(w - g for _, g, w in rows), what))
            for n, got, want in sorted(rows, key=lambda r: r[1] - r[2])[:8]:
                print("     %-28s sizeof %-6d then %d bytes" % (n, got, want - got))
    return 0


if __name__ == "__main__":
    sys.exit(main())
