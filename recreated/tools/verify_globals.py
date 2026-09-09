#!/usr/bin/env python3
"""Compare every global in the linked program with the original's bytes.

The globals are C definitions now, not .byte directives under a label, so the
question is no longer "does the type match the storage" but the stronger one:
does the value the C says produce the bytes the program has?

For each global bt.h declares and globals.c defines -- and for the handful
gen_c.STATIC_BSS keeps out of bt.h on purpose -- this finds it in the
linked ELF and compares its bytes with the original at the address the database
gives.  Longwords the original relocates are skipped: those hold addresses, and
this build's addresses are its own.  A global the compiler put in .bss holds
nothing to compare, so it is checked to be zero in the original instead.
"""
import re, sys, subprocess, tempfile, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import gen_c
import cdata


def main():
    img = gen_c.relocated()
    relocs = gen_c.reloc_addrs()
    where = {n: a for a, n, _, _, _ in gen_c.load_globals()}
    # a global the generator renamed is not under that name in the export
    for a, (was, now) in gen_c.RENAME.items():
        where.setdefault(now, a)

    # the size the C says, not the one the symbol export says: the export
    # predates several corrections, and g_gate_facing is 10 bytes now, not 128
    hdr = (ROOT / "include" / "bt.h").read_text()
    types = cdata.Types(hdr)
    size = {}
    # A declaration may be a POINTER TO A FUNCTION -- void (*g_pfnRead_record)()
    # -- so the parentheses that keep prototypes out have to let that one shape
    # back in.  Without it the two of those in bt.h simply vanish from whatever
    # this feeds, which is silent and costs a global its check.
    for m in re.finditer(r"^extern\s+((?:[^;()]|\(\*\w+\)\(\))+);", hdr, re.M):
        mm = (re.search(r"\(\*(\w+)\)\(\)$", m.group(1))
            or re.search(r"\b(\w+)\s*((?:\[\d+\])*)\s*$", m.group(1)))
        if not mm:
            continue
        n = mm.group(1)
        pr = cdata.parse_decl(m.group(1), n)
        if not pr:
            continue
        _, b, dims, stars = pr
        w = types.width(b, "*" if stars else "")
        if not w:
            continue
        for k in dims:
            w *= k
        size[n] = w
    # The four the original declared static have no extern -- that is the whole
    # point of them, see gen_c.STATIC_BSS -- so the loop above never sees them
    # and they were counting as "no size", which reads as an unexplained gap in
    # a report whose job is to have none.  They are bss on both sides, so what
    # this can say about them is that the program keeps them zero too, and it
    # can only say it if it knows how wide they are.
    for decl in (d for _, d in gen_c.STATIC_BSS.values()):
        body = decl[len("static "):] if decl.startswith("static ") else decl
        mm = re.search(r"\b(\w+)\s*((?:\[\d+\])*)\s*$", body)
        pr = cdata.parse_decl(body, mm.group(1))
        _, b, dims, stars = pr
        w = types.width(b, "*" if stars else "")
        for k in dims:
            w *= k
        size[mm.group(1)] = w

    # The initialised globals live in the modules that define them now, each
    # under a "/* ---- data  ADDR ---- */" marker; globals.c keeps the
    # uninitialised ones.  Reading the marked blocks rather than the whole file
    # is what keeps a local declaration inside a routine out of this list.
    src = (ROOT / "src" / "globals.c").read_text()
    for f in sorted((ROOT / "src").glob("*.c")):
        if f.name == "globals.c":
            continue
        for m in re.finditer(r"^/\* ---- data  [0-9A-F]{8} ---- \*/\n(.*?)(?=^/\* ---- |\Z)",
                             f.read_text(), re.M | re.S):
            src += "\n" + m.group(1)
    # ...and a definition may put the name inside parentheses, which is what a
    # pointer to a function looks like: void (*g_pfnRead_record)();  Matched
    # separately, because the pattern below wants the name before the [ or the
    # ; and this one has a ")()" after it.  Left out, the global is not
    # "unchecked" -- it is not in the list at all, which is worse.
    defined = sorted(set(re.findall(r"^(?:const |volatile )*[\w \*]+?\b(\w+)"
                                    r"\s*(?:\[\d+\])*\s*[=;]", src, re.M))
                     | set(re.findall(r"^[\w \*]+?\(\*(\w+)\)\s*\(\)\s*;",
                                      src, re.M)))

    elf = ROOT / "obj" / "bt.elf"
    if not elf.exists():
        print("  no linked program yet; run make link"); return 1
    with tempfile.TemporaryDirectory() as d:
        flat = pathlib.Path(d) / "flat.bin"
        subprocess.check_call(["m68k-elf-objcopy", "-O", "binary", str(elf), str(flat)])
        blob = flat.read_bytes()
    hdr = subprocess.run(["m68k-elf-objdump", "-h", str(elf)],
                         capture_output=True, text=True).stdout
    base = min(int(m.group(1), 16) for m in
               re.finditer(r"^\s+\d+ \.\w+\s+\S+\s+([0-9a-f]{8})", hdr, re.M))
    nm = subprocess.run(["m68k-elf-nm", str(elf)], capture_output=True, text=True).stdout
    at = {m.group(3): (int(m.group(1), 16), m.group(2))
          for m in re.finditer(r"^([0-9a-f]{8}) (\w) (\w+)$", nm, re.M)}

    import struct
    tlen, dlen = struct.unpack_from(">II", gen_c.PRG.read_bytes(), 2)
    file_end = gen_c.TEXT_BASE + tlen + dlen      # past this is bss: nothing stored

    import collections
    reasons = collections.Counter()
    ok = zero = skip = 0
    bad = []
    for n in defined:
        a0, e, sz = where.get(n), at.get(n), size.get(n)
        if a0 is None or e is None or not sz:
            skip += 1
            reasons["no original address" if a0 is None else
                    ("not in the link" if e is None else "no size")] += 1
            continue
        a1, kind = e
        if a0 >= file_end:                    # the original keeps it in bss too
            zero += 1
            continue
        o = a0 - gen_c.TEXT_BASE + gen_c.FILE_HDR
        want = img[o:o + sz]
        if len(want) < sz:
            skip += 1
            reasons["past the end of the program image"] += 1
            continue
        if kind in "Bb":                      # zero here, so it must be zero there
            if any(want):
                bad.append((n, "zero in the C but not in the program"))
            else:
                zero += 1
            continue
        got = blob[a1 - base:a1 - base + sz]
        if len(got) < sz:
            skip += 1
            reasons["past the end of the linked image"] += 1
            continue
        same = all(want[i] == got[i] or
                   any(a0 + k in relocs for k in range(max(0, i - 3), i + 1))
                   for i in range(sz))
        if same:
            ok += 1
        else:
            bad.append((n, "bytes differ from the program"))

    print("  %d globals defined in globals.c" % len(defined))
    print("     %4d match the program byte for byte" % ok)
    print("     %4d are zero, and zero in the program too" % zero)
    print("     %4d could not be compared%s" % (skip,
          ("  (" + ", ".join("%s: %d" % kv for kv in reasons.most_common()) + ")")
          if reasons else ""))
    print("     %4d disagree" % len(bad))
    for n, why in bad[:20]:
        print("        %-28s %s" % (n, why))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
