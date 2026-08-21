#!/usr/bin/env python3
"""Turn the linked ELF into a GEMDOS PRG.

A PRG is a 28-byte header, the text, the data, and then a table telling the
loader which longwords hold addresses.  The file keeps every address relative to
zero and the loader adds wherever it put the program.

The relocation table is the only interesting part.  It is built from the
linker's own relocations -- ld is asked to keep them with --emit-relocs -- taking
every R_68K_32 whose symbol is a real one.  The absolute symbols are skipped:
the MFP's registers and the 68000's vector table are fixed places, and adding a
load address to one would be a bug, which is exactly why the original has no
relocation for them either.

The table itself is a longword giving the first offset, then one byte per step:
1 means skip 254 bytes and fix nothing, 0 ends the table, anything else is the
distance to the next longword to fix.  A gap wider than 254 needs a run of 1s.
"""
import re, sys, struct, subprocess, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
READELF, OBJCOPY = "m68k-elf-readelf", "m68k-elf-objcopy"


def run(*cmd):
    return subprocess.run(cmd, capture_output=True, text=True).stdout


def absolute_symbols(elf):
    out = set()
    for line in run(READELF, "-s", elf).splitlines():
        m = re.match(r"\s*\d+:\s+[0-9a-f]+\s+\d+\s+\S+\s+\S+\s+\S+\s+(\S+)\s+(\S+)",
                     line)
        if m and m.group(1) == "ABS":
            out.add(m.group(2))
    return out


def sections(elf):
    out = {}
    for line in run(READELF, "-S", "-W", elf).splitlines():
        m = re.match(r"\s*\[\s*\d+\]\s+(\.\S+)\s+\S+\s+([0-9a-f]+)\s+([0-9a-f]+)"
                     r"\s+([0-9a-f]+)", line)
        if m:
            out[m.group(1)] = (int(m.group(2), 16), int(m.group(4), 16))
    return out


def relocations(elf, skip):
    """Every longword the loader has to fix, as an offset into the image."""
    out, section = [], None
    for line in run(READELF, "-r", "-W", elf).splitlines():
        m = re.match(r"Relocation section '(\S+)'", line)
        if m:
            section = m.group(1)
            continue
        m = re.match(r"([0-9a-f]{8})\s+\S+\s+(R_68K_\S+)\s+\S*\s*(\S+)?", line)
        if m and section in (".rela.text", ".rela.data"):
            if m.group(2) != "R_68K_32":
                continue
            if m.group(3) in skip:
                continue
            out.append(int(m.group(1), 16))
    return sorted(set(out))


def reloc_table(offsets):
    if not offsets:
        return struct.pack(">I", 0)
    out = bytearray(struct.pack(">I", offsets[0]))
    at = offsets[0]
    for nxt in offsets[1:]:
        step = nxt - at
        while step > 254:
            out.append(1)
            step -= 254
        out.append(step)
        at = nxt
    out.append(0)
    return bytes(out)


DRI_DEFINED, DRI_GLOBAL = 0x8000, 0x2000
DRI_SECTION = {"T": 0x0200, "D": 0x0400, "B": 0x0100}
DRI_LONGNAME = 0x0048


def symbol_table(elf):
    """A DRI symbol table, so a debugger can put names to the addresses.

    Eight characters is all a DRI entry holds; longer names continue into a
    second record flagged 0x0048, which is the GST extension every Atari
    debugger understands.
    """
    out = bytearray()
    for line in run("m68k-elf-nm", "-n", elf).splitlines():
        m = re.match(r"^([0-9a-f]{8}) ([TDBtdb]) (\S+)$", line)
        if not m:
            continue
        value, kind, name = int(m.group(1), 16), m.group(2).upper(), m.group(3)
        flags = DRI_DEFINED | DRI_GLOBAL | DRI_SECTION[kind]
        if len(name) > 8:
            flags |= DRI_LONGNAME
        out += name[:8].encode("ascii", "replace").ljust(8, b"\0")
        out += struct.pack(">HI", flags, value)
        if len(name) > 8:
            out += name[8:22].encode("ascii", "replace").ljust(14, b"\0")
    return bytes(out)


def main():
    elf = sys.argv[1] if len(sys.argv) > 1 else str(ROOT / "obj" / "btr.elf")
    dst = sys.argv[2] if len(sys.argv) > 2 else str(ROOT / "BARD.PRG")

    sec = sections(elf)
    # The text length GEMDOS wants is the distance to the data, not the size of
    # the section: .data is four-byte aligned, so when the code happens to end on
    # an odd word the linker pads between them and that padding is part of TEXT.
    tlen = sec[".data"][0] - sec[".text"][0]
    dlen = sec[".data"][1]
    blen = sec[".bss"][1]

    # objcopy seeks in its output, so it needs a real file, not a pipe
    tmp = pathlib.Path(dst + ".bin")
    subprocess.run([OBJCOPY, "-O", "binary", "-j", ".text", "-j", ".data",
                    elf, str(tmp)], check=True)
    body = tmp.read_bytes()
    tmp.unlink()
    if len(body) != tlen + dlen:
        raise SystemExit("image is %d bytes, expected %d + %d"
                         % (len(body), tlen, dlen))

    offs = relocations(elf, absolute_symbols(elf))
    table = reloc_table(offs)
    syms = symbol_table(elf)

    header = struct.pack(">HIIIIIIH", 0x601A, tlen, dlen, blen, len(syms), 0, 0, 0)
    pathlib.Path(dst).write_bytes(header + body + syms + table)
    print("  %s" % dst)
    print("  text %d, data %d, bss %d, %d relocations, %d symbols, %d bytes on disk"
          % (tlen, dlen, blen, len(offs), len(syms) // 14,
             28 + len(body) + len(syms) + len(table)))


if __name__ == "__main__":
    main()
