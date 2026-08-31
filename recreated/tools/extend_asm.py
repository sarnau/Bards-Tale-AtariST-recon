#!/usr/bin/env python3
"""Finish the two cached disassemblies that stop at a jump table.

Ghidra's disassemble_function follows the fall-through and halts at jmp (A0),
so a routine that ends by dispatching through a jump table comes back without
its case bodies -- adventurers_guild_menu loses 800 bytes and get_temple_name
60.  The bridge is not running, but the bytes are in BARD_unpacked.PRG: apply
the PRG's own relocations, disassemble the missing range with the m68k
toolchain, and translate objdump's spelling into the flavour the cache uses,
which is the flavour verify_c.norm_program reads.

The translation only has to agree with norm_program's normal form, not with
Ghidra glyph for glyph: register size suffixes are stripped there, movea and
adda alias to move and add, and every absolute collapses to G.
"""
import re, struct, subprocess, sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRG = ROOT.parent / "extracted" / "disk_a" / "BARD_unpacked.PRG"
CACHE = ROOT / ".cache_asm"
BASE = 0x10000                      # text loads here; file offset 0x1c is 0x10000


def relocated():
    d = bytearray(PRG.read_bytes())
    tlen, dlen, blen, slen = struct.unpack(">IIII", d[2:18])
    fix = 0x1c + tlen + dlen + slen
    off = struct.unpack(">I", d[fix:fix+4])[0]
    at, fix = off, fix + 4
    def bump(a):
        v = struct.unpack(">I", d[0x1c+a:0x20+a])[0]
        d[0x1c+a:0x20+a] = struct.pack(">I", v + BASE)
    if off:
        bump(at)
        while True:
            b = d[fix]; fix += 1
            if b == 0:
                break
            if b == 1:
                at += 254
                continue
            at += b
            bump(at)
    return bytes(d)


OPS = re.compile(r"^([a-z]+?)(b|w|l|s|al|aw)?$")
NOSIZE = {"jsr", "jmp", "lea", "pea", "moveq", "swap", "unlk", "link", "nop",
          "rts", "trap", "ext", "extb"}


def op_out(op):
    m = re.match(r"^(dbf|dbeq|dbne|dbra)(s|w)?$", op)
    if m:
        return m.group(1)                          # Ghidra writes dbcc unsized
    m = re.match(r"^(bra|bsr|beq|bne|bge|bgt|ble|blt|bcc|bcs|bhi|bls|bmi|bpl|"
                 r"bvc|bvs)(s|w)?$", op)
    if m:
        return m.group(1) + (".b" if m.group(2) == "s" else ".w")
    if op in NOSIZE:
        return op
    m = OPS.match(op)
    if m and m.group(2):
        base, suf = m.group(1), m.group(2)
        if suf in ("al", "aw"):                   # moveal, addaw
            return base + "a." + suf[1]
        if base + suf in NOSIZE or base in ("dbr",):
            return op
        return base + "." + suf
    return op


def operand(x, addr_ops):
    x = x.strip()
    m = re.match(r"^%(fp|sp|a[0-7]|d[0-7])$", x)
    if m:
        r = m.group(1)
        return {"fp": "A6", "sp": "SP"}.get(r, r.upper())
    m = re.match(r"^%(fp|sp|a[0-7])@$", x)
    if m:
        return "(%s)" % {"fp": "A6", "sp": "SP"}.get(m.group(1), m.group(1).upper())
    m = re.match(r"^%(fp|sp|a[0-7])@-$", x)
    if m:
        return "-(%s)" % {"fp": "A6", "sp": "SP"}.get(m.group(1), m.group(1).upper())
    m = re.match(r"^%(fp|sp|a[0-7])@\+$", x)
    if m:
        return "(%s)+" % {"fp": "A6", "sp": "SP"}.get(m.group(1), m.group(1).upper())
    m = re.match(r"^%(fp|sp|a[0-7])@\((-?\d+)\)$", x)
    if m:
        r = {"fp": "A6", "sp": "SP"}.get(m.group(1), m.group(1).upper())
        v = int(m.group(2))
        return "(%s0x%x,%s)" % ("-" if v < 0 else "", abs(v), r)
    m = re.match(r"^#(-?\d+)$", x)
    if m:
        v = int(m.group(1))
        return "#%s0x%x" % ("-" if v < 0 else "", abs(v))
    m = re.match(r"^(0x[0-9a-f]+)$", x)
    if m:                                          # bare address
        v = int(m.group(1), 16)
        if addr_ops == "branch":
            return "0x%08x" % v
        if addr_ops == "call":
            return "0x%08x.l" % v
        return "(0x%08x).l" % v                    # absolute data reference
    return x


def translate(dump, start):
    out = []
    for line in dump.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s*(?:[0-9a-f]{4} ?)+\s*([a-z]+)\s*(.*)$", line)
        if not m:
            continue
        addr, op, rest = int(m.group(1), 16), m.group(2), m.group(3).strip()
        oo = op_out(op)
        kind = ("branch" if oo.split(".")[0] in
                ("bra", "bsr", "beq", "bne", "bge", "bgt", "ble", "blt", "bcc",
                 "bcs", "bhi", "bls", "bmi", "bpl", "bvc", "bvs", "dbf", "dbeq")
                else "call" if oo in ("jsr", "jmp") else "data")
        parts = [operand(x, kind) for x in re.split(r",(?![^(]*\))", rest)] if rest else []
        out.append("%08x: %s %s " % (addr, oo, ",".join(parts)) if parts
                   else "%08x: %s " % (addr, oo))
    return out


def main():
    img = relocated()
    for func, cut, end in ((0x1a488, 0x1a824, 0x1ab44), (0x23850, 0x2387c, 0x238b8)):
        seg = img[0x1c + cut - BASE : 0x1c + end - BASE]
        tmp = CACHE / "extend.bin"
        tmp.write_bytes(seg)
        dump = subprocess.run(
            ["m68k-elf-objdump", "-D", "-b", "binary", "-m", "68000",
             "--adjust-vma=0x%x" % cut, str(tmp)],
            capture_output=True, text=True).stdout
        tmp.unlink()
        lines = translate(dump, cut)
        f = CACHE / ("%08x.s" % func)
        text = f.read_text().rstrip("\n")
        f.write_text(text + "\n" + "\n".join(lines) + "\n")
        print("%08x: +%d instructions to 0x%x" % (func, len(lines), end))


if __name__ == "__main__":
    main()
