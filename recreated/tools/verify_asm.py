#!/usr/bin/env python3
"""Assemble the reconstructed .s files and compare them with the program.

The conversion from Ghidra's listing to GNU as changes only the spelling, so
assembling the result has to give back the bytes that are in BARD_unpacked.PRG.
Each routine is assembled and linked at its own address with every symbol it
mentions defined at the address the database gives, then the bytes are compared.

A difference is either a mistake in the conversion or the assembler choosing a
different encoding for the same instruction; both are worth seeing, so both are
reported with the instruction that produced them.
"""
import re, sys, subprocess, tempfile, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import gen_c

AS, LD, OC = "m68k-elf-as", "m68k-elf-ld", "m68k-elf-objcopy"


def routines(path, known):
    """Split a generated .s back into (name, address, [lines]).

    Only the database's own names start a routine.  A p_0002017E label marks a
    word inside one that the program patches while it runs, and .L labels are
    local, so neither begins anything.
    """
    out, cur = [], None
    for line in path.read_text().splitlines():
        m = re.match(r"^(\w+):$", line)
        if m and m.group(1) in known:
            cur = [m.group(1), None, []]
            out.append(cur)
            continue
        if cur is None:
            continue
        m = re.match(r"^\t(.*?)\s*\| ([0-9A-F]{8})[ ]{1,2}", line)
        if m:
            if cur[1] is None:
                cur[1] = int(m.group(2), 16)
            cur[2].append((int(m.group(2), 16), m.group(1).strip(), line))
        elif re.match(r"^(?:\.L|p_)[0-9A-F]{8}:$", line):
            cur[2].append((None, line, line))
    return [r for r in out if r[1] is not None]


def decode(blob, at):
    """What the assembler makes of a run of bytes, as text."""
    with tempfile.TemporaryDirectory() as d:
        f = pathlib.Path(d) / "b.bin"
        f.write_bytes(blob)
        out = subprocess.run(["m68k-elf-objdump", "-D", "-b", "binary", "-m", "m68k",
                              "-M", "m68000", "--adjust-vma=0x%x" % at, str(f)],
                             capture_output=True, text=True).stdout
    ins = []
    for line in out.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+(?:[0-9a-f]{4} )+\s*\t(.*)$", line)
        if m:
            ins.append((int(m.group(1), 16),
                        re.sub(r"\s+", " ", m.group(2)).strip()))
    return ins


def normalise(stream):
    """Branch targets by instruction number rather than address.

    When GNU as picks a shorter encoding everything after it moves, so the two
    streams branch to the same instruction at two different addresses.  Counting
    instructions instead of bytes compares what the code does.
    """
    index = {at: i for i, (at, _) in enumerate(stream)}
    out = []
    for at, text in stream:
        out.append(re.sub(r"0x([0-9a-f]+)",
                          lambda m: ("@%d" % index[int(m.group(1), 16)]
                                     if int(m.group(1), 16) in index else m.group(0)),
                          text))
    return out


SAME = {("orib", "orb"), ("andib", "andb"), ("addil", "addl"), ("subil", "subl"),
        ("cmpiw", "cmpw"), ("cmpib", "cmpb"), ("cmpil", "cmpl"),
        ("moveq", "movel"), ("orib", "orb")}


def equivalent(a, b):
    """Two encodings of one instruction: same operands, interchangeable opcode."""
    if a == b:
        return True
    pa, pb = a.split(None, 1), b.split(None, 1)
    if len(pa) != 2 or len(pb) != 2:
        return False
    if pa[1].replace("#-1", "#0xffffffff") != pb[1].replace("#-1", "#0xffffffff"):
        return False
    return (pa[0], pb[0]) in SAME or (pb[0], pa[0]) in SAME


def main():
    data = gen_c.relocated()
    names = {n: a for a, n, _ in gen_c.load_functions()}
    for a, n, _, _, _ in gen_c.load_globals():
        names.setdefault(n, a)

    starts = sorted(names.values())
    ends = {a: (starts[i + 1] if i + 1 < len(starts) else a + 0x200)
            for i, a in enumerate(starts)}

    total = bad = 0
    alt = []
    for path in sorted((ROOT / "src").glob("*.s")):
        # the immediates a routine reaches through a symbol are set at the end
        # of its file, deliberately after the use; a routine assembled on its
        # own has to carry them along, and so are the .macro definitions that
        # give the immediate-source opcodes the program uses
        lines = path.read_text().splitlines()
        sets = [l for l in lines if l.startswith("\t.set\t.Lq")]
        macros, inside = [], False
        for l in lines:
            if l.startswith("\t.macro\t"): inside = True
            if inside: macros.append(l)
            if l.startswith("\t.endm"): inside = False
        for name, addr, body in routines(path, set(names)):
            # ld gives .text a four-byte alignment, so start from the boundary
            # below the routine and drop the padding again afterwards.
            pad = addr & 3
            src = ["\t.text"] + macros + (["\t.byte " + ",".join(["0"] * pad)] if pad else [])
            for at, ins, _ in body:
                src.append(ins if at is None else "\t" + ins)
            asm = "\n".join(src + sets) + "\n"
            want = gen_c.read_at(data, addr, ends[addr] - addr)

            with tempfile.TemporaryDirectory() as d:
                d = pathlib.Path(d)
                (d / "a.s").write_text(asm)
                if subprocess.call([AS, "-m68000", "-o", str(d / "a.o"), str(d / "a.s")]):
                    print("  %-30s assembler error" % name)
                    bad += 1
                    continue
                used = set(re.findall(r"\b([A-Za-z_]\w*)\b", asm))
                defs = []
                for u in sorted(used & set(names)):
                    defs += ["--defsym", "%s=0x%x" % (u, names[u])]
                # a routine can branch into the next one -- _ldiv_p jumps into
                # _ldiv -- and this assembles one routine at a time, so the
                # label lands outside.  Its name carries the address.
                here = set(re.findall(r"^(\.L[0-9A-F]{8}):", asm, re.M))
                for u in sorted(set(re.findall(r"\.L[0-9A-F]{8}", asm)) - here):
                    defs += ["--defsym", "%s=0x%s" % (u, u[2:])]
                cmd = [LD, "-Ttext=0x%x" % (addr - pad), "-e", "0x%x" % addr,
                       "--oformat=elf32-m68k", "-o", str(d / "a.elf"),
                       str(d / "a.o")] + defs
                if subprocess.call(cmd, stderr=subprocess.DEVNULL):
                    print("  %-30s link error" % name)
                    bad += 1
                    continue
                subprocess.call([OC, "-O", "binary", "-j", ".text",
                                 str(d / "a.elf"), str(d / "a.bin")])
                got = (d / "a.bin").read_bytes()[pad:]

            total += 1
            # Compare what the two byte streams say, not the bytes.  GNU as
            # sometimes picks a shorter encoding of the same instruction, which
            # shifts everything after it, so lining the instructions up and
            # reading them back is the only comparison that stays meaningful.
            # the next symbol can sit past a little padding, so read the
            # original only as far as the routine actually goes
            ra = decode(got, addr)
            rb = decode(want, addr)[:len(ra)]
            da, db = normalise(ra), normalise(rb)
            if da == db:
                continue
            real = []
            for i, (x, y) in enumerate(zip(da, db)):
                if x == y:
                    continue
                if equivalent(x, y):
                    at = ra[i][0]
                    end = ra[i + 1][0] if i + 1 < len(ra) else addr + len(got)
                    o = at - addr
                    alt.append((name, at, want[o:o + end - at],
                                got[o:o + end - at], y, x))
                else:
                    real.append((i, x, y))
            if real:
                bad += 1
                print("  %-28s %d of %d instructions differ"
                      % (name, len(real), len(db)))
                for i, x, y in real[:4]:
                    print("      #%-4d %-34s in the original %s" % (i, x, y))

    if alt:
        bad += len(alt)
        print("\n%d instructions assemble to a different encoding of the same "
              "instruction -- A REGRESSION, not a tolerance.\n" % len(alt))
        print("Whenever the source is an immediate and the destination is a data")
        print("register the 68000 can encode the instruction two ways: the general")
        print("one, with the immediate reached through addressing mode 7/4, or the")
        print("dedicated ORI/CMPI/ADDI.  The original chose the general form and GNU")
        print("as always chooses the dedicated one; no mnemonic, syntax or flag asks")
        print("for the other, MRI mode included.  The ten sites where that mattered")
        print("go through the cmp_w_imm / add_l_imm / or_b_imm macros at the top of")
        print("isr.s and digi.s, which emit the program's opcode word and let gas")
        print("emit the operand.  A line here means a site lost its macro.\n")
        print("  %-22s %-9s %-18s %-22s %-18s %s"
              % ("routine", "address", "in the program", "", "as assembled", ""))
        for name, at, ob, gb, o_txt, g_txt in alt:
            print("  %-22s %08X  %-18s %-22s %-18s %s"
                  % (name, at, ob.hex(" "), o_txt, gb.hex(" "), g_txt))
    print("\n%d of %d routines match the program instruction for instruction."
          % (total - bad, total))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
