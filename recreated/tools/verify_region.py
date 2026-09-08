#!/usr/bin/env python3
"""Assemble a whole module and compare it with the program, byte for byte.

verify_asm.py checks one routine at a time and lines the two streams up by
instruction, which is what lets it see past an encoding GNU as spells its own
way.  This is the stricter question: does the file, code and data together,
come out as the bytes that are in the program?  A module that carries its own
data can be asked that, because every byte of its address range is in one file.

The differences it is allowed to report are the encodings GNU as will not
produce -- see ENCODINGS below and the table make verify prints.
"""
import re, sys, subprocess, tempfile, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import gen_c

AS, LD, NM, OC = "m68k-elf-as", "m68k-elf-ld", "m68k-elf-nm", "m68k-elf-objcopy"

# module -> (first address, one past the last)
REGIONS = {"start.s":   (0x10000, 0x10054),
           "isr.s":     (0x2015A, 0x214BE),
           "digi.s":    (0x2A950, 0x2AD30),
           # One range, two files: gen_c.py splits the library by who owns each
           # routine, and the two owners interleave -- strcmp and _cleanup sit
           # among the trap stubs, crystal among the long math.  Put the
           # routines back in address order and the range is whole again, which
           # is the point of checking it here rather than routine by routine.
           "library.s + libarchive.s": (0x2AD30, 0x2B3F6)}


def source(mod):
    """The module as one assembly file, however many files hold its routines."""
    names = mod.split(" + ")
    if len(names) == 1:
        return '\t.include "%s"\n' % (ROOT / "src" / names[0])
    blocks = []
    for name in names:
        text = (ROOT / "src" / name).read_text()
        for part in re.split(r"^(?=\t\.globl\t)", text, flags=re.M)[1:]:
            at = int(re.search(r"\|\s+([0-9A-F]{8})\s", part).group(1), 16)
            blocks.append((at, part))
    return "".join(part for _, part in sorted(blocks))


def main():
    image = gen_c.relocated()
    names = {n: a for a, n, _ in gen_c.load_functions()}
    names.update({n: a for a, n, _, _, _ in gen_c.load_globals()})

    bad = 0
    for mod, (lo, hi) in REGIONS.items():
        want = image[lo - gen_c.TEXT_BASE + gen_c.FILE_HDR:
                     hi - gen_c.TEXT_BASE + gen_c.FILE_HDR]
        with tempfile.TemporaryDirectory() as d:
            d = pathlib.Path(d)
            # ld aligns .text to four and pads with nop, so start from the
            # boundary below the module and drop the padding again afterwards
            pad = lo & 3
            (d / "w.s").write_text(
                "\t.text\n" + ("\t.byte\t%s\n" % ",".join(["0"] * pad) if pad else "")
                + source(mod))
            if subprocess.call([AS, "-m68000", "-o", str(d / "a.o"),
                                str(d / "w.s")]):
                print("  %s: assembler error" % mod)
                return 1
            und = [l.split()[-1] for l in subprocess.run(
                [NM, "-u", str(d / "a.o")], capture_output=True,
                text=True).stdout.splitlines() if l.strip()]
            defs = []
            for u in und:
                if u in names:
                    defs += ["--defsym", "%s=0x%x" % (u, names[u])]
                elif re.fullmatch(r"(?:\.L|p_|d_)([0-9A-F]{8})", u):
                    defs += ["--defsym", "%s=0x%s" % (u, u.split("_")[-1][-8:])]
                else:
                    defs += ["--defsym", "%s=0" % u]
            cmd = [LD, "-e", "0", "--section-start=.text=0x%x" % (lo - pad),
                   "--oformat=elf32-m68k", "-o", str(d / "a.elf"),
                   str(d / "a.o")] + defs
            if subprocess.call(cmd, stderr=subprocess.DEVNULL):
                print("  %s: link error" % mod)
                return 1
            subprocess.call([OC, "-O", "binary", "-j", ".text",
                             str(d / "a.elf"), str(d / "a.bin")])
            got = (d / "a.bin").read_bytes()[pad:]

        print("  %-10s %08X..%08X  %d bytes in the program, %d assembled"
              % (mod, lo, hi, len(want), len(got)))
        if len(got) != len(want):
            print("     LENGTHS DIFFER by %d" % (len(got) - len(want)))
            bad += 1
            continue
        diff = [i for i in range(len(want)) if want[i] != got[i]]
        runs = []
        for i in diff:
            if runs and i == runs[-1][1]:
                runs[-1][1] = i + 1
            else:
                runs.append([i, i + 1])
        print("     same length; %d byte%s differ, in %d place%s"
              % (len(diff), "" if len(diff) == 1 else "s",
                 len(runs), "" if len(runs) == 1 else "s"))
        # There is nothing left to tolerate here: every module assembles byte
        # for byte.  The ten sites that used to differ were opcode words where
        # the program reached its immediate through effective address 7/4 and
        # GNU as picked the dedicated ORI/CMPI/ADDI, and they now go through the
        # macros at the top of isr.s and digi.s.  A line below is a mistake --
        # and if it is a single word with the program's low six bits 111100
        # against a 0000-prefixed one of ours, it is a site that lost its macro.
        for a, b in runs:
            ow = int.from_bytes(want[a:a + 2], "big")
            gw = int.from_bytes(got[a:a + 2], "big")
            lost = (b - a == 2 and ow & 0x3F == 0x3C and gw & 0xF000 == 0)
            print("       %08X  program %s  assembled %s   %s"
                  % (lo + a, want[a:b].hex(" "), got[a:b].hex(" "),
                     "*** lost its immediate-operand macro" if lost
                     else "*** UNEXPECTED"))
            bad += 1
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
