#!/usr/bin/env python3
"""Fill a directory with everything the ST needs to build the program.

    python3 tools/stage_mwc.py <dir> [--dist <MWC 1.0.4 directory>]

Then run the staged MAKE.PRG under the emulator.  Through the hatari MCP that
is one call, and it is the whole build:

    run_program(path="<dir>/MAKE.PRG", wait=True, timeout_s=600)

run_program mounts the program's own directory as C: and autostarts it, so
MAKE comes up with everything beside it and no CMD.TXT is involved; wait=True
blocks until it terminates and hands back its console output, which is where
the compiler diagnostics are.  A full seventeen-module build and link runs
well inside ten minutes.  MAKE needs MSH.PRG present ("No shell" otherwise),
and it ends every run by printing "make: Don't know how to make all" -- that
line comes AFTER the recipe has run and is not a failure; see the MAKEFILE
comment below for why the goal is shaped the way it is.

DKRUN.PRG is the older route and this machine does not have one: only its
source, tools/compiler/dkrun.s, which nothing here builds.  CMD.TXT is still
written for it, since it costs a line -- DKRUN reads it, runs the single
command in it, and DELETES it, so it has to be rewritten before every boot.
Prefer MAKE.PRG anyway: DKRUN swallows the console, and reading what a tool
said then means going through MSH's redirection into ERR.TXT.

Everything is named to fit the ST twice over.  GEMDOS gives filenames eight
characters and three, so character.c cannot keep its name; and the command
tail in a basepage is 125 bytes, which a link naming seventeen objects and
four archives does not fit under any readable naming.  So the modules are
staged as 00.C..16.C in link order and the map is printed.  There is no cp in
this shell, so renaming has to happen here rather than there.

The link order is not arbitrary: CRTSG.O first, because it is the program's
own startup and the entry point is the front of the text, then the modules,
then the archives -- one of which, L.A, is built here rather than shipped:
see LIBMINE.
"""
import pathlib
import shutil
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DIST = pathlib.Path("/Users/sarnau/Hatari_C/Compiler/Mark Williams C/"
                    "Mark Williams C for the Atari ST, 1.0.4")

# THE PROGRAM'S OWN LINK ORDER, which gen_c.MODULES reads off the addresses:
# isr.s sits between huffman.c and font.c and digi.s between sound.c and
# library.s, not at the end where it is tempting to put the assembly.  Linked
# our way the text came out with 263 of 403 functions in the program's order
# and the rest shifted; a byte-identical image needs all 403.
#
# globals.c contributes no text, so it goes last and affects only the data
# segment -- where it is its own problem, since the program spreads its
# globals through the modules and we gather them into one.
#
# libarchive.s and start.s are absent on purpose: the archives supply those
# routines and CRTSG.O is start.s, byte for byte -- see gen_mwc.SKIP.  library.s
# is absent too, now: gen_libarchive.py's split of it is staged separately,
# below, and built into an archive rather than linked as one plain object --
# see LIBMINE.
MODULES = [
    "globals.c","character.c", "combat.c", "spells.c", "guild.c", "gem.c",
           "timer.c",
           "savefile.c",
           "screen.c", "picture.c", "mainloop.c", "huffman.c", "isr.s",
           "monsters.c", "font.c", "city.c", "cityview.c", "dungeon.c",
           "maze.c", "sound.c",
           "digi.s"
]

# The game's own library routines: just strcmp, once linea_init and its four
# siblings turned out to be LIBC's own too (see gen_libarchive.py).  Staged
# with its own name rather than numbered.
LIBMINE = ["strcmp.s"]

TOOLS = ["CC.TTP", "CC0.PRG", "CC1.PRG", "CC2.PRG", "CC3.PRG", "CPP.PRG",
         "AS.PRG", "LD.PRG", "NM.PRG", "SIZE.PRG", "AR.PRG", "MAKE.PRG",
         "MSH.PRG", "GEMFIX.PRG", "MACTIONS", "MMACROS", "PROFILE"]

# archive -> the short name it is staged under, because of the command tail.
# The extension goes too: LD sniffs an archive by its 5dff magic, not by its
# name, and links E V L C exactly as it links E.A V.A L.A C.A -- it even prints
# its ranlib warning against the bare name.  Proven on the whole game.
ARCHIVES = {"LIBC.A": "C", "LIBVDI.A": "V", "LIBAES.A": "E"}

# THE COMMAND TAIL IS 125 BYTES AND EVERY MODULE COSTS FIVE OF THEM.
#
# 00.O..17.O plus -o bt.prg plus E.A V.A L.A C.A came to exactly 125 with
# monsters.c in, so the next compilation unit did not fit at all.  Three
# measured savings, all of them verified by linking the real objects:
#
#   one-character object names   18 x 1   -18
#   E V L C instead of E.A V.A L.A C.A    -8
#   -o b.prg instead of -o bt.prg         -1
#
# which is 98 for eighteen modules and room for six more.  A fourth is in hand
# if it is ever wanted: LD with NO -o at all writes l.out, confirmed, and that
# is another nine bytes -- it costs a rename of the makefile target, which is
# why it is not spent yet.
#
# S is CRTSG.O and E, V, L and C are the archives, so the alphabet skips all
# five.  Thirty-one names, which is more modules than the program can have.
OBJ_ALPHABET = "0123456789ABDFGHIJKMNOPQRTUWXYZ"


def objname(i):
    """The one-character stem module i is staged under."""
    if i >= len(OBJ_ALPHABET):
        raise SystemExit("  %d modules is more than OBJ_ALPHABET names" % (i + 1))
    return OBJ_ALPHABET[i]

# THE ONE MEMBER OF LIBC.A 1.0.4 THAT IS NOT THE PROGRAM'S.
#
# The program's long-math block, 0002B2C0..0002B3D6, is six archive members
# pulled in this order, and every one of them is confirmed by size against
# LIBC.A 1.0.4's own member table:
#
#     lxdiv.o   68   lldiv 6 + lrdiv 62
#     lxmul.o   54   llmul 8 + lrmul 46
#     lxrem.o   54   llrem 6 + lrrem 48
#     vdiv.o    42   the unsigned divide core   <-- the program's is 36
#     vmul.o    30   the unsigned multiply core
#     vxmul.o   36   vlmul 8 + vrmul 28
#
# Five of the six are byte-identical to the program.  vdiv.o is not: 1.0.4's
# is 42 bytes and the program's is 36, and that six-byte difference is the
# whole of the text overrun -- everything linked after it sits six bytes high,
# which is why verify_prg.py used to report _umul_core, vlmul and vrmul as
# differing when their bytes are in fact exact.
#
# The program's 36 bytes are not an invention.  They appear verbatim in the
# shipped LIBC.A of 2.1.7, 3.0.0, 3.0.5, 3.0.6 and 3.0.9 -- there folded into
# one large lxdiv member rather than kept in a vdiv.o of its own.  So the
# library the game was linked against is 1.0.4 in vmul.o and a later revision
# in vdiv.o: a version between the two that is not in our set, and cannot be
# had by swapping either archive wholesale (2.1.7's multiply is NOT the
# program's, and its members are grouped differently besides).  Replacing the
# one member is the smallest change that reproduces it.
#
# Both routines are the same restoring unsigned divide, entered with the
# divisor in d2, the dividend in d1 and the return address in a0; the later
# one drops a bra and an ori.b #$10,ccr by testing before the shift instead
# of fixing the carry after it.
VDIV_1_0_4 = bytes.fromhex(          # LIBC.A 1.0.4, member vdiv.o
    "70 ff 4a 82 66 06 70 00 4e d0"  # moveq #-1,d0 / tst.l d2 / zero divisor
    "e2 88 e3 8a 64 fa e2 92"        # the loop, six bytes longer
    "b2 82 65 08 92 82 e3 88 64 f4"
    "60 08 00 3c 00 10 e3 90 64 ea"
    "46 80 4e d0")                   # not.l d0 / jmp (a0)
VDIV_PROGRAM = bytes.fromhex(        # BARD.PRG 0002B370, and LIBC.A 2.1.7+
    "70 ff 4a 82 66 06 70 00 4e d0"  # the same prologue
    "e2 88 b2 82 63 06 e3 8a 64 f6"
    "e2 92 92 82 64 02 d2 82 e3 90 64 f4"
    "46 80 4e d0")                   # the same epilogue
assert len(VDIV_1_0_4) == 42 and len(VDIV_PROGRAM) == 36


def _me(b, o):
    """A Mark Williams long: two words, HIGH first, each word little-endian."""
    return ((b[o + 1] << 8 | b[o]) << 16) | (b[o + 3] << 8 | b[o + 2])


def _me_put(v):
    return bytes([(v >> 16) & 0xff, (v >> 24) & 0xff, v & 0xff, (v >> 8) & 0xff])


def ar_members(d):
    """Walk a Mark Williams archive: magic 5dff, then 28-byte member headers.

    name[14], date[4], six bytes of uid/gid/mode, size[4] at +24 -- and no
    padding between members, odd sizes included.  Yields (name, offset, size)
    where offset is the header's, and covers 1.0.4's LIBC.A exactly: 176
    members ending on the last byte of the file.
    """
    assert d[:2] == b"\x5d\xff", "not a Mark Williams archive"
    o, out = 2, []
    while o + 28 <= len(d):
        name = d[o:o + 14].split(b"\0")[0].decode("latin1")
        size = _me(d, o + 24)
        if not name or size <= 0 or o + 28 + size > len(d):
            break
        out.append((name, o, size))
        o += 28 + size
    return out


def patch_vdiv(d):
    """Give LIBC.A the program's 36-byte vdiv.o in place of 1.0.4's 42-byte one.

    The member is rewritten where it stands, so the link order and every other
    member's bytes are untouched.  ranlib.sym is deliberately NOT adjusted: its
    offsets are already wrong in the shipped archive (it puts vdiv at 59567
    where the member actually starts at 64757), which is why LD prints
    "outdated ranlib" and scans the members linearly instead.
    """
    for name, off, size in ar_members(d):
        if name != "vdiv.o":
            continue
        ob = off + 28
        hs = d[ob + 6] | d[ob + 7] << 8
        segs = [_me(d, ob + 8 + 4 * k) for k in range(9)]
        assert (d[ob], d[ob + 1]) == (0x07, 0x01), "vdiv.o is not an x.out"
        assert hs == 48 and segs == [42, 0, 0, 0, 0, 0, 0, 22, 0], (hs, segs)
        assert d[ob + hs:ob + hs + 42] == VDIV_1_0_4, "vdiv.o is not 1.0.4's"
        sym = d[ob + hs + 42:ob + hs + 42 + 22]
        assert sym[:5] == b"vdiv\0", sym
        obj = (d[ob:ob + 8] + _me_put(len(VDIV_PROGRAM)) + d[ob + 12:ob + hs]
               + VDIV_PROGRAM + sym)
        member = d[off:off + 24] + _me_put(len(obj)) + obj
        assert len(member) == 28 + 48 + 36 + 22 == size + 28 - 6
        out = d[:off] + member + d[off + 28 + size:]
        assert len(ar_members(out)) == len(ar_members(d))
        return out
    raise SystemExit("  LIBC.A has no vdiv.o member to patch")


def find(dist, name):
    for d in sorted(dist.glob("disk*")) or [dist]:
        if (d / name).exists():
            return d / name
    raise SystemExit("  %s is not in %s" % (name, dist))


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    out = pathlib.Path(argv[1])
    dist = pathlib.Path(argv[argv.index("--dist") + 1]) if "--dist" in argv else DIST
    out.mkdir(parents=True, exist_ok=True)
    # cpp writes its intermediate to \tmp and gives up if the directory is
    # not there: "In cpp: Fatal error: \tmp\cc27996a: cannot create".
    (out / "TMP").mkdir(exist_ok=True)

    for name in TOOLS:
        shutil.copy(find(dist, name), out / name)
    shutil.copy(find(dist, "CRTSG.O"), out / "S.O")
    for src, short in ARCHIVES.items():
        data = find(dist, src).read_bytes()
        if src == "LIBC.A":
            data = patch_vdiv(data)
            print("  %-14s -> %s (vdiv.o 42 -> 36 bytes, see patch_vdiv)"
                  % (src, short))
        (out / short).write_bytes(data)

    shutil.copy(ROOT / "knr" / "bt.h", out / "BT.H")
    objs = []
    for i, mod in enumerate(MODULES):
        src = (ROOT / "knr" / mod) if mod.endswith(".c") else (ROOT / "mwc" / mod)
        dst = out / ("%s.%s" % (objname(i), mod[-1].upper()))
        shutil.copy(src, dst)
        objs.append("%s.o" % objname(i))
        print("  %-14s -> %s" % (mod, dst.name))

    libmine_objs = []
    for mod in LIBMINE:
        src = ROOT / "mwc" / "libmine" / mod
        dst = out / ("%s.S" % mod[:-2].upper())
        shutil.copy(src, dst)
        libmine_objs.append("%s.o" % mod[:-2].upper())
        print("  %-14s -> %s" % ("libmine/" + mod, dst.name))

    # Archive order: LIBAES's block first, then LIBVDI's, then LIBC's -- which
    # is the order the routines land in in the program.  L GOES BEFORE C, not
    # after.  LIBC has a strcmp of its own (56 bytes, framed) and the program
    # has the game's 24-byte leaf; an archive member is pulled by the FIRST
    # archive that can satisfy the symbol, so with C first the game's own
    # strcmp is never reached and the image is 32 bytes long.  L before C puts
    # strcmp at 0002B218 with exit at 0002B230 exactly as shipped, and it is
    # where the program's own layout says it belongs: between LIBVDI's last
    # routine and LIBC's first.
    # -r -d, so the l.out carries a relocation table and xout2prg.py can turn
    # it into a PRG that verify_prg.py will read.  A plain link emits none and
    # verify_prg refuses the image; -r alone emits them but leaves commons
    # unallocated, which collapses bss.  The two flags cost six of the eleven
    # bytes the command tail had spare -- see xout2prg.py's own header.
    tail = ("-r -d -o b.prg S.O %s E V L C"
            % " ".join(o.upper() for o in objs))
    if len(tail) > 125:
        raise SystemExit("  the link command is %d bytes; the tail holds 125" % len(tail))

    # Lowercase throughout: MAKE matches suffixes case sensitively, and a
    # target spelled BT.PRG matches no rule and builds nothing, silently.
    # L is OURS, built from the libmine objects rather than copied
    # from the distribution -- see LIBMINE and gen_libarchive.py.  It is
    # built as a step of bt.prg's OWN recipe, not a separate rule bt.prg
    # depends on: given "l.a" as a named prerequisite with its own rule, this
    # MAKE builds L fine (its own recipe runs, AR.PRG succeeds) and then
    # answers "Don't know how to make all" -- it cannot chase a transitive,
    # separately-ruled dependency back up to the goal it started from.  One
    # level of $(OBJS)/$(LIBMINE), both resolved by MACTIONS' plain .c.o and
    # .s.o suffix rules, is what it can actually do.
    (out / "MAKEFILE").write_text(
        "CC = C:\\CC.TTP\nAS = C:\\AS.PRG\nCFLAGS =\nASFLAGS = -g\n\n"
        "OBJS = %s\nLIBMINE = %s\n\n"
        "all:\tb.prg\n\n"
        "b.prg:\t$(OBJS) $(LIBMINE)\n"
        "\tC:\\AR.PRG r L $(LIBMINE) > ar.txt\n"
        "\tC:\\LD.PRG %s > link.txt\n"
        "\t-C:\\NM.PRG -u b.prg > und.txt\n"
        "\t-C:\\SIZE.PRG b.prg > size.txt\n"
        "\t-C:\\NM.PRG b.prg > nm.txt\n"
        % (" ".join(objs), " ".join(libmine_objs), tail))
    # Only DKRUN reads this, and DKRUN is not built on this machine -- see the
    # module docstring.  It is written anyway so a DKRUN boot would work, and
    # because DKRUN deletes it, a second boot needs it written again.
    (out / "CMD.TXT").write_bytes(b"C:\\MAKE.PRG|\r\n")
    print("\n  staged %d modules and %d library members in %s"
          % (len(MODULES), len(LIBMINE), out))
    print("  link tail is %d bytes of the 125 the basepage holds" % len(tail))
    print("  build it with the hatari MCP, which mounts the directory itself:")
    print("    run_program(path=\"%s/MAKE.PRG\", wait=True, timeout_s=600)" % out)
    print("  then read link.txt, und.txt, size.txt and nm.txt here, and check")
    print("  the image with")
    print("    python3 tools/xout2prg.py %s/b.prg -o %s/bt.gemdos" % (out, out))
    print("    python3 tools/verify_prg.py %s/bt.gemdos" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
