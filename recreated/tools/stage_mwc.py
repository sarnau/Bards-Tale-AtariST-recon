#!/usr/bin/env python3
"""Fill a directory with everything the ST needs to build the program.

    python3 tools/stage_mwc.py <dir> [--dist <MWC 1.0.4 directory>]

Then mount that directory as C: and run DKRUN.PRG, which reads CMD.TXT and
runs the one command in it.  MAKE.PRG does the rest, and unlike DKRUN it can
run several commands in a boot -- and goes through MSH, so it can redirect,
which is the only way to read what a tool says: DKRUN swallows the console.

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
MODULES = ["character.c", "combat.c", "guild.c", "gem.c", "savefile.c",
           "screen.c", "picture.c", "mainloop.c", "huffman.c", "isr.s",
           "font.c", "city.c", "cityview.c", "dungeon.c", "sound.c",
           "digi.s", "globals.c"]

# The game's own 19 library routines, as the five members gen_libarchive.py
# split them into (see that file for why five and not one, or nineteen).
# Staged with their own names rather than numbered -- there are only five,
# and all of them fit 8.3 without truncating.
LIBMINE = ["strcmp.s", "cleanup.s", "linea.s", "longmath.s", "mfdb.s"]

TOOLS = ["CC.TTP", "CC0.PRG", "CC1.PRG", "CC2.PRG", "CC3.PRG", "CPP.PRG",
         "AS.PRG", "LD.PRG", "NM.PRG", "SIZE.PRG", "AR.PRG", "MAKE.PRG",
         "MSH.PRG", "GEMFIX.PRG", "MACTIONS", "MMACROS", "PROFILE"]

# archive -> the short name it is staged under, because of the command tail
ARCHIVES = {"LIBC.A": "C.A", "LIBVDI.A": "V.A", "LIBAES.A": "E.A"}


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
        shutil.copy(find(dist, src), out / short)

    shutil.copy(ROOT / "knr" / "bt.h", out / "BT.H")
    objs = []
    for i, mod in enumerate(MODULES):
        src = (ROOT / "knr" / mod) if mod.endswith(".c") else (ROOT / "mwc" / mod)
        dst = out / ("%02d.%s" % (i, mod[-1].upper()))
        shutil.copy(src, dst)
        objs.append("%02d.o" % i)
        print("  %-14s -> %s" % (mod, dst.name))

    libmine_objs = []
    for mod in LIBMINE:
        src = ROOT / "mwc" / "libmine" / mod
        dst = out / ("%s.S" % mod[:-2].upper())
        shutil.copy(src, dst)
        libmine_objs.append("%s.o" % mod[:-2].upper())
        print("  %-14s -> %s" % ("libmine/" + mod, dst.name))

    # Archive order: sorting every routine in this address range by where it
    # actually landed (gen_c.FROM_ARCHIVE for the 23 archive ones, the 19
    # ours) shows LIBAES's block first, then LIBVDI's, THEN a run where
    # strcmp/exit/_cleanup/_exit/gemdos/bios/xbios/linea/the long-math/
    # crystal/the two MFDB setters interleave -- which only happens if a
    # linker revisits an earlier archive once a later one asks for something
    # from it (crystal, LIBC's, is pulled dead last, after everything LIBAES
    # needed).  E.A V.A first, C.A and L.A interleaved after, matches that.
    tail = "-o bt.prg S.O %s E.A V.A C.A L.A" % " ".join(o.upper() for o in objs)
    if len(tail) > 125:
        raise SystemExit("  the link command is %d bytes; the tail holds 125" % len(tail))

    # Lowercase throughout: MAKE matches suffixes case sensitively, and a
    # target spelled BT.PRG matches no rule and builds nothing, silently.
    # L.A is OURS, built from the five libmine objects rather than copied
    # from the distribution -- see LIBMINE and gen_libarchive.py.  It is
    # built as a step of bt.prg's OWN recipe, not a separate rule bt.prg
    # depends on: given "l.a" as a named prerequisite with its own rule, this
    # MAKE builds l.a fine (its own recipe runs, AR.PRG succeeds) and then
    # answers "Don't know how to make all" -- it cannot chase a transitive,
    # separately-ruled dependency back up to the goal it started from.  One
    # level of $(OBJS)/$(LIBMINE), both resolved by MACTIONS' plain .c.o and
    # .s.o suffix rules, is what it can actually do.
    (out / "MAKEFILE").write_text(
        "CC = C:\\CC.TTP\nAS = C:\\AS.PRG\nCFLAGS =\nASFLAGS = -g\n\n"
        "OBJS = %s\nLIBMINE = %s\n\n"
        "all:\tbt.prg\n\n"
        "bt.prg:\t$(OBJS) $(LIBMINE)\n"
        "\tC:\\AR.PRG r l.a $(LIBMINE) > ar.txt\n"
        "\tC:\\LD.PRG %s > link.txt\n"
        "\t-C:\\NM.PRG -u bt.prg > und.txt\n"
        "\t-C:\\SIZE.PRG bt.prg > size.txt\n"
        "\t-C:\\NM.PRG bt.prg > nm.txt\n"
        % (" ".join(objs), " ".join(libmine_objs), tail))
    (out / "CMD.TXT").write_bytes(b"C:\\MAKE.PRG|\r\n")
    print("\n  staged %d modules and %d library members in %s"
          % (len(MODULES), len(LIBMINE), out))
    print("  link tail is %d bytes of the 125 the basepage holds" % len(tail))
    print("  mount it as C: and run DKRUN.PRG, then read link.txt, und.txt,")
    print("  size.txt and nm.txt -- and ERR.TXT, which is where DKRUN puts")
    print("  everything the tools wrote to stderr")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
