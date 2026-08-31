#!/bin/sh
# Find the compiler that built the game, and build Alcyon to run on the host.
#
# The answer is Mark Williams C, and Alcyon C is not it.  Everything below
# about Alcyon is what it took to rule it out; --dk is what did the finding,
# and it drives any of these compilers, not just the kit's.  See the end.
#
#   build.sh <path to an alcyon source tree> [<outdir>]
#
# The tree wanted is the one with as/ cgen/ cpp/ link68/ parser/ beside a
# GNUmakefile -- the Alcyon compiler's own sources, not the .ttp binaries.
# What comes out is cp68, c068, c168, as68 and link68 as host programs, which
# is the compiler this game was built with rather than an approximation of it.
#
# Three things stop it building with Apple clang, and all three are the tree's
# include/ shadowing the system headers rather than anything in the compiler:
#
#   * include/sys/types.h types off_t as long, and the system headers then
#     refuse to redefine it as long long
#   * include/stdio.h and friends collide the same way for uid_t and uint64_t
#   * the host tools do not want those headers at all -- they want the tree's
#     own cout.h, sendc68.h, portab.h and so on, which live in the same place
#
# Which tree to point it at is the open question.  Two build with this script,
# the one under Hatari_C/Compiler and the one beside the MIDI Maze sources, and
# both are the same generation: both answer unsigned char with "unsigned char
# unimplemented, signed char assumed", both reach a global through an indexed
# 0(R8,R9.l), and both give update_cast_class_label a -12 frame.  The program
# zero-extends its chars with clr.w/move.b, reaches globals with adda.l, and
# frames that function at -8.  So neither is the compiler that built it.
#
# The four trees under "Alcyon cpm68k1" are CP/M-68K releases, not compiler
# releases: v101 says CP/M-68K Version 1.1, v102 and v102a say Version 1.2
# Alpha 8/21/83.  The compiler inside them calls itself something else again,
# and this is the part worth being careful about -- v102a, both trees that
# build here, and the Atari Developer Kit's own C068.PRG and C168.PRG all say
# CLEAR68K V02.00, Copyright(c) 1984, Digital Research.  The version string is
# the same everywhere and identifies nothing.
#
# What does differ is the code, and there is a version ladder underneath.  The
# compiler's own sources are annotated [vlh] 3.4, 4.0, 4.1, 4.2, 4.3 as they
# were revised: v102a/al40/dri/c168 stops at 4.0, v102a's c168 and orgc168 run
# to 4.3, and the two trees that build here sit between.
#
# The pristine DRI sources cannot be built with clang, and the reason is worth
# knowing before anyone tries: they are pre-ANSI in a way no flag restores.
# canon.c reaches tp->t_right->t_value where t_right is a struct tnode * and
# t_value belongs to struct conode, which was legal when every struct member
# lived in one namespace.  The two trees that do build were modernised for
# exactly this, which is also why their codegen has moved.
#
# th-otto's orig/ tree is the one that reproduces the kit's binaries, and its
# cskels.c -- the tables that decide which instructions come out -- differs
# from the modernised tree only in static char const against char.  So the
# modernised build really does generate the same code, and a wrong rebuild was
# never what the markers were showing.
#
# Which leaves the kit's own C068.PRG and C168.PRG, run under Hatari by
# dkrun.s beside this script.  They answer the markers outright:
#
#   * the frame is -(4 + locals): no locals -4, one long -8, two longs -12,
#     two longs and a word -14.  update_cast_class_label frames at -8, so the
#     original holds one pointer there, not the two the recreation uses.
#   * a global is reached either way.  Indexing a char array gives the indexed
#     0(R8,R9.l); assigning the address to a local gives add.l #_c,R8, which
#     is the program's adda.l.  Context picks between them, so this marker was
#     never a difference at all.
#   * every char read is move.b then ext.w.  Not once clr.w.  This compiler
#     cannot zero-extend a char: it answers unsigned char with "unimplemented,
#     signed char assumed".  The program zero-extends, so whatever built it
#     supported unsigned char, and that rules out Alcyon C rather than any
#     particular build of it.
#
# So a directory is made holding only the project's headers, and hostcompat.h
# supplies the handful of things a 1985 Linux-ish build assumes: sighandler_t,
# __intptr_t, lmalloc, and the _va_alist pair the old varargs spelling needs.
# getmode is renamed after the system headers are in, because BSD has one too.
set -e
# --dk stages a work directory for the emulated kit instead of building here.
if [ "$1" = "--dk" ]; then
	W=${2:?usage: build.sh --dk <workdir> [developer kit COMPILER dir]}
	DK=${3:-$HOME/Hatari_C/Compiler/ATARI_DK/DISK_1/COMPILER}
	mkdir -p "$W"
	cp "$DK"/*.PRG "$DK"/*.TTP "$DK"/*.H "$DK"/AS68INIT "$DK"/AS68SYMB.DAT "$W"/
	T=$(mktemp -d)
	m68k-elf-as -m68000 --register-prefix-optional -o "$T/d.o" "$(dirname "$0")/dkrun.s"
	m68k-elf-ld -Ttext=0 -o "$T/d.elf" "$T/d.o" 2>/dev/null
	m68k-elf-objcopy -O binary "$T/d.elf" "$T/d.bin"
	python3 -c 'import struct,sys
b = open(sys.argv[1], "rb").read()
open(sys.argv[2], "wb").write(
	struct.pack(">HlllllLH", 0x601a, len(b), 0, 0, 0, 0, 0, 0) + b + struct.pack(">L", 0))' \
		"$T/d.bin" "$W/DKRUN.PRG"
	rm -rf "$T"
	printf 'C:\\CP68.PRG| u.c u.i\r\nC:\\C068.PRG| u.i u.1 u.2 u.3 -f\r\nC:\\C168.PRG| u.1 u.2 u.s\r\n' > "$W/CMD.TXT"
	# cc stops at "type return to continue" when it dislikes something, and
	# nobody is at the keyboard; handle 0 reads newlines out of this instead.
	awk 'BEGIN { while (i++ < 400) printf "\r\n" }' > "$W/KEYS.TXT"
	echo "put the source in $W/U.C, edit $W/CMD.TXT if the compiler is not"
	echo "the kit's, then autostart $W/DKRUN.PRG in Hatari; the assembly"
	echo "lands beside it and the return codes in $W/LOG.TXT"
	exit 0
fi
SRC=${1:?usage: build.sh <alcyon source tree> [outdir]}
OUT=${2:-$SRC}
HOSTINC=$OUT/hostinc
SYS="assert.h ctype.h errno.h fcntl.h float.h limits.h locale.h math.h setjmp.h signal.h stdarg.h stddef.h stdio.h stdlib.h string.h time.h unistd.h types.h stdint.h inttypes.h memory.h malloc.h varargs.h sgtty.h"
# the tree types off_t as long; the system headers will not have it
if grep -q '^typedef long off_t;' "$SRC/include/sys/types.h" 2>/dev/null; then
	sed -i.bak 's|^typedef long off_t;|#ifdef __ALCYON__\
typedef long off_t;\
#endif|' "$SRC/include/sys/types.h"
fi
mkdir -p "$HOSTINC"
for f in "$SRC"/include/*.h; do
	b=$(basename "$f")
	case " $SYS " in *" $b "*) ;; *) cp "$f" "$HOSTINC/" ;; esac
done
cp "$(dirname "$0")/hostcompat.h" "$HOSTINC/"
FLAGS="-I../common -I../hostinc -include hostcompat.h"
# the preprocessor is cpp/ in some trees and cp68/ in others
for d in cpp cp68 parser cgen as; do
	test -d "$SRC/$d" || continue
	make -C "$SRC/$d" INC=../hostinc CPPFLAGS="$FLAGS" >/dev/null
done
test -d "$SRC/link68" && make -C "$SRC/link68" CPPFLAGS="$FLAGS -DGEMDOS" >/dev/null
find "$SRC" -maxdepth 2 -type f -perm -u+x \
     \( -name cp68 -o -name c068 -o -name c168 -o -name as68 -o -name link68 \) -print

# ---------------------------------------------------------------------------
# What --dk found
#
# Mark Williams C 2.1.7 compiles update_cast_class_label to 33 of the
# program's 35 instructions, in order, opcode for opcode.  Every idiom the
# markers were about is there and is MWC's, not Alcyon's:
#
#   * clr d0 / move.b (a1),d0 to widen a char, where Alcyon can only ext.w
#   * adda.l $global,a1 to reach a global, where Alcyon indexes
#   * link a6,$-8 for the two pointers Alcyon frames at -12
#   * swap / clr / swap to widen the class field, which is unsigned short --
#     three instructions in that order are not a coincidence
#   * addq.l $1,-8(a6) between the two stores, so the source reads
#     pRow[0x22] = *pName++;
#
# The two the program has spare are both the same thing: it loads through D0
# and stores, move.l (A0),D0 / move.l D0,(-4,A6), where 2.1.7 folds that into
# one memory-to-memory move.  An older codegen would not have folded it, and
# the game predates this release, so the version is a little earlier than the
# one here.  Nothing else differs but the registers picked.
#
# Staging it: cc wants \tmp on the drive, and its passes in \lib.
#
#	MW="$HOME/Hatari_C/Compiler/Mark Williams C/mw"
#	build.sh --dk work
#	mkdir work/TMP work/LIB work/INCLUDE
#	cp "$MW"/lib/* work/LIB/; cp -R "$MW"/include/* work/INCLUDE/
#	cp "$MW"/bin/cc.ttp work/CC.TTP
#	echo 'C:\CC.TTP| -S u.c' > work/CMD.TXT
#
# Start Hatari with hatari.cfg beside this script.  It is the same machine with
# everything that costs time and buys nothing turned off -- 32 MHz, Timer-D
# patched, sound off, no floppy drives, frames skipped -- and it takes the
# fifteen modules of knr/ from something close to half an hour down to 77
# seconds, with the same output.
#
# A config rather than switches because switches do not survive: anything set
# by hand goes back to default on the next reset, and the tooling resets often.
#
# A run needs a keypress per file, and there is no way round it.  Redirecting
# the compiler's stdout is the only way to keep its diagnostics, and cc answers
# that by stopping at "type return to continue" after every one -- fifteen of
# them in a build, minutes apart.
#
# -Q, the quiet option, is worse rather than better: it suppresses the message
# and not the read, so the compiler waits in silence and the run looks hung.
# Tried, measured, and not recommended.  Send a return between files.
#
# Which version: 2.1.7, the 1987 release, and it is the oldest to be had here.
# The four 1987 disks are that same CPS68217; the v3.0 update is 3.0.6 and the
# MWC tree is 3.0.9, both later.  Every difference found so far has the program
# as the simpler codegen of the two, so what would settle the last of them is
# something older than 2.1.7, and nothing older has turned up.
#
# Confirmed on a second function, huffman_read_byte at 000200bc, which is a
# better test because it uses register variables.  Same 21-instruction shape,
# and three more things the program tells us about its own source:
#
#   * movem.l saves D6 and D7, and MWC hands d7 to the first register variable
#     declared and d6 to the second.  The program holds acc in D7 and n in D6,
#     so acc was declared first.
#   * n increments with a bare addq.b $1,d6.  Write n = n + 1 and MWC widens to
#     int and narrows back, four instructions; write n++ and it does not.
#   * bit is not a variable at all.  The program calls, parks the result in D1
#     and only then shifts acc, which is what strict left-to-right evaluation
#     of acc = huffman_read_bit() | acc << 1 gives.
#
# That last one is the same story as the folded move: 2.1.7 reorders to do the
# shift before the call, and pays for it by having to save D3.  The program's
# compiler evaluates in source order and needs no such save.  Twice now the
# program is the simpler codegen, which fits a release older than this one.
#
# And then show_title at 00025038 compiled to all 36 of its instructions, in
# order, same registers, same immediates, nothing left over on either side.
# A whole function, exact.  That one needed no adjusting at all: the recreated
# source translated to K&R and compiled as it stood.
#
# Which is the point of all this.  The 345 recreated C functions have never
# had a byte-level check, only the 59 assembly ones do; this is the compiler
# that gives them one.  What it needs from gen_c.py is K&R output -- old-style
# parameter declarations, no prototypes, and the register variables declared
# in the order the program allocates them.
#
# The Mark Williams sources at nesssoftware.com/home/mwc do not help, and it
# is worth writing down why so nobody fetches 156MB twice.  That archive is
# the COHERENT source box -- Mark Williams' own Unix -- and its cc tree
# carries exactly one machine directory, i8086.  There is no 68000 code
# generator in it.  The dates are wrong too: the compiler sources are 1990
# and 1991, years after this game, when what we want is older than 2.1.7.
#
# What it does hold, if it is ever useful: the m68000 back end of their
# assembler (bin/as/mch/m68000.tar.Z -- machine.c, asmout.c, pst.c, asmch.h)
# and m68000 libc and crt sources.  The compiler is not among them.
#
# So the ST binaries under Hatari stay the tool.  2.1.7 is close enough that
# it reproduced show_title exactly; where it differs it is the more optimised
# of the two, and those differences are documented above.
