#!/bin/sh
# Build the Alcyon C toolchain to run on the host.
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
	echo "put the source in $W/U.C, then autostart $W/DKRUN.PRG in Hatari;"
	echo "the assembly lands in $W/U.S and the return codes in $W/LOG.TXT"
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
