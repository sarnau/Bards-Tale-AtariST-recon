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
# So a directory is made holding only the project's headers, and hostcompat.h
# supplies the handful of things a 1985 Linux-ish build assumes: sighandler_t,
# __intptr_t, lmalloc, and the _va_alist pair the old varargs spelling needs.
# getmode is renamed after the system headers are in, because BSD has one too.
set -e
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
for d in cpp parser cgen as; do
	make -C "$SRC/$d" INC=../hostinc CPPFLAGS="$FLAGS" >/dev/null
done
make -C "$SRC/link68" CPPFLAGS="$FLAGS -DGEMDOS" >/dev/null
ls -l "$SRC"/cpp/cp68 "$SRC"/parser/c068 "$SRC"/cgen/c168 "$SRC"/as/as68 "$SRC"/link68/link68
