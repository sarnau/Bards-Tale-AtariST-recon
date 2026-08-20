#!/usr/bin/env python3
"""Print the --defsym flags the link needs.

The reconstruction covers the program's code, not its data: the string tables,
the jump tables, the monster and item tables and everything else in the 34,346
bytes of initialised data are still only in the binary.  Nor is the toolchain's
library recreated.  So the link is given every global and every library routine
at the address the original has it, which is enough to resolve the code and
prove it is complete and consistent -- not enough to produce a program that
would run.
"""
import sys, pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_c

syms = {}
for addr, name, _ in gen_c.load_functions():
    if addr >= gen_c.LIB_START:
        syms[name] = addr
for addr, name, _, _, _ in gen_c.load_globals():
    syms.setdefault(gen_c.RENAME[addr][1] if addr in gen_c.RENAME else name, addr)

print(" ".join("--defsym %s=0x%x" % (n, a) for n, a in sorted(syms.items())))
