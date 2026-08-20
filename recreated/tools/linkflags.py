#!/usr/bin/env python3
"""Print the --defsym flags the link needs.

Only fixed places: the 68000 vector table at the bottom of memory, the ST's
system variables, and the hardware registers of the MFP and the sound chip.
Those are addresses, not objects, and no linker can place them.

Everything else -- code, data, bss -- is built from source here.
"""
import sys, pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_c

# Only the places: the 68000 vector table, the ST's system variables and its
# hardware registers.  Everything the program itself defines -- code, data and
# bss alike -- is now built here and needs no help.
syms = {}
for addr, name, _, _, _ in gen_c.load_globals():
    if addr < gen_c.TEXT_BASE or addr >= 0x400000:
        syms[name] = addr

print(" ".join("--defsym %s=0x%x" % (n, a) for n, a in sorted(syms.items())))
