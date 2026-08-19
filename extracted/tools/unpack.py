#!/usr/bin/env python3
"""Depack BARD.PRG by emulating its protection stub against the original disk.

  python3 tools/unpack.py [extracted_root] [out.prg]

Needs no flux image: the track-79 protection sectors are read from
extracted/protection_track/.  Requires the original disk's data, because the
decryption key is a CRC over it -- there is no flag to patch.
"""
import os, struct, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from m68k import Halt
from tos import TOS, TEXTB, BASEP
from disk import load_from_extracted

ROOT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(
    os.path.dirname(os.path.abspath(__file__)), '..')
OUT  = sys.argv[2] if len(sys.argv) > 2 else os.path.join(ROOT, 'disk_a', 'BARD_unpacked.PRG')

cpu = TOS(open(os.path.join(ROOT, 'disk_a', 'BARD.PRG'), 'rb').read())
cpu.secs   = load_from_extracted(ROOT, 'a')
cpu.secs_b = load_from_extracted(ROOT, 'b')

RELOC_LOOP = 0x3b6a2          # stub applies relocations here, then wipes the table
snap = {}
def tr(c, op):
    if c.pc_cur == RELOC_LOOP and 'tbl' not in snap:
        bb = c.rl(BASEP + 0x18)
        snap['tbl'] = bytes(c.mem[bb:bb + 0x20000])
    if c.pc_cur == TEXTB and c.icount > 1000:
        raise Halt('reached unpacked entry')
cpu.trace = tr
try:
    cpu.run(maxi=40_000_000)
except Halt as e:
    print(f"{e} after {cpu.icount} instructions")
for nm, args, pc in cpu.floprd:
    print(f"  stub called {nm} {args}")

tb, tl = cpu.rl(BASEP + 0x08), cpu.rl(BASEP + 0x0C)
dl, bl = cpu.rl(BASEP + 0x14), cpu.rl(BASEP + 0x1C)
raw = snap['tbl']
first = struct.unpack('>I', raw[:4])[0]
p, sites = 4, []
if first:
    a = tb + first
    sites.append(a)
    while True:
        b = raw[p]; p += 1
        if b == 0: break
        if b == 1: a += 254; continue
        a += b; sites.append(a)

img = bytearray(cpu.mem[tb:tb + tl + dl])
for a in sites:                      # undo the in-memory relocation
    o = a - tb
    struct.pack_into('>I', img, o, (struct.unpack('>I', img[o:o+4])[0] - tb) & 0xFFFFFFFF)

out = struct.pack('>HIIIIIIH', 0x601A, tl, dl, bl, 0, 0, 0, 0) + bytes(img) + raw[:p]
open(OUT, 'wb').write(out)
print(f"TEXT={tl:#x} DATA={dl:#x} BSS={bl:#x} relocs={len(sites)}")
print(f"wrote {OUT} ({len(out)} bytes)")

v = TOS(out)                          # verify: reload + relocate == depacked memory
assert bytes(v.mem[TEXTB:TEXTB + tl + dl]) == bytes(cpu.mem[tb:tb + tl + dl])
print(f"verified: reload+relocate reproduces depacked memory ({v.nrel} relocs)")
