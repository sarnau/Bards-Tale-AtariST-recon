#!/usr/bin/env python3
"""Locating the game's own tables inside BARD_unpacked.PRG.

The tile layouts are not stored in the resource files -- they are computed at load
time from rectangle tables compiled into the program, so extracting the artwork
means reading those tables out of the binary.

Addresses are Ghidra's, with the program based at 0x10000.  A file offset is
address - 0x10000 + 28, the 28 being the GEMDOS PRG header.
"""
import struct, pathlib

BASE, HDR = 0x10000, 28
PRG = pathlib.Path(__file__).resolve().parents[1] / "disk_a/BARD_unpacked.PRG"
_data = PRG.read_bytes()


def read(addr, n):
    o = addr - BASE + HDR
    return _data[o:o + n]


def rects(addr, count):
    """VDI_RECT[] -- four shorts, x1 y1 x2 y2."""
    return [struct.unpack(">4h", read(addr + i * 8, 8)) for i in range(count)]


def shorts(addr, count):
    return list(struct.unpack(">%dh" % count, read(addr, count * 2)))


def bytes_at(addr, count):
    return read(addr, count)


# tables used by the extractors
G_CITY_TILE_SRC = 0x318A0     # VDI_RECT[52], four per tile, the 4th is the size
G_CITY_THRU_SRC = 0x31718     # VDI_RECT[36]
G_SIDE_WALL_SRC = 0x31E40     # VDI_RECT[11]
G_SIDE_WALL_DX  = 0x31E98     # short[11]
G_AHEAD_WALL_SRC = 0x31F26    # VDI_RECT[10]
G_AHEAD_WALL_DX  = 0x31F76    # short[10]
G_FEATURE_SRC   = 0x31D78     # VDI_RECT[6]
G_FEATURE_DX    = 0x31DA8     # short[6]
G_CITY_AHEAD_SRC = 0x31A88    # VDI_RECT[36]
G_SCORE_PTRS    = 0x213FE     # void *[48], unrelocated in the file
G_INSTRUMENTS   = 0x3A2B0     # INSTRUMENT[4] in BSS, loaded from INSTRUMS
G_NOTE_PERIODS  = None        # resolved by name below


def score_pointers():
    """The 48 tune scores: tune * 8 + variant * 4 + part."""
    raw = read(G_SCORE_PTRS, 48 * 4)
    return [struct.unpack_from(">I", raw, i * 4)[0] + 0x10000 for i in range(48)]


def score_bytes(addr, limit=4000):
    """One score, up to and including its 01 (loop) or 02 (end) terminator."""
    out = bytearray()
    for i in range(limit):
        b = read(addr + i, 1)[0]
        out.append(b)
        if b in (1, 2):
            break
    return bytes(out)
