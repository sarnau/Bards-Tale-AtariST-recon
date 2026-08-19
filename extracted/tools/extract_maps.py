#!/usr/bin/env python3
"""Render the maps as images: Skara Brae from CITY.PAT and the sixteen maze
levels from LEVS.

CITY.PAT decompresses to two 30x30 planes.  g_city_map holds
(BT_BUILDING << 3) | flags, so a non-zero top five bits is a building and zero is
open street; g_city_map2 holds the street name index that city_cmd_where_am_i
reads through g_apszStreet_names.

LEVS is an archive of sixteen longword offsets, then one compressed 2048-byte
block per level:

    +0x000  22x22 walls, two bits per direction
            (north 0, south 2, east 4, west 6; 0 none, 1 solid, 2 door, 3 secret)
    +0x200  22x22 square contents -- what spidergod_statue_special dispatches on
    +0x410  the dungeon level number
    +0x416  the level picture's name, high bit set, backslash terminated

Colours are listed in ../assets/README.md.

Usage:  extract_maps.py [outdir]
"""
import sys, struct, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bt_huffman as H, bt_image as I

ROOT = pathlib.Path(__file__).resolve().parents[1]

BG, FLOOR, SOLID, DOOR, SECRET, GRID = 0, 1, 2, 3, 4, 5
SPECIAL, STAIRS, TRAP, STREET = 6, 7, 8, 9

PALETTE = [(18, 18, 24),        # 0 background
           (46, 46, 58),        # 1 floor
           (225, 225, 235),     # 2 solid wall
           (90, 200, 110),      # 3 door
           (235, 200, 70),      # 4 secret door
           (32, 32, 42),        # 5 grid
           (225, 90, 90),       # 6 special square
           (110, 170, 240),     # 7 stairs
           (200, 120, 220),     # 8 trap
           (70, 70, 88)]        # 9 street


def maze_png(path, walls, cells, cell=16):
    n = 22
    w = h = n * cell + 1
    buf = I.blank(w, h, BG)

    for r in range(n):
        for c in range(n):
            x0, y0 = c * cell, r * cell
            I.fill(buf, w, x0 + 1, y0 + 1, x0 + cell - 1, y0 + cell - 1, FLOOR)

            v = cells[r * n + c]
            if v:
                code = v & 0x3F
                if code in (2, 3):          # dungeon_move's stair codes
                    mark = STAIRS
                elif code == 1:
                    mark = TRAP
                else:
                    mark = SPECIAL
                I.fill(buf, w, x0 + 5, y0 + 5, x0 + cell - 5, y0 + cell - 5, mark)

    def draw(kind, x0, y0, x1, y1):
        if kind == 0:
            return
        col = (SOLID, DOOR, SECRET)[kind - 1]
        if y0 == y1:
            I.hline(buf, w, x0, x1, y0, col)
        else:
            I.vline(buf, w, x0, y0, y1, col)

    for r in range(n):
        for c in range(n):
            b = walls[r * n + c]
            x0, y0 = c * cell, r * cell
            x1, y1 = x0 + cell, y0 + cell
            draw((b >> 0) & 3, x0, y0, x1, y0)      # north
            draw((b >> 2) & 3, x0, y1, x1, y1)      # south
            draw((b >> 4) & 3, x1, y0, x1, y1)      # east
            draw((b >> 6) & 3, x0, y0, x0, y1)      # west

    I.write_png(path, w, h, bytes(buf), PALETTE)


def city_png(path, plan, cell=14):
    n = 30
    w = h = n * cell + 1
    buf = I.blank(w, h, BG)
    # one colour band per building code, so the same kind of building matches
    band = {0x01: 6, 0x02: 3, 0x03: 4, 0x04: 7, 0x05: 8,
            0x0C: 6, 0x0D: 2, 0x0E: 4, 0x0F: 8, 0x10: 3,
            0x11: 3, 0x12: 7, 0x13: 7, 0x14: 7, 0x15: 2}
    for r in range(n):
        for c in range(n):
            v = plan[r * n + c] >> 3
            x0, y0 = c * cell, r * cell
            I.fill(buf, w, x0 + 1, y0 + 1, x0 + cell - 1, y0 + cell - 1,
                   STREET if v == 0 else band.get(v, SPECIAL))
    for i in range(n + 1):
        I.hline(buf, w, 0, w - 1, min(i * cell, h - 1), GRID)
        I.vline(buf, w, min(i * cell, w - 1), 0, h - 1, GRID)
    I.write_png(path, w, h, bytes(buf), PALETTE)


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "assets")
    out.mkdir(parents=True, exist_ok=True)
    print("writing to", out)

    blob, _ = H.decompress((ROOT / "disk_b/CITY.PAT").read_bytes())
    city_png(out / "city_map.png", blob[:900])
    print("  CITY.PAT   30x30, %d built squares"
          % sum(1 for v in blob[:900] if v >> 3))

    d = (ROOT / "disk_b/LEVS").read_bytes()
    first = struct.unpack(">I", d[:4])[0]
    offs = struct.unpack(">%dI" % (first // 4), d[:first])
    dst = out / "levels"
    dst.mkdir(exist_ok=True)
    for n, off in enumerate(offs):
        b, _ = H.decompress(d[off:], count=0x800)
        name = bytearray()
        for ch in b[0x416:0x430]:
            if ch & 0x7F == ord("\\"):
                break
            name.append(ch & 0x7F)
        tag = name.decode("latin1").strip().replace(" ", "_").lower() or "level"
        maze_png(dst / ("%02d_%s.png" % (n, tag)), b[:0x200], b[0x200:0x400])
    print("  LEVS       %d levels" % len(offs))


if __name__ == "__main__":
    main()
