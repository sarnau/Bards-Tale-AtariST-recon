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
import bt_huffman as H, bt_image as I, bt_text as T

ROOT = pathlib.Path(__file__).resolve().parents[1]

BG, FLOOR, SOLID, DOOR, SECRET, GRID = 0, 1, 2, 3, 4, 5
SPECIAL, STAIRS, TRAP, STREET = 6, 7, 8, 9

MAZE_KEY = [(SOLID, "WALL"), (DOOR, "DOOR"), (SECRET, "SECRET DOOR"),
            (SPECIAL, "SCRIPTED SQUARE"), (STAIRS, "STAIRS"), (TRAP, "TRAP"),
            (FLOOR, "FLOOR")]

CITY_KEY = [(SOLID, "WALL"), (FLOOR, "STREET"), (STAIRS, "TOWER, TEMPLE"),
            (DOOR, "SHOP, GUILD, TAVERN"), (SECRET, "GATE"),
            (SPECIAL, "STATUE"), (TRAP, "OTHER")]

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


LEGEND_ROWS = 4          # rows of two entries, plus a title line


def legend_height(key, pad=8):
    rows = (len(key) + 1) // 2
    return pad + T.H + pad // 2 + rows * (T.H + 4) + pad


def draw_legend(buf, w, y, key, title, pad=8):
    """A title and a two-column key, drawn under the map."""
    I.hline(buf, w, 0, w - 1, y - pad // 2, GRID)
    T.draw_text(buf, w, pad, y, title, SOLID)
    y += T.H + pad // 2
    col_w = (w - pad * 2) // 2
    for i, (colour, label) in enumerate(key):
        cx = pad + (i % 2) * col_w
        cy = y + (i // 2) * (T.H + 4)
        I.fill(buf, w, cx, cy, cx + T.H - 1, cy + T.H - 1, colour)
        I.hline(buf, w, cx, cx + T.H - 1, cy, GRID)
        I.hline(buf, w, cx, cx + T.H - 1, cy + T.H - 1, GRID)
        I.vline(buf, w, cx, cy, cy + T.H - 1, GRID)
        I.vline(buf, w, cx + T.H - 1, cy, cy + T.H - 1, GRID)
        T.draw_text(buf, w, cx + T.H + 5, cy, label, SOLID)


def maze_png(path, walls, cells, cell=16, title=""):
    n = 22
    w = n * cell + 1
    map_h = n * cell + 1
    h = map_h + legend_height(MAZE_KEY)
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

    draw_legend(buf, w, map_h + 8, MAZE_KEY, title)
    I.write_png(path, w, h, bytes(buf), PALETTE)


def city_png(path, plan, cell=16):
    """Skara Brae, drawn the same way as a maze level.

    sample_city_view settles what a square is.  The low three bits are the wall
    tile the view draws on that side, and the top five are the BT_BUILDING code
    behind it, which only matters once you walk into it.  A square of zero is open
    street; anything else stops the party, so the walls here are the boundaries
    between the two.
    """
    n = 30
    w = n * cell + 1
    map_h = n * cell + 1
    h = map_h + legend_height(CITY_KEY)
    buf = I.blank(w, h, BG)

    def blocked(r, c):
        if not (0 <= r < n and 0 <= c < n):
            return True                    # the edge of the map is a wall
        return plan[r * n + c] != 0

    # one colour per group of building codes, matching the maze markers
    band = {0x01: SPECIAL, 0x02: DOOR,   0x03: DOOR,    0x04: STAIRS, 0x05: TRAP,
            0x0C: SPECIAL, 0x0D: SECRET, 0x0E: STAIRS,  0x0F: TRAP,   0x10: DOOR,
            0x11: DOOR,    0x12: STAIRS, 0x13: STAIRS,  0x14: STAIRS, 0x15: SECRET}

    for r in range(n):
        for c in range(n):
            v = plan[r * n + c]
            x0, y0 = c * cell, r * cell
            I.fill(buf, w, x0 + 1, y0 + 1, x0 + cell - 1, y0 + cell - 1,
                   BG if v else FLOOR)
            code = v >> 3
            if code:
                I.fill(buf, w, x0 + 5, y0 + 5, x0 + cell - 5, y0 + cell - 5,
                       band.get(code, SPECIAL))

    # a wall wherever open street meets something solid
    for r in range(n):
        for c in range(n):
            if blocked(r, c):
                continue
            x0, y0 = c * cell, r * cell
            x1, y1 = x0 + cell, y0 + cell
            if blocked(r - 1, c):
                I.hline(buf, w, x0, x1, y0, SOLID)
            if blocked(r + 1, c):
                I.hline(buf, w, x0, x1, y1, SOLID)
            if blocked(r, c - 1):
                I.vline(buf, w, x0, y0, y1, SOLID)
            if blocked(r, c + 1):
                I.vline(buf, w, x1, y0, y1, SOLID)

    draw_legend(buf, w, map_h + 8, CITY_KEY, "SKARA BRAE - 30 BY 30")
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
        maze_png(dst / ("%02d_%s.png" % (n, tag)), b[:0x200], b[0x200:0x400],
                 title="LEVS BLOCK %d - %s - DUNGEON LEVEL %d"
                       % (n, name.decode("latin1").strip().upper() or "?", b[0x410]))
    print("  LEVS       %d levels" % len(offs))


if __name__ == "__main__":
    main()
