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
DARK, TELEPORT, DAMAGE, GOOD, TEXT, LABEL = 10, 11, 12, 13, 14, 15

# The square's byte is a bit field, not a code -- BT_MAZE_CELL.
MC_STAIRS_MASK, MC_SPECIAL, MC_DARKNESS = 3, 4, 8
MC_TRAP, MC_FEATURE_LOW, MC_FEATURE_HIGH, MC_ENCOUNTER = 16, 32, 64, 128

# One character per row and column, for grids up to 36 wide
COORD = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"

# What stands on a city square, by BT_BUILDING code, drawn the same way the maze
# levels mark their features.
BUILDINGS = {
    0x01: ("X", TELEPORT, "X LEAVE THE CITY"),
    0x02: ("V", DOOR,     "V TAVERN"),
    0x03: ("G", DOOR,     "G GARTHS EQUIPMENT SHOPPE"),
    0x04: ("T", GOOD,     "T TEMPLE"),
    0x05: ("R", GOOD,     "R REVIEW BOARD"),
    0x0C: ("S", SPECIAL,  "S GUARDIAN STATUE"),
    0x0D: ("I", SECRET,   "I IRON GATE"),
    0x0E: ("M", SPECIAL,  "M MAD GODS TEMPLE"),
    0x0F: ("W", STAIRS,   "W SEWER ENTRANCE"),
    0x10: ("C", TEXT,     "C TITLE AND CREDITS"),
    0x11: ("E", GOOD,     "E ROSCOES ENERGY EMPORIUM"),
    0x12: ("K", STAIRS,   "K KYLEARANS TOWER"),
    0x13: ("H", STAIRS,   "H HARKYNS CASTLE"),
    0x14: ("N", STAIRS,   "N MANGARS TOWER"),
    0x15: ("D", DARK,     "D CITY GATE, ALWAYS SHUT"),
}

# Ten lists of (row, col) pairs live at 0x400 + offset, with their payload at
# 0x410 + offset.  find_maze_trigger walks them; dungeon_move decides what each
# one means.
TRIGGERS = [
    (0x20, 8,  "S", SPECIAL,  "SPECIAL - RUNS A SCRIPTED SQUARE"),
    (0x40, 16, "A", DAMAGE,   "ANTI-MAGIC - CANCELS LEVITATION AND COMPASS"),
    (0x60, 8,  "P", TELEPORT, "TELEPORT - SENDS THE PARTY ELSEWHERE"),
    (0x80, 8,  "X", TELEPORT, "SPINNER - TURNS THE PARTY AT RANDOM"),
    (0x90, 8,  "K", DARK,     "SMOKE - CUTS THE LIGHT TO ONE SQUARE"),
    (0xA0, 16, "D", DAMAGE,   "DAMAGE - HURTS BY DUNGEON LEVEL"),
    (0xC0, 8,  "R", GOOD,     "REGENERATION - RESTORES SPELL POINTS"),
    (0xD0, 8,  "N", TELEPORT, "NO MOVE - APPORT AND STEPPING FORWARD FAIL"),
    (0xE0, 8,  "M", TEXT,     "MESSAGE - PRINTS A STORED LINE"),
    (0xF0, 8,  "E", TRAP,     "FIXED ENCOUNTER - A SET MONSTER GROUP"),
]

# Darkness covers whole regions -- on some levels two cells in three -- so it is
# drawn as a darker floor rather than a letter, which would swamp the map.
CELL_FLAGS = [
    (MC_ENCOUNTER,    "E", TRAP,    "ENCOUNTER"),
    (MC_TRAP,         "T", TRAP,    "TRAP"),
    (MC_FEATURE_HIGH, "U", STAIRS,  "CEILING OPENING - ASCEND"),
    (MC_FEATURE_LOW,  "W", STAIRS,  "PIT - DESCEND"),
    (MC_SPECIAL,      "S", SPECIAL, "SPECIAL SQUARE"),
]

_UNUSED_MAZE_KEY = [(SOLID, "WALL"), (DOOR, "DOOR"), (SECRET, "SECRET DOOR"),
            (SPECIAL, "SCRIPTED SQUARE"), (STAIRS, "STAIRS"), (TRAP, "TRAP"),
            (FLOOR, "FLOOR")]

CITY_KEY = [(SOLID, "WALL"), (FLOOR, "STREET"), (STAIRS, "TOWER, TEMPLE"),
            (DOOR, "SHOP, GUILD, TAVERN"), (SECRET, "GATE"),
            (SPECIAL, "STATUE"), (TRAP, "OTHER")]

PALETTE = [(18, 18, 24),        # 0  background
           (46, 46, 58),        # 1  floor
           (225, 225, 235),     # 2  solid wall
           (90, 200, 110),      # 3  door
           (235, 200, 70),      # 4  secret door
           (32, 32, 42),        # 5  grid
           (235, 110, 105),     # 6  special
           (110, 170, 240),     # 7  stairs
           (205, 120, 225),     # 8  trap / encounter
           (70, 70, 88),        # 9  street
           (140, 140, 165),     # 10 darkness / smoke
           (110, 215, 220),     # 11 teleport, spinner, no-move
           (240, 150, 70),      # 12 damage / anti-magic
           (120, 225, 150),     # 13 regeneration
           (225, 215, 130),     # 14 message
           (105, 105, 130)]     # 15 coordinate labels


LEGEND_ROWS = 4          # rows of two entries, plus a title line


ENTRY_W = 0                     # filled in per map by legend_width


def legend_width(key, title, pad=8):
    """Wide enough for the longest entry and for the title."""
    longest = max(T.text_width(label) for _, label in key)
    return max(T.text_width(title), longest + T.H + 5) + pad * 2


def legend_height(key, pad=8):
    return pad + T.H + pad // 2 + len(key) * (T.H + 4) + pad


def draw_legend(buf, w, y, key, title, pad=8):
    """A title and a one-entry-per-row key, drawn under the map."""
    I.hline(buf, w, 0, w - 1, y - pad // 2, GRID)
    T.draw_text(buf, w, pad, y, title, SOLID)
    y += T.H + pad // 2
    for i, (colour, label) in enumerate(key):
        cy = y + i * (T.H + 4)
        I.fill(buf, w, pad, cy, pad + T.H - 1, cy + T.H - 1, colour)
        I.hline(buf, w, pad, pad + T.H - 1, cy, GRID)
        I.hline(buf, w, pad, pad + T.H - 1, cy + T.H - 1, GRID)
        I.vline(buf, w, pad, cy, cy + T.H - 1, GRID)
        I.vline(buf, w, pad + T.H - 1, cy, cy + T.H - 1, GRID)
        T.draw_text(buf, w, pad + T.H + 5, cy, label, SOLID)


def triggers(block):
    """Every trigger square on this level -> {(row, col): [(letter, colour), ...]}."""
    found = {}
    for off, count, letter, colour, _ in TRIGGERS:
        for i in range(count):
            r = block[0x400 + off + i * 2]
            c = block[0x401 + off + i * 2]
            if r == 0xFF or r >= 22 or c >= 22:
                continue
            found.setdefault((r, c), []).append((letter, colour))
    return found


def maze_png(path, block, cell=18, title=""):
    walls, cells = block[:0x200], block[0x200:0x400]
    trig = triggers(block)
    n = 22
    pad = 14                                   # room for the coordinate labels
    key = maze_key()
    w = max(pad + n * cell + 1, legend_width(key, title))
    map_h = pad + n * cell + 1
    h = map_h + legend_height(key)
    buf = I.blank(w, h, BG)

    for r in range(n):
        for c in range(n):
            x0, y0 = pad + c * cell, pad + r * cell
            v = cells[r * n + c]
            I.fill(buf, w, x0 + 1, y0 + 1, x0 + cell - 1, y0 + cell - 1,
                   BG if (v & MC_DARKNESS) else FLOOR)
            mark = None
            if v & MC_STAIRS_MASK:
                mark = ("%d" % (v & MC_STAIRS_MASK), STAIRS)
            for bit, letter, colour, _ in CELL_FLAGS:
                if v & bit:
                    mark = (letter, colour)
                    break
            if (r, c) in trig:
                mark = trig[(r, c)][0]
            if mark:
                T.draw_text(buf, w, x0 + (cell - T.W) // 2 + 1,
                            y0 + (cell - T.H) // 2 + 1, mark[0], mark[1])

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
            x0, y0 = pad + c * cell, pad + r * cell
            x1, y1 = x0 + cell, y0 + cell
            draw((b >> 0) & 3, x0, y0, x1, y0)      # north, towards row + 1
            draw((b >> 2) & 3, x0, y1, x1, y1)      # south
            draw((b >> 4) & 3, x1, y0, x1, y1)      # east
            draw((b >> 6) & 3, x0, y0, x0, y1)      # west

    for i in range(n):
        ch = COORD[i]
        T.draw_text(buf, w, pad + i * cell + (cell - T.W) // 2, 3, ch, LABEL)
        T.draw_text(buf, w, 2, pad + i * cell + (cell - T.H) // 2, ch, LABEL)

    draw_legend(buf, w, map_h + 8, key, title)
    I.write_png(path, w, h, bytes(buf), PALETTE)


def maze_key():
    key = [(SOLID, "WALL"), (DOOR, "DOOR"), (SECRET, "SECRET DOOR"),
           (STAIRS, "STAIRS 1-3, U UP, W PIT")]
    key += [(colour, "%s %s" % (letter, name))
            for _, _, letter, colour, name in TRIGGERS]
    key += [(TRAP, "T TRAP"), (TRAP, "E ENCOUNTER"),
            (STAIRS, "U CEILING, W PIT"), (BG, "DARK FLOOR - DARKNESS")]
    return key


def city_key():
    key = [(SOLID, "WALL"), (FLOOR, "STREET")]
    seen = []
    for _, (letter, colour, label) in sorted(BUILDINGS.items()):
        if label not in seen:
            key.append((colour, label))
            seen.append(label)
    key.append((SPECIAL, "? UNUSED BUILDING CODE"))
    return key


def city_png(path, plan, cell=18):
    """Skara Brae, drawn to the same conventions as a maze level.

    sample_city_view settles what a square is: the low three bits pick the wall
    tile the view draws, and the top five are the BT_BUILDING code behind it,
    which only matters once the party walks in.  A square of zero is open street
    and anything else stops them, so the walls here are the boundary between the
    two rather than a per-side value as they are underground.
    """
    n = 30
    pad = 14
    title = "SKARA BRAE - 30 BY 30"
    key = city_key()
    w = max(pad + n * cell + 1, legend_width(key, title))
    map_h = pad + n * cell + 1
    h = map_h + legend_height(key)
    buf = I.blank(w, h, BG)

    def blocked(r, c):
        if not (0 <= r < n and 0 <= c < n):
            return True                        # the edge of the map is a wall
        return plan[r * n + c] != 0

    for r in range(n):
        for c in range(n):
            v = plan[r * n + c]
            x0, y0 = pad + c * cell, pad + r * cell
            I.fill(buf, w, x0 + 1, y0 + 1, x0 + cell - 1, y0 + cell - 1,
                   BG if v else FLOOR)
            code = v >> 3
            if code:
                letter, colour, _ = BUILDINGS.get(code, ("?", SPECIAL, ""))
                T.draw_text(buf, w, x0 + (cell - T.W) // 2 + 1,
                            y0 + (cell - T.H) // 2 + 1, letter, colour)

    for r in range(n):
        for c in range(n):
            if blocked(r, c):
                continue
            x0, y0 = pad + c * cell, pad + r * cell
            x1, y1 = x0 + cell, y0 + cell
            if blocked(r - 1, c):
                I.hline(buf, w, x0, x1, y0, SOLID)
            if blocked(r + 1, c):
                I.hline(buf, w, x0, x1, y1, SOLID)
            if blocked(r, c - 1):
                I.vline(buf, w, x0, y0, y1, SOLID)
            if blocked(r, c + 1):
                I.vline(buf, w, x1, y0, y1, SOLID)

    for i in range(n):
        T.draw_text(buf, w, pad + i * cell + (cell - T.W) // 2, 3, COORD[i], LABEL)
        T.draw_text(buf, w, 2, pad + i * cell + (cell - T.H) // 2, COORD[i], LABEL)

    draw_legend(buf, w, map_h + 8, key, title)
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
        maze_png(dst / ("%02d_%s.png" % (n, tag)), b,
                 title="LEVS BLOCK %d - %s - DUNGEON LEVEL %d"
                       % (n, name.decode("latin1").strip().upper() or "?", b[0x410]))
    print("  LEVS       %d levels" % len(offs))


if __name__ == "__main__":
    main()
