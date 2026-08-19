#!/usr/bin/env python3
"""Extract the maps: Skara Brae from CITY.PAT and the sixteen maze levels from LEVS.

CITY.PAT decompresses to two 30x30 byte planes.  g_city_map holds
(BT_BUILDING << 3) | flags per square, so a non-zero top five bits is a building
and zero is open street; g_city_map2 holds the street name index, which
city_cmd_where_am_i reads through g_apszStreet_names.

LEVS is an archive: sixteen longword offsets, then one compressed 2048-byte block
per level.  Inside a block:

    +0x000  22x22 walls, two bits per compass direction
            (north 0, south 2, east 4, west 6; 0 none, 1 solid, 2 door, 3 secret)
    +0x200  22x22 square contents -- the code that spidergod_statue_special
            dispatches on, plus the low bits the traps and specials use
    +0x410  the dungeon level number
    +0x416  the level picture's name, stored with the high bit set and ending
            in a backslash

Usage:  extract_maps.py [outdir]
"""
import sys, struct, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bt_huffman as H, bt_image as I

ROOT = pathlib.Path(__file__).resolve().parents[1]
WALL = " #+S"          # none, solid, door, secret


def city(out):
    blob, _ = H.decompress((ROOT / "disk_b/CITY.PAT").read_bytes())
    plan, names = blob[:900], blob[900:1800]
    lines = ["Skara Brae -- 30x30.",
             "'.' open street, two hex digits the BT_BUILDING code.", ""]
    for r in range(30):
        row = []
        for c in range(30):
            v = plan[r * 30 + c]
            row.append(".." if (v >> 3) == 0 else "%02X" % (v >> 3))
        lines.append("%2d %s" % (r, " ".join(row)))
    lines += ["", "Street name index per square:", ""]
    for r in range(30):
        lines.append("%2d %s" % (r, " ".join("%02X" % names[r * 30 + c] for c in range(30))))
    (out / "city_map.txt").write_text("\n".join(lines) + "\n")

    # a picture of it: one pixel per square, building code as the colour
    idx = bytes((plan[i] >> 3) & 0x0F for i in range(900))
    pal = [(0, 0, 0)] + [(60 + 13 * i, 200 - 6 * i, 90 + 10 * i) for i in range(15)]
    I.write_png(out / "city_map.png", 30, 30, idx, pal)
    print("  CITY.PAT   30x30, %d built squares" % sum(1 for v in plan if v >> 3))


def levs(out):
    d = (ROOT / "disk_b/LEVS").read_bytes()
    first = struct.unpack(">I", d[:4])[0]
    offs = struct.unpack(">%dI" % (first // 4), d[:first])
    dst = out / "levels"
    dst.mkdir(exist_ok=True)
    for n, off in enumerate(offs):
        blob, _ = H.decompress(d[off:], count=0x800)
        walls, cells = blob[:0x200], blob[0x200:0x400]
        level = blob[0x410]
        name = bytearray()
        for b in blob[0x416:0x430]:
            if b & 0x7F == ord("\\"):
                break
            name.append(b & 0x7F)
        lines = ["level block %d -- dungeon level %d, picture %r"
                 % (n, level, name.decode("latin1")), ""]
        for r in range(22):
            top = mid = ""
            for c in range(22):
                w = walls[r * 22 + c]
                north = (w >> 0) & 3
                west = (w >> 6) & 3
                top += "+" + (WALL[north] * 3 if north else "   ")
                mid += WALL[west] if west else " "
                cell = cells[r * 22 + c]
                mid += " %s " % ("%X" % (cell & 0xF) if cell else " ")
            lines.append(top + "+")
            lines.append(mid + "|")
        lines.append("+" + "----+" * 22)
        lines.append("")
        lines.append("square contents, one byte per cell:")
        for r in range(22):
            lines.append(" ".join("%02X" % cells[r * 22 + c] for c in range(22)))
        (dst / ("level_%02d.txt" % n)).write_text("\n".join(lines) + "\n")
    print("  LEVS       %d level blocks" % len(offs))


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "assets")
    out.mkdir(parents=True, exist_ok=True)
    print("writing to", out)
    city(out)
    levs(out)


if __name__ == "__main__":
    main()
