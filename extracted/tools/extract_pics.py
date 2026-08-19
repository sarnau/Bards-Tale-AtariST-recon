#!/usr/bin/env python3
"""Extract every bitmap the game ships, as PNG.

  COVER, BARDSCR      full 320x200 screens, own palette
  BPICS               63 portraits and scenes, 112x88, shared Huffman tree
  CITYPICS            22 city view tiles, sized from tables in the program
  DPICS1/2/3          the three dungeon tilesets, 18 blocks each

Usage:  extract_pics.py [outdir]
"""
import sys, struct, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bt_huffman as H, bt_image as I, bt_res as R

ROOT = pathlib.Path(__file__).resolve().parents[1]
A, B = ROOT / "disk_a", ROOT / "disk_b"


def save(path, w, h, blob, pal_words, offset=0):
    idx = I.planar_to_indices(blob, w, h, 4, offset)
    I.write_png(path, w, h, idx, I.st_palette(pal_words))


def full_screens(out):
    """2-byte header, 16 palette words, then 320x200x4."""
    for name in ("COVER", "BARDSCR"):
        blob, _ = H.decompress((A / name).read_bytes())
        pal = struct.unpack(">16H", blob[2:34])
        save(out / ("%s.png" % name.lower()), 320, 200, blob, pal, 34)
        print("  %-10s 320x200" % name)


def bpics(out):
    """A shared tree in CITYTREE, then 63 entries of 10 palette words + 112x88.

    The entries carry no header of their own: load_citytree points the bit reader
    at the entry and the first bit is the first code.
    """
    tree_raw = (B / "CITYTREE").read_bytes()
    root = H.build_tree(H.BitReader(tree_raw, 8 * 8))
    d = (B / "BPICS").read_bytes()
    offs = struct.unpack(">63I", d[:0xFC])
    dst = out / "bpics"
    dst.mkdir(exist_ok=True)
    for i, off in enumerate(offs):
        br = H.BitReader(d, off * 8)
        blob = bytearray()
        for _ in range(20 + 0x1340):
            n = root
            while n.left is not None:
                n = n.right if br.bit() else n.left
            blob.append(n.value)
        pal = struct.unpack(">10H", bytes(blob[:20]))
        save(dst / ("bpic_%02d.png" % i), 112, 88, bytes(blob), pal, 20)
    print("  BPICS      63 pictures, 112x88")


def citypics(out):
    """13 tiles then 9 'thru' tiles, laid out back to back.

    load_citypics sizes each from the fourth rectangle of its group:
    wdwidth = (x2 + 16) / 16 words, height = y2 + 1, so a tile is
    wdwidth * 8 * height bytes.
    """
    blob, _ = H.decompress((A / "CITYPICS").read_bytes())
    tile = R.rects(R.G_CITY_TILE_SRC, 52)[3::4]
    thru = R.rects(R.G_CITY_THRU_SRC, 36)[3::4]
    dst = out / "citypics"
    dst.mkdir(exist_ok=True)
    pos, n = 0, 0
    for group, rs in (("tile", tile), ("thru", thru)):
        for i, (_, _, x2, y2) in enumerate(rs):
            wd = (x2 + 16) // 16
            h = y2 + 1
            size = wd * 8 * h
            save(dst / ("%s_%02d.png" % (group, i)), wd * 16, h, blob[pos:pos + size],
                 [0x000, 0x777, 0x555, 0x333, 0x700, 0x070, 0x007, 0x770,
                  0x707, 0x077, 0x444, 0x222, 0x666, 0x740, 0x407, 0x074])
            pos += size
            n += 1
    print("  CITYPICS   %d tiles, %d of %d bytes used" % (n, pos, len(blob)))


def dpics(out):
    """0x14 of palette, then 18 tile blocks that the 27 descriptors share.

    Widths come from the source rectangle plus its door-to-wall offset,
    (dx + x2 + 15) / 16 words; heights are y2 + 1.
    """
    side = R.rects(R.G_SIDE_WALL_SRC, 11)
    dx = R.shorts(R.G_SIDE_WALL_DX, 11)
    ahead = R.rects(R.G_AHEAD_WALL_SRC, 10)
    feat = R.rects(R.G_FEATURE_SRC, 6)
    for name in ("DPICS1", "DPICS2", "DPICS3"):
        blob, _ = H.decompress((A / name).read_bytes())
        pal = struct.unpack(">10H", blob[:20])
        dst = out / name.lower()
        dst.mkdir(exist_ok=True)
        pos = 2520                      # the backdrop comes first
        n = 0
        for tag, rs, offs in (("side", side[:4], dx), ("ahead", ahead[:6], None),
                              ("feat", feat, None)):
            for i, (_, _, x2, y2) in enumerate(rs):
                wd = ((offs[i] if offs else 0) + x2 + 15) // 16
                h = y2 + 1
                size = wd * 8 * h
                if pos + size > len(blob):
                    break
                save(dst / ("%s_%d.png" % (tag, i)), wd * 16, h,
                     blob[pos:pos + size], pal)
                pos += size
                n += 1
        print("  %-10s %d blocks, %d of %d bytes used" % (name, n, pos, len(blob)))


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "assets")
    out.mkdir(parents=True, exist_ok=True)
    print("writing to", out)
    full_screens(out)
    bpics(out)
    citypics(out)
    dpics(out)


if __name__ == "__main__":
    main()
