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
import bt_huffman as H, bt_image as I, bt_gif as G, bt_res as R, bt_text as T

ROOT = pathlib.Path(__file__).resolve().parents[1]
A, B = ROOT / "disk_a", ROOT / "disk_b"


RASTER_PALETTE = 0x2F12A        # short[10]; the VBL puts [0] and [1] into HW 4 and 5


def base_palette():
    """The interface palette, from BARDSCR -- the frame the game keeps on screen.

    A picture supplies only ten colours and they do not land in registers 0..9;
    see bt_image.hw_palette.  The registers a picture does not own keep whatever
    the interface put there, so the pictures have to be rendered against it.
    """
    blob, _ = H.decompress((A / "BARDSCR").read_bytes())
    pal = list(struct.unpack(">16H", blob[2:34]))
    # vbl_isr rewrites registers 4 and 5 every frame from g_raster_palette, and the
    # dungeon tiles use them, so BARDSCR's values for those two are never on screen.
    raster = R.shorts(RASTER_PALETTE, 2)
    pal[4], pal[5] = raster[0] & 0xFFFF, raster[1] & 0xFFFF
    return pal


def save(path, w, h, blob, pal_words, offset=0, sheet=None, label=""):
    idx = I.planar_to_indices(blob, w, h, 4, offset)
    I.write_png(path, w, h, idx, I.st_palette(pal_words))
    if sheet is not None:
        sheet.append((label, w, h, idx, I.st_palette(pal_words)))


# ------------------------------------------------------------- contact sheets

SHEET_BG, SHEET_INK = 0, 1          # indices into the sheet's own palette


def write_sheet(path, title, items, per_row=8, pad=8):
    """One image showing every piece, labelled.

    The pieces have different palettes, so the sheet is written as RGB rather
    than paletted -- each pixel is resolved through its own picture's colours
    before it goes in.
    """
    if not items:
        return
    # a column has to hold the widest picture *and* the longest label
    cw = max(max(w for _, w, _, _, _ in items),
             max(T.text_width(label) for label, _, _, _, _ in items))
    cols = min(per_row, len(items))
    rows = [items[i:i + cols] for i in range(0, len(items), cols)]
    row_h = [max(h for _, _, h, _, _ in r) + T.H + 3 for r in rows]
    W = pad + cols * (cw + pad)
    Hh = pad + T.H + pad + sum(rh + pad for rh in row_h)

    px = bytearray([24, 24, 30] * (W * Hh))

    def put(x, y, rgb):
        if 0 <= x < W and 0 <= y < Hh:
            o = (y * W + x) * 3
            px[o:o + 3] = bytes(rgb)

    class Mono:
        """draw_text writes indices; catch them and paint a colour instead."""
        def __init__(self, colour):
            self.colour = colour
        def __setitem__(self, i, _v):
            put(i % W, i // W, self.colour)

    T.draw_text(Mono((235, 235, 245)), W, pad, pad, title, 1)

    y0 = pad + T.H + pad
    for ri, row in enumerate(rows):
        for ci, (label, w, h, idx, pal) in enumerate(row):
            cx = pad + ci * (cw + pad)
            for y in range(h):
                for x in range(w):
                    put(cx + x, y0 + y, pal[idx[y * w + x]])
            T.draw_text(Mono((150, 150, 175)), W, cx, y0 + h + 2, label, 1)
        y0 += row_h[ri] + pad

    I.write_png_rgb(path, W, Hh, bytes(px))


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
    base = base_palette()
    sheet = []
    animated = 0
    for i, off in enumerate(offs):
        br = H.BitReader(d, off * 8)

        def take(n, br=br):
            out_ = bytearray()
            for _ in range(n):
                node = root
                while node.left is not None:
                    node = node.right if br.bit() else node.left
                out_.append(node.value)
            return bytes(out_)

        blob = take(20 + 0x1340)
        pal = I.hw_palette(base, struct.unpack(">10H", blob[:20]))
        save(dst / ("bpic_%02d.png" % i), 112, 88, blob, pal, 20,
             sheet, "%02d" % i)
        animated += 1 if animations(out, i, blob, pal, read_anim_blocks(take)) else 0
    write_sheet(out / "bpics_sheet.png", "BPICS - 63 PICTURES, 112 BY 88", sheet, 8)
    print("  BPICS      63 pictures, 112x88; %d carry animation" % animated)


def citypics(out):
    """13 tiles, then 9 'thru' and 9 'ahead', laid out back to back.

    load_citypics sizes each from the fourth rectangle of its group:
    wdwidth = (x2 + 16) / 16 words, height = y2 + 1, so a tile is
    wdwidth * 8 * height bytes.
    """
    blob, _ = H.decompress((A / "CITYPICS").read_bytes())
    tile  = R.rects(R.G_CITY_TILE_SRC, 52)[3::4]
    thru  = R.rects(R.G_CITY_THRU_SRC, 36)[3::4]
    ahead = R.rects(R.G_CITY_AHEAD_SRC, 36)[3::4]
    dst = out / "citypics"
    dst.mkdir(exist_ok=True)
    # CITYPICS carries no palette of its own: the tiles are drawn into the view
    # with whatever apply_time_of_day_color last set, so they are rendered here
    # against set_default_dungeon_palette's values -- the daylight ones.
    pal = I.hw_palette(base_palette(),
                       [0x310, 0x643, 0x420, 0x666, 0x443,
                        0x554, 0x221, 0x530, 0x533, 0x005])
    pos, n, sheet = 0, 0, []
    for group, rs in (("tile", tile), ("thru", thru), ("ahead", ahead)):
        for i, (_, _, x2, y2) in enumerate(rs):
            wd = (x2 + 16) // 16
            h = y2 + 1
            size = wd * 8 * h
            save(dst / ("%s_%02d.png" % (group, i)), wd * 16, h,
                 blob[pos:pos + size], pal, 0, sheet, "%s %02d" % (group, i))
            pos += size
            n += 1
    write_sheet(out / "citypics_sheet.png", "CITYPICS - %d TILES" % n, sheet, 6)
    print("  CITYPICS   %d tiles, %d of %d bytes used" % (n, pos, len(blob)))


def dpics(out):
    """0x14 of palette, then 18 tile blocks that the 27 descriptors share.

    Widths come from the source rectangle plus its door-to-wall offset,
    (dx + x2 + 15) / 16 words; heights are y2 + 1.
    """
    # Only 18 of the 27 descriptors own pixels; the rest alias them.
    # g_pic_mfdb allocates for i < 4, g_pic_mfdb2 for all 6, g_pic_mfdb3 for i < 8.
    side     = R.rects(R.G_SIDE_WALL_SRC, 11)[:4]
    side_dx  = R.shorts(R.G_SIDE_WALL_DX, 11)[:4]
    feat     = R.rects(R.G_FEATURE_SRC, 6)
    feat_dx  = R.shorts(R.G_FEATURE_DX, 6)
    ahead    = R.rects(R.G_AHEAD_WALL_SRC, 10)[:8]
    ahead_dx = R.shorts(R.G_AHEAD_WALL_DX, 10)[:8]
    base = base_palette()
    for name in ("DPICS1", "DPICS2", "DPICS3"):
        blob, _ = H.decompress((A / name).read_bytes())
        pal = I.hw_palette(base, struct.unpack(">10H", blob[:20]))
        dst = out / name.lower()
        dst.mkdir(exist_ok=True)
        pos = 2520                      # the backdrop comes first
        n, sheet = 0, []
        for tag, rs, offs in (("side", side, side_dx), ("feat", feat, feat_dx),
                              ("ahead", ahead, ahead_dx)):
            for i, (_, _, x2, y2) in enumerate(rs):
                wd = (offs[i] + x2 + 15) // 16
                h = y2 + 1
                size = wd * 8 * h
                if pos + size > len(blob):
                    break
                save(dst / ("%s_%d.png" % (tag, i)), wd * 16, h,
                     blob[pos:pos + size], pal, 0, sheet, "%s %d" % (tag, i))
                pos += size
                n += 1
        write_sheet(out / ("%s_sheet.png" % name.lower()),
                    "%s - %d BLOCKS" % (name, n), sheet, 6)
        print("  %-10s %d blocks, %d of %d bytes used" % (name, n, pos, len(blob)))


SCREEN_STRIDE = 160             # bytes per screen line in ST low resolution
VIEW_ORIGIN   = 0x968           # where draw_city_scene blits the 112x88 picture


def read_anim_blocks(take):
    """The length-prefixed run that draw_icon_row reads after the image."""
    blocks = []
    while True:
        n = struct.unpack(">h", take(2))[0]
        if n < 1:
            return blocks
        blocks.append(take(n))
        if len(blocks) > 32:                 # a guard, not a format limit
            return blocks


def apply_frames(block, screen):
    """Walk one animation, yielding the screen after each frame.

    step_icon_anim reads a delay word, then triples of (offset, word, word) until
    the offset is not positive.  The two words are four bytes, XOR-ed into the
    screen at +0, +2, +4 and +6 -- the four bitplanes of one 16-pixel group.
    """
    i = 0
    words = struct.unpack(">%dh" % (len(block) // 2), block[:len(block) // 2 * 2])
    while i < len(words):
        delay = words[i]
        i += 1
        while i + 2 < len(words) and words[i] > 0:
            off = words[i] & 0xFFFF
            a, b = words[i + 1] & 0xFFFF, words[i + 2] & 0xFFFF
            for k, byte in ((0, a >> 8), (2, a & 0xFF), (4, b >> 8), (6, b & 0xFF)):
                if 0 <= off + k < len(screen):
                    screen[off + k] ^= byte
            i += 3
        i += 1                               # the terminator
        yield delay, bytes(screen)
        if i < len(words) and words[i] < 0:
            return


ANIM_TICK_MS = 140              # step_icon_anim runs on one call in seven, at VBL rate


def animations(out, pic, blob, pal, blocks):
    """Write each animation as a looping GIF, timed the way the game plays it.

    step_icon_anim holds a frame for `delay` of its own ticks before applying the
    next set of deltas, and rewinds to the start when the word after a frame is
    negative -- so the whole sequence is one loop and a GIF is the honest shape
    for it.  Its ticks are one call in seven of a caller that runs at frame rate,
    hence ANIM_TICK_MS.
    """
    if not blocks:
        return 0
    dst = out / "bpics_anim"
    dst.mkdir(exist_ok=True)
    made = 0
    for bi, block in enumerate(blocks):
        screen = bytearray(VIEW_ORIGIN + 88 * SCREEN_STRIDE + 64)
        for row in range(88):
            src = 20 + row * 56
            dstoff = VIEW_ORIGIN + row * SCREEN_STRIDE
            screen[dstoff:dstoff + 56] = blob[src:src + 56]

        frames = [(1, bytes(screen))]
        for delay, snap in apply_frames(block, screen):
            frames.append((max(1, delay), snap))
            if len(frames) > 64:             # a guard, not a format limit
                break
        if len(frames) < 2:
            continue

        # The first entry is the picture before any delta; the delay that belongs
        # to it is the one the last frame waits out before the sequence rewinds.
        delays = [d for d, _ in frames[1:]] + [frames[-1][0]]
        gif = []
        for (_, snap), delay in zip(frames, delays):
            rows = bytearray()
            for row in range(88):
                o = VIEW_ORIGIN + row * SCREEN_STRIDE
                rows += snap[o:o + 56]
            gif.append((max(2, delay * ANIM_TICK_MS // 10),
                        I.planar_to_indices(bytes(rows), 112, 88, 4, 0)))
        G.write_gif(dst / ("bpic_%02d_anim%d.gif" % (pic, bi)),
                    112, 88, gif, I.st_palette(pal), scale=2)
        made += 1
    return made


def cursors(out):
    """CURS is five MFORMs read straight into g_mform_arrow_up -- 0x172 bytes.

    An MFORM is xhot, yhot, planes, fg, bg, then 16 words of mask and 16 of data:
    a set data bit draws the foreground, a set mask bit alone the background, and
    neither leaves the screen showing through.
    """
    raw = (A / "CURS").read_bytes()
    names = ["ARROW UP", "ARROW DOWN", "ARROW LEFT", "ARROW RIGHT", "HAND"]
    sheet = []
    dst = out / "cursors"
    dst.mkdir(exist_ok=True)
    pal = [(24, 24, 30), (235, 235, 245), (20, 20, 26), (120, 120, 150)]
    for i in range(len(raw) // 74):
        xh, yh = struct.unpack_from(">2h", raw, i * 74)
        mask = struct.unpack_from(">16H", raw, i * 74 + 10)
        data = struct.unpack_from(">16H", raw, i * 74 + 42)
        idx = bytearray(16 * 16)
        for y in range(16):
            for x in range(16):
                bit = 15 - x
                d = (data[y] >> bit) & 1
                m = (mask[y] >> bit) & 1
                idx[y * 16 + x] = 1 if d else (2 if m else 0)
        idx[yh * 16 + xh] = 3 if 0 <= xh < 16 and 0 <= yh < 16 else idx[yh * 16 + xh]
        I.write_png(dst / ("curs_%d.png" % i), 16, 16, bytes(idx),
                    [(24, 24, 30), (235, 235, 245), (20, 20, 26), (200, 90, 90)])
        sheet.append(("%d %s" % (i, names[i] if i < len(names) else ""), 16, 16,
                      bytes(idx), [(24, 24, 30), (235, 235, 245), (20, 20, 26),
                                   (200, 90, 90)]))
    write_sheet(out / "cursors_sheet.png",
                "CURS - %d MOUSE FORMS, HOT SPOT IN RED" % len(sheet), sheet, 5)
    print("  CURS       %d mouse forms, 16x16" % len(sheet))


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "assets")
    out.mkdir(parents=True, exist_ok=True)
    print("writing to", out)
    full_screens(out)
    bpics(out)
    citypics(out)
    dpics(out)
    cursors(out)


if __name__ == "__main__":
    main()
