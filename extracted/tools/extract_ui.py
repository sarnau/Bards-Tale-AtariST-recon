#!/usr/bin/env python3
"""Extract the three interface files: CONTROLP, ICONS and FONT.BIN.

CONTROLP
    Huffman-coded to 0x1D00 bytes.  draw_status_strip copies 58 rows of 0x20
    longwords -- 128 bytes, so 256 pixels across four planes -- to screen offset
    0x5330, stepping 8 longwords further each row to make up the 160-byte line.
    128 x 58 = 0x1D00 exactly.

ICONS
    Huffman-coded to 7,420 bytes, and it is five animated panel icons rather than
    one picture.  g_light_frames and its neighbours hold the offsets, and
    g_panel_desc the heights:

        light       4 frames, 25 rows      levitation  4 frames, 21 rows
        compass     4 frames, 27 rows      detect      4 frames, 15 rows
        armor       1 frame,  19 rows

    Each row is 20 bytes and the icons are 40 pixels wide.  draw_panel copies the
    first eight words whole -- two 16-pixel groups -- and then the last four bytes
    one at a time into the *high* byte of each plane of a third group, leaving the
    low bytes untouched.  So the last group carries only its left 8 pixels, which
    is what makes 40 pixels out of 20 bytes.  The frame offsets and heights
    multiply out to 7,420 exactly, which is the check.

FONT.BIN
    A GEM font, but not laid out the way a stock one is.  load_font reads it in
    three goes -- 0x58 of header, then 0x580 of form data, then 0x1C0 of offsets --
    so the data comes before the offset table, not after.  Reading it the usual way
    round is what shears the glyphs.

    The form is 176 bytes by 8 rows, the offsets are 224 shorts for ADE 32 to 255,
    and a glyph runs from its own offset to the next one.

Usage:  extract_ui.py [outdir]
"""
import sys, struct, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bt_huffman as H, bt_image as I, bt_res as R, bt_text as T
from extract_pics import base_palette, write_sheet

ROOT = pathlib.Path(__file__).resolve().parents[1]
A = ROOT / "disk_a"

ICONS_BASE = 0x37862            # g_icons_data in BSS
PANEL_DESC = 0x2F0DE            # PANEL_DESC[5]
PANELS = ["LIGHT", "LEVITATION", "COMPASS", "DETECT", "ARMOR"]
FRAME_TABLES = [(0x2F09A, 4), (0x2F0AA, 4), (0x2F0CA, 4), (0x2F0BA, 4), (0x2F0DA, 1)]

ICON_STRIDE = 20                # bytes per row in the file
ICON_WIDTH = 40                 # two whole 16-pixel groups plus a half one


def controlp(out, raster):
    """The 0x20 the game reads first is a straight 16-register palette.

    main decompresses it into g_pControlp_data and then decompresses the bitmap
    over the top of it, so the game throws it away and draws the strip in whatever
    palette is already up.  It is the artist\'s palette all the same, and it agrees
    with BARDSCR everywhere except registers 4 and 5 -- the two vbl_isr rewrites
    from g_raster_palette every frame, which is why those are taken from there.
    """
    blob, _ = H.decompress((A / "CONTROLP").read_bytes())
    pal = list(struct.unpack(">16H", blob[:0x20]))
    pal[4], pal[5] = raster
    idx = I.planar_to_indices(blob, 256, 58, 4, 0x20)
    I.write_png(out / "controlp.png", 256, 58, idx, I.st_palette(pal))
    print("  CONTROLP   256x58, %d of %d bytes used"
          % (0x20 + 256 // 16 * 8 * 58, len(blob)))


def icons(out, pal):
    blob, _ = H.decompress((A / "ICONS").read_bytes())
    desc = R.read(PANEL_DESC, 40)
    dst = out / "icons"
    dst.mkdir(exist_ok=True)
    sheet, used = [], 0
    for p, (table, count) in enumerate(FRAME_TABLES):
        _, height, _ = struct.unpack(">IHH", desc[p * 8:p * 8 + 8])
        offs = struct.unpack(">%dI" % count, R.read(table, count * 4))
        for f, off in enumerate(offs):
            start = off + 0x10000 - ICONS_BASE
            rows = bytearray()
            for r in range(height):
                src = blob[start + r * ICON_STRIDE:start + r * ICON_STRIDE + ICON_STRIDE]
                src = src.ljust(ICON_STRIDE, b"\0")
                # bytes 16..19 are the high byte of each plane of the third group
                rows += src[:16] + bytes((src[16], 0, src[17], 0,
                                          src[18], 0, src[19], 0))
            wide = 48                        # three whole groups, then cropped
            full = I.planar_to_indices(bytes(rows), wide, height, 4, 0)
            idx = bytes(b"".join(full[y * wide:y * wide + ICON_WIDTH]
                                 for y in range(height)))
            name = "%s_%d" % (PANELS[p].lower(), f)
            I.write_png(dst / (name + ".png"), ICON_WIDTH, height, idx,
                        I.st_palette(pal))
            sheet.append(("%s %d" % (PANELS[p], f), ICON_WIDTH, height, idx,
                          I.st_palette(pal)))
            used += height * ICON_STRIDE
    write_sheet(out / "icons_sheet.png",
                "ICONS - %d PANEL FRAMES" % len(sheet), sheet, 5)
    print("  ICONS      %d frames, %d of %d bytes used" % (len(sheet), used, len(blob)))


def font(out):
    """Header, then the form, then the offsets -- the order load_font reads.

    A glyph is the slice of the form between its own offset and the next one, so
    the characters are proportional; g_font_max_width comes from the header.
    """
    raw = (A / "FONT.BIN").read_bytes()
    first, last = struct.unpack(">HH", raw[36:40])
    maxw = struct.unpack(">H", raw[52:54])[0]
    form_w, form_h = struct.unpack(">HH", raw[80:84])
    data = raw[0x58:0x58 + 0x580]
    offs = struct.unpack(">224H", raw[0x58 + 0x580:0x58 + 0x580 + 0x1C0])

    n = last - first + 1
    scale, cols = 2, 16
    pad, label_w = 4, T.text_width("$FF") + 4
    cell_w = maxw * scale + pad * 2
    cell_h = form_h * scale + pad + T.H
    rows = (n + cols - 1) // cols
    W = label_w + cols * cell_w + pad
    top = T.H + 6
    Hh = top + rows * cell_h + pad

    buf = I.blank(W, Hh, 0)
    T.draw_text(buf, W, pad, 2, "FONT.BIN - %d GLYPHS, ADE %d-%d, FORM %dx%d"
                % (n, first, last, form_w, form_h), 3)
    for i in range(n):
        gx = label_w + (i % cols) * cell_w + pad
        gy = top + (i // cols) * cell_h
        if i % cols == 0:
            T.draw_text(buf, W, 2, gy + form_h * scale // 2 - T.H // 2,
                        "$%02X" % (first + i), 2)
        x0 = offs[i]
        x1 = offs[i + 1] if i + 1 < len(offs) else x0 + maxw
        I.fill(buf, W, gx - 1, gy - 1,
               gx + (x1 - x0) * scale, gy + form_h * scale, 1)
        for y in range(form_h):
            for x in range(x0, x1):
                if (data[y * form_w + (x >> 3)] >> (7 - (x & 7))) & 1:
                    I.fill(buf, W, gx + (x - x0) * scale, gy + y * scale,
                           gx + (x - x0) * scale + scale - 1,
                           gy + y * scale + scale - 1, 3)
    I.write_png(out / "font.png", W, Hh, bytes(buf),
                [(24, 24, 30), (40, 40, 50), (150, 150, 165), (235, 235, 245)])
    print("  FONT.BIN   %d glyphs, ADE %d to %d, form %dx%d, max width %d"
          % (n, first, last, form_w, form_h, maxw))


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "assets")
    out.mkdir(parents=True, exist_ok=True)
    print("writing to", out)
    pal = base_palette()
    controlp(out, (pal[4], pal[5]))
    icons(out, pal)
    font(out)


if __name__ == "__main__":
    main()
