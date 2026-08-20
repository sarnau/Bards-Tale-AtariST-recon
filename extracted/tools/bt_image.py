#!/usr/bin/env python3
"""Atari ST planar bitmaps and palettes, and a dependency-free PNG writer.

Low resolution is 320x200 in 4 bitplanes.  Every 16 pixels are stored as four
consecutive 16-bit words -- plane 0, 1, 2, 3 -- so a pixel's colour index is one
bit taken from each of the four words at the same position.

A palette entry is a word 0x0RGB with three bits per component, 0 to 7.
"""
import struct, zlib


def planar_to_indices(data, width, height, planes=4, offset=0):
    """Unpack ST planar pixels into one byte per pixel."""
    words_per_group = planes
    bytes_per_row = (width // 16) * planes * 2
    out = bytearray(width * height)
    for y in range(height):
        row = offset + y * bytes_per_row
        for g in range(width // 16):
            base = row + g * words_per_group * 2
            pl = [struct.unpack_from(">H", data, base + p * 2)[0] for p in range(planes)]
            for b in range(16):
                bit = 15 - b
                v = 0
                for p in range(planes):
                    v |= ((pl[p] >> bit) & 1) << p
                out[y * width + g * 16 + b] = v
    return bytes(out)


def st_palette(words):
    """ST colour words -> list of (r, g, b) bytes."""
    pal = []
    for w in words:
        r, g, b = (w >> 8) & 7, (w >> 4) & 7, w & 7
        pal.append((r * 255 // 7, g * 255 // 7, b * 255 // 7))
    return pal


def write_png(path, width, height, indices, palette):
    """8-bit palette PNG.  No dependencies beyond zlib."""
    pal = list(palette)
    while len(pal) < 16:
        pal.append((0, 0, 0))
    plte = b"".join(bytes(c) for c in pal)

    raw = bytearray()
    for y in range(height):
        raw.append(0)                      # filter: none
        raw += indices[y * width:(y + 1) * width]

    def chunk(tag, payload):
        return (struct.pack(">I", len(payload)) + tag + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF))

    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 3, 0, 0, 0))
           + chunk(b"PLTE", plte)
           + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
           + chunk(b"IEND", b""))
    with open(path, "wb") as f:
        f.write(png)


# ------------------------------------------------------- the hardware palette

# The ten colour words in a picture do not land in registers 0..9.  vbl_isr
# copies them into the hardware palette like this, and the tenth goes to
# register 6 through Setcolor -- it is the sky:
#
#   HW[1]      <- colours[0]
#   HW[7..14]  <- colours[1..8]
#   HW[6]      <- colours[9]
#
# Everything else -- 0, 2, 3, 4, 5 and 15 -- stays as whatever the interface
# palette already held, which is why the pictures never use 4 or 5: those two
# belong to g_raster_palette and the VBL rewrites them every frame.
PICTURE_REGS = [1, 7, 8, 9, 10, 11, 12, 13, 14, 6]


def hw_palette(base16, colours):
    """Merge a picture's ten colours into a 16-entry interface palette."""
    pal = list(base16)
    for word, reg in zip(colours, PICTURE_REGS):
        pal[reg] = word
    return pal


def blank(width, height, colour=0):
    return bytearray([colour]) * (width * height)


def hline(buf, w, x0, x1, y, c):
    for x in range(x0, x1 + 1):
        buf[y * w + x] = c


def vline(buf, w, x, y0, y1, c):
    for y in range(y0, y1 + 1):
        buf[y * w + x] = c


def fill(buf, w, x0, y0, x1, y1, c):
    for y in range(y0, y1 + 1):
        for x in range(x0, x1 + 1):
            buf[y * w + x] = c


def write_png_rgb(path, width, height, rgb):
    """24-bit PNG, for sheets whose pieces do not share a palette."""
    raw = bytearray()
    for y in range(height):
        raw.append(0)
        raw += rgb[y * width * 3:(y + 1) * width * 3]

    def chunk(tag, payload):
        return (struct.pack(">I", len(payload)) + tag + payload
                + struct.pack(">I", zlib.crc32(tag + payload) & 0xFFFFFFFF))

    png = (b"\x89PNG\r\n\x1a\n"
           + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(bytes(raw), 9))
           + chunk(b"IEND", b""))
    with open(path, "wb") as f:
        f.write(png)
