#!/usr/bin/env python3
"""Turn the Amiga port's packed resources into PNGs and WAVs.

Run tools/adf.py first; this reads the boot disk's extracted tree.

    amiga_res.py <boot-dir> <outdir>

Three layers sit between the file and the picture.

Huffman.  The codec every port shares; bt_huffman.py has it, and why it is
demonstrably the same one.

RLE.  A layer the ST does not have.  A byte with the top bit set introduces
that many literal bytes; a byte without it repeats the byte after it that many
times.  The count is exact, not off by one, which is settled by every picture
in pics coming to 0x1340 bytes -- the same buffer size draw_city_scene reads
an ST picture into.

Planar.  Amiga order, one whole plane after another, not the ST's word
interleave.  Pictures are 112x88 in four planes behind a sixteen-word palette,
the same 112x88 the ST draws.  title and bard_screen are 320x200 in five
behind a thirty-two-word one.  control_panel is 144x99 in four and is not RLE
compressed at all -- its 7128 bytes are exactly the raster.

Sound is signed 8-bit, straight out of Paula.  chant is nothing but samples.
The four instruments open with six 12-byte entries -- start offset, length in
words, loop offset, loop length -- and the entries tile the file exactly, so
one sample per distinct start is the whole of it.  Nothing in the data gives a
sample rate: the Amiga sets a period per note, so RATE below is a listenable
choice, not a fact recovered from the file.

big_dung and big_city hold the two view windows, and neither carries a header:
the block structure lives in the loaders, which are overlay nodes inside the
crunched executable.  Decrypt it with tools/amiga_decrypt.py and the loaders
read as a straight run of decode(buffer, length) calls, so the block sizes are
literals in the code.  They are transcribed into DUNG_BLOCKS and CITY_BLOCKS
below and both add up to the byte, 30304 and 136000.

Every piece is four bitplanes stored plane-major, the same as a picture.  The
widths are not in the file either.  Four of them are: the loader builds
graphics.library BitMaps for the wall fronts, giving 96x83, 64x53, 48x32 and
32x17.  The rest were recovered by trying every divisor of the plane size and
keeping the one whose adjacent rows differ least -- a wrong width shears the
image and the score falls apart.  That method reproduces all four known fronts
exactly, which is why it is trusted for the others; the two it got wrong on
its own (240 and 480 bytes, where a six-row candidate wins by being too short
to disagree with itself) were settled by rendering the alternatives.

Three pieces stay ambiguous and are marked so: the 24-byte ones are either
8x6 or 16x3 and nothing in the data decides it.  8x6 is used, to sit with the
16x7 and 32x7 pieces beside them.

big_city also opens with a sixteen-word palette, which big_dung does not --
the dungeon borrows dung_blank's.

Still unsolved: icon0 to icon4, which carry a width and height that does not
divide their length, and eight blocks at the end of big_city -- four of 9480
bytes and four of 14656.  Those eight are not pictures: the loader asks for
them with the allocator's flag 1 while every buffer it draws from is asked for
with flag 2, MEMF_CHIP, and nothing outside chip memory can reach the blitter
or the display.  They are written out as .bin.  Their shape is regular -- eight
byte records, and in the larger blocks the second word is the first one's
complement about two thirds of the time -- but what reads them is in another
overlay node and is not chased down here.
"""
import os, struct, sys, zlib

from bt_huffman import decompress as unhuff

RATE = 11025                      # see the note above; not from the data
PIC_W, PIC_H, PIC_PLANES = 112, 88, 4
SCREEN = (320, 200, 5)
PANEL = (144, 99, 4)
PIC_BYTES = PIC_W // 8 * PIC_H * PIC_PLANES          # 0x1340, as on the ST

CITY = ("bi1", "bi2", "BI3", "bi4", "BI5", "BI6", "BI7", "BI9")
INSTRUMENTS = ("drums", "panflu", "harp", "trumpet")

# The decode() sizes in the big_dung loader, in the order it calls them.  Two
# wall sets of four distances, then the side pieces: two runs of seven and two
# of six, and a last group of small ones.
DUNG_BLOCKS = ([0xF90, 0x6A0, 0x300, 0x110] * 2 +
               [0x2C8, 0x530, 0x198, 0xF0, 0x80, 0x468, 0x1E0] * 2 +
               [0x530, 0x198, 0xF0, 0x80, 0x468, 0x1E0] * 2 +
               [0x38, 0x70, 0x38, 0x18, 0x18, 0x18] * 2)

# size -> (bytes per row, rows); four planes, plane-major.  The first four are
# the loader's own BitMap structs, the rest are measured -- see the note above.
DUNG_GEOM = {3984: (12, 83), 1696: (8, 53), 768: (6, 32), 272: (4, 17),
             712: (2, 89), 1328: (4, 83), 408: (2, 51), 240: (2, 30),
             128: (2, 16), 1128: (6, 47), 480: (4, 30),
             56: (2, 7), 112: (4, 7), 24: (1, 6)}
AMBIGUOUS = {24}                          # 8x6 or 16x3; nothing decides it

CITY_PALETTE = 32                         # sixteen words, read on its own
CITY_PICTURES = (16, 0x9A0, (14, 44))     # count, bytes, (bpr, rows)
CITY_OTHER = ((4, 0x2508), (4, 0x3940))   # not pictures; see the note above


# ---- the RLE layer --------------------------------------------------------

def unrle(b, limit=None):
    out = bytearray()
    i = 0
    while i < len(b) and (limit is None or len(out) < limit):
        c = b[i]
        i += 1
        if c & 0x80:
            n = c & 0x7F
            out += b[i:i + n]
            i += n
        else:
            if i >= len(b):
                break
            out += bytes([b[i]]) * c
            i += 1
    return bytes(out)


# ---- output ---------------------------------------------------------------

def chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + \
           struct.pack(">I", zlib.crc32(tag + data))


def write_png(path, rows, scale):
    lines = []
    for r in rows:
        line = bytearray()
        for red, green, blue in r:
            line += bytes([red, green, blue]) * scale
        for _ in range(scale):
            lines.append(line)
    raw = b"".join(b"\0" + bytes(l) for l in lines)
    hdr = struct.pack(">IIBBBBB", len(rows[0]) * scale, len(lines), 8, 2, 0, 0, 0)
    with open(path, "wb") as f:
        f.write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", hdr) +
                chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def planar_png(path, data, palette, w, h, planes, scale=2):
    """One whole plane after another, and each palette word is 0x0RGB."""
    bpr = w // 8
    rgb = [(((c >> 8) & 15) * 17, ((c >> 4) & 15) * 17, (c & 15) * 17) for c in palette]
    rows = []
    for y in range(h):
        px = [0] * w
        for p in range(planes):
            o = p * h * bpr + y * bpr
            for i in range(bpr):
                v = data[o + i]
                if v:
                    for b in range(8):
                        if v >> (7 - b) & 1:
                            px[i * 8 + b] |= 1 << p
        rows.append([rgb[v] for v in px])
    write_png(path, rows, scale)


def mono_png(path, data, w, scale=1):
    bpr = w // 8
    rows = []
    for y in range(len(data) // bpr):
        line = []
        for i in range(bpr):
            v = data[y * bpr + i]
            for b in range(8):
                line.append((255, 255, 255) if v >> (7 - b) & 1 else (0, 0, 0))
        rows.append(line)
    write_png(path, rows, scale)


def write_wav(path, samples, rate=RATE):
    """Paula's signed bytes; WAV wants them biased to unsigned."""
    pcm = bytes((s + 128) & 0xFF for s in samples)
    hdr = (b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt " +
           struct.pack("<IHHIIHH", 16, 1, 1, rate, rate, 1, 8) +
           b"data" + struct.pack("<I", len(pcm)))
    with open(path, "wb") as f:
        f.write(hdr + pcm)


# ---- the resources --------------------------------------------------------

def palette(raw, n):
    return [struct.unpack_from(">H", raw, 2 * i)[0] for i in range(n)]


def picture(path, raw):
    """Sixteen palette words, then 112x88 in four planes, RLE compressed."""
    planar_png(path, unrle(raw[32:], PIC_BYTES), palette(raw, 16),
               PIC_W, PIC_H, PIC_PLANES)


def do_pictures(boot, out, log):
    d = open(os.path.join(boot, "bards_data/pics"), "rb").read()
    n = struct.unpack_from(">I", d)[0] // 4
    offs = [struct.unpack_from(">I", d, 4 * i)[0] for i in range(n)] + [len(d)]
    os.makedirs(os.path.join(out, "pics"), exist_ok=True)
    extra = 0
    for i in range(n):
        raw = unhuff(d[offs[i]:offs[i + 1]])
        picture(os.path.join(out, "pics", "pic%02d.png" % i), raw)
        if len(unrle(raw[32:])) > PIC_BYTES:
            extra += 1
    log("pics: %d pictures, %d of them carrying animation frames after the "
        "first that are left undecoded" % (n, extra))

    os.makedirs(os.path.join(out, "city"), exist_ok=True)
    for name in CITY:
        raw = unhuff(open(os.path.join(boot, "bards_data/CITY", name), "rb").read())
        picture(os.path.join(out, "city", "%s.png" % name.lower()), raw)
    log("city: %d building pictures" % len(CITY))

    raw = unhuff(open(os.path.join(boot, "bards_data/dung_blank"), "rb").read())
    picture(os.path.join(out, "dung_blank.png"), raw)

    raw = unhuff(open(os.path.join(boot, "bards_data/control_panel"), "rb").read())
    planar_png(os.path.join(out, "control_panel.png"), raw[32:], palette(raw, 16), *PANEL)

    for name, stem in (("title", "title"), ("bards_data/bard_screen", "bard_screen")):
        raw = unrle(unhuff(open(os.path.join(boot, name), "rb").read()))
        planar_png(os.path.join(out, "%s.png" % stem), raw[64:], palette(raw, 32),
                   *SCREEN, scale=1)
    log("screens: title, bard_screen, control_panel, dung_blank")


def do_sounds(boot, out, log):
    os.makedirs(out, exist_ok=True)
    raw = unhuff(open(os.path.join(boot, "bards_data/chant"), "rb").read())
    write_wav(os.path.join(out, "chant.wav"),
              [b - 256 if b > 127 else b for b in raw])
    total = 1
    for name in INSTRUMENTS:
        raw = unhuff(open(os.path.join(boot, "bards_data", name), "rb").read())
        seen = []
        for i in range(6):
            start, words, _, _ = struct.unpack_from(">IHIH", raw, i * 12)
            if (start, words) in seen:
                continue
            seen.append((start, words))
            body = raw[start:start + words * 2]
            write_wav(os.path.join(out, "%s%d.wav" % (name, len(seen) - 1)),
                      [b - 256 if b > 127 else b for b in body])
        total += len(seen)
        log("%s: %d distinct sample%s of its six table entries"
            % (name, len(seen), "" if len(seen) == 1 else "s"))
    log("sounds: %d wav files" % total)


def do_views(boot, out, log):
    """big_dung and big_city: the dungeon and city view pieces."""
    os.makedirs(os.path.join(out, "dungeon"), exist_ok=True)
    raw = unhuff(open(os.path.join(boot, "bards_data/big_dung"), "rb").read())
    if sum(DUNG_BLOCKS) != len(raw):
        raise SystemExit("big_dung is %d bytes, the loader accounts for %d"
                         % (len(raw), sum(DUNG_BLOCKS)))
    # the dungeon has no palette of its own, so it borrows the one in front of
    # dung_blank, which is the picture it draws these over
    pal = palette(unhuff(open(os.path.join(boot, "bards_data/dung_blank"), "rb").read()), 16)
    at, odd = 0, 0
    for i, n in enumerate(DUNG_BLOCKS):
        bpr, rows = DUNG_GEOM[n]
        odd += n in AMBIGUOUS
        planar_png(os.path.join(out, "dungeon", "piece%02d_%dx%d%s.png"
                                % (i, bpr * 8, rows, "_unsure" if n in AMBIGUOUS else "")),
                   raw[at:at + n], pal, bpr * 8, rows, 4)
        at += n
    log("big_dung: %d wall pieces, %d of them at a width that is not certain"
        % (len(DUNG_BLOCKS), odd))

    os.makedirs(os.path.join(out, "city_view"), exist_ok=True)
    raw = unhuff(open(os.path.join(boot, "bards_data/big_city"), "rb").read())
    count, n, (bpr, rows) = CITY_PICTURES
    total = CITY_PALETTE + count * n + sum(c * s for c, s in CITY_OTHER)
    if total != len(raw):
        raise SystemExit("big_city is %d bytes, the loader accounts for %d"
                         % (len(raw), total))
    pal = palette(raw, 16)
    at = CITY_PALETTE
    for i in range(count):
        planar_png(os.path.join(out, "city_view", "front%02d.png" % i),
                   raw[at:at + n], pal, bpr * 8, rows, 4)
        at += n
    log("big_city: %d building fronts at %dx%d, behind a sixteen-word palette"
        % (count, bpr * 8, rows))
    os.makedirs(os.path.join(out, "unsolved"), exist_ok=True)
    for c, s in CITY_OTHER:
        for i in range(c):
            open(os.path.join(out, "unsolved", "big_city_%d_%d.bin" % (s, i)),
                 "wb").write(raw[at:at + s])
            at += s
    log("big_city: %d blocks the loader keeps out of chip memory left as .bin"
        % sum(c for c, _ in CITY_OTHER))


def do_unsolved(boot, out, log):
    os.makedirs(out, exist_ok=True)
    for name in ("icon0", "icon1", "icon2", "icon3", "icon4"):
        raw = unhuff(open(os.path.join(boot, "bards_data", name), "rb").read())
        open(os.path.join(out, "%s.bin" % name), "wb").write(raw)
    log("unsolved: icon0 to icon4, whose width and height do not divide their length")


def main(boot, out):
    lines = []
    log = lines.append
    do_pictures(boot, out, log)
    do_sounds(boot, os.path.join(out, "sound"), log)
    do_views(boot, out, log)
    do_unsolved(boot, os.path.join(out, "unsolved"), log)
    for l in lines:
        print("  " + l)
    print("\n-> %s" % out)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("amiga_res.py <boot-dir> <outdir>")
    main(sys.argv[1], sys.argv[2])
