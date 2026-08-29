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
an ST picture into.  A zero byte ends the stream, and what follows it is not
RLE at all: it is the picture's animation, which is why unrle returns how many
source bytes it ate.

Planar.  Amiga order, one whole plane after another, not the ST's word
interleave.  Pictures are 112x88 in four planes behind a sixteen-word palette,
the same 112x88 the ST draws.  title and bard_screen are 320x200 in five
behind a thirty-two-word one.  control_panel is 144x99 in four and is not RLE
compressed at all -- its 7128 bytes are exactly the raster.

Animation.  44 of the 55 pictures carry one, and it is the same patch format
the icons use -- up to four channels, each a word length then that many bytes.
A channel is frames of {word tick count; records of a 16-bit offset and four
bytes, one per plane for planes 0 to 3; an offset with its top bit set ends the
frame}, and a tick count of 0xffff ends the channel.  The four bytes are XORed
in, so the frames are deltas and the last one puts the picture back.

The offsets address the screen, not the picture: row times 40 plus column, and
they land in columns 2 to 15, which is exactly the 112 pixels of a picture at
x=16.  The row origin is 15, taken from the Atari, whose blit_view_to_screen
copies 88 rows to screen_base + 0x968 -- row 15, byte 8 of a 160-byte row,
which is the same x=16.  A handful of patches in four pictures reach row 103,
one below the picture, and are clipped here.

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

icon0 to icon4 are the five spell indicators down the right of the control
panel: a flame, a carpet, a compass, an eye and a shield.  Their first four
bytes are not a width and a height, which is what made them look wrong -- the
first word is a byte offset to the animation behind the picture, or 4 when
there is none, and the second is the height.  The picture itself starts at
byte 4 and the rest of its shape is in the executable, as an array of Intuition
Image structs: position, size, and depth 5.  A second array beside it repeats
each one with PlanePick 0 and PlaneOnOff 30, which is how the game erases an
icon -- a solid rectangle of colour 30.

Every pixel in all five sits in colours 16 to 31, because plane 4 is the icon's
rectangular silhouette and is the same on every row.  So the palette is the
control panel's sixteen words read through colour & 15, and rendering them any
other way gives the flat washes that had these filed as unsolved.

Three of them animate, and they are exactly the three that should: the flame,
the carpet and the eye.  The animation is a patch list against the screen, not
against the picture.  A frame is a tick count, then records of a 16-bit byte
offset into the 320-wide five-plane screen -- row times 40 plus column -- and
four bytes, one for each of planes 0 to 3; plane 4 is never touched because it
does not vary.  The player reads each screen byte, XORs the patch byte in and
writes it back, so the frames are deltas and the last one takes the icon back
to where it started, which is what makes the loop seamless.  Writing them
instead of XORing paints most of the icon in colour 16, which is the mistake
worth naming.  Any offset with its top bit set ends a frame's records, and a
frame whose tick count is 0xffff ends the animation.  All three files parse to their last byte and every
patch lands inside the icon's own box on screen.  The eye holds for 25 ticks
and then blinks in five, the carpet ripples in 2, 3, 3, 2, and the flame runs
four frames a tick apart.

big_city's other eight blocks are the perspective side walls, and they are the
one thing here that is not a plain bitmap.  Four hold six slices and four hold
eight, one slice per depth, and each slice is two halves: the left wall and
the right, mirrored about the middle of the 112-pixel window.  The drawing
code is the big_city node's hunk 3 at +0x9aa, and the tables it reads are all
in that node's data hunk:

  +0x00  twenty longs and +0x70 four more: the loaded blocks
  +0x80  nine word offsets, the start of each slice within a block
  +0x92  eight records of seven longs.  The first four are the left half's
         rectangle -- x0, y0, x1, y1, with the x values 16 too high and the y
         values 15 too high -- the next two are the right half's x values, and
         the seventh is where the right half starts, in words.

A half is (x1>>4) - (x0>>4) + 1 words wide, y1 - y0 + 1 rows tall and four
planes, and the planes are interleaved by row rather than stored one after
another.  That is what settles it: every one of the eight slices comes to
exactly the size the offset table gives it, left half plus right half, and the
right half begins at exactly the halfway point the seventh long names.

The destination is not the screen but the 112x88 view buffer, addressed as
seven words a row -- the code walks four plane pointers 0x4d0 apart, which is
14 bytes by 88 rows.  Reading these as one bitmap was never going to work: a
slice is a rectangle whose size changes with depth, and the block is a stack
of eight of them.

Still unsolved: nothing here.
"""
import os, struct, sys, zlib

from bt_huffman import decompress as unhuff

RATE = 11025                      # see the note above; not from the data
PIC_W, PIC_H, PIC_PLANES = 112, 88, 4
SCREEN = (320, 200, 5)
PANEL = (144, 99, 4)
PIC_BYTES = PIC_W // 8 * PIC_H * PIC_PLANES          # 0x1340, as on the ST
PIC_TOP, PIC_LEFT = 15, 2                 # where the Atari blits it too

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

# The Intuition Image array in the executable: (LeftEdge, TopEdge, Width,
# Height).  Depth is 5 for all of them and the row is always four bytes.
ICONS = ((138, 10, 17, 23), (136, 34, 27, 21), (133, 56, 30, 25),
         (137, 83, 22, 15), (135, 101, 25, 21))
ICON_PLANES, ICON_BPR = 5, 4
SCREEN_BPR = 40                           # the 320-wide screen the patches address

CITY_PALETTE = 32                         # sixteen words, read on its own
CITY_PICTURES = (16, 0x9A0, (14, 44))     # count, bytes, (bpr, rows)
CITY_OTHER = ((4, 0x2508, 6), (4, 0x3940, 8))   # count, bytes, slices each

# From the big_city node's data hunk: slice starts, in words, and the eight
# seven-long geometry records.  Transcribed rather than read at run time,
# because they live in an overlay of the crunched executable.
CITY_SLICE = (0x0, 0x190, 0x350, 0x620, 0x998, 0xdb8, 0x1268, 0x15e8, 0x1a38)
CITY_RECT = ((0x28, 0x2b, 0x3d, 0x43, 0x53, 0x68, 0xc8),
             (0x23, 0x29, 0x3b, 0x44, 0x55, 0x6d, 0xe0),
             (0x1d, 0x28, 0x3a, 0x45, 0x56, 0x74, 0x168),
             (0x18, 0x24, 0x37, 0x48, 0x59, 0x79, 0x1bc),
             (0x11, 0x1f, 0x34, 0x4a, 0x5c, 0x7f, 0x210),
             (0x11, 0x1c, 0x31, 0x4d, 0x5f, 0x7f, 0x258),
             (0x11, 0x18, 0x2e, 0x4f, 0x63, 0x7f, 0x1c0),
             (0x11, 0x11, 0x25, 0x55, 0x6a, 0x7f, 0x228))


def slice_shape(n):
    """(left x0, right x0, words wide, rows) for slice n."""
    r = CITY_RECT[n]
    x0, y0, x1, y1 = r[0] - 0x10, r[1] - 0x0F, r[2] - 0x10, r[3] - 0x0F
    return x0, r[4] - 0x10, (x1 >> 4) - (x0 >> 4) + 1, y1 - y0 + 1


def interleaved_png(path, data, pal, words, rows):
    """Four planes, interleaved a row at a time -- not plane-major."""
    rgb = [(((c >> 8) & 15) * 17, ((c >> 4) & 15) * 17, (c & 15) * 17) for c in pal]
    out = []
    for y in range(rows):
        px = [0] * (words * 16)
        for p in range(4):
            o = y * words * 2 * 4 + p * words * 2
            for i in range(words * 2):
                v = data[o + i]
                if v:
                    for b in range(8):
                        if v >> (7 - b) & 1:
                            px[i * 8 + b] |= 1 << p
        out.append([rgb[v] for v in px])
    write_png(path, out, 2)


# ---- the RLE layer --------------------------------------------------------

def unrle(b):
    """As at hunk 9 +0x1f20: a zero byte ends it.

    Returns the data and how many source bytes went into it, the terminator
    included, because the animation begins at the byte after.
    """
    out = bytearray()
    i = 0
    while i < len(b) and b[i]:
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
    return bytes(out), i + 1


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
    planar_png(path, unrle(raw[32:])[0], palette(raw, 16),
               PIC_W, PIC_H, PIC_PLANES)


def channels(rest):
    """Up to four animation channels: a word length, then that many bytes."""
    out, at = [], 0
    for _ in range(4):
        if at + 2 > len(rest):
            break
        n = struct.unpack_from(">H", rest, at)[0]
        if n:
            out.append(rest[at + 2:at + 2 + n])
        at += 2 * (((n + 1) >> 1) + 1)
    return out


def patch_frames(s, canvas, top, left, rows, cols):
    """Walk one channel, XORing each frame's patches into canvas[row][plane]."""
    at = 0
    while at + 2 <= len(s):
        ticks = struct.unpack_from(">H", s, at)[0]
        at += 2
        if ticks & 0x8000:                           # the end of the channel
            return
        while at + 6 <= len(s):
            off = struct.unpack_from(">H", s, at)[0]
            if off & 0x8000:                         # the end of this frame
                at += 2
                break
            row, col = divmod(off, SCREEN_BPR)
            row -= top
            col -= left
            if 0 <= row < rows and 0 <= col < cols:
                for p in range(4):
                    canvas[row][p][col] ^= s[at + 2 + p]
            at += 6
        yield ticks


def do_pictures(boot, out, log):
    d = open(os.path.join(boot, "bards_data/pics"), "rb").read()
    n = struct.unpack_from(">I", d)[0] // 4
    offs = [struct.unpack_from(">I", d, 4 * i)[0] for i in range(n)] + [len(d)]
    os.makedirs(os.path.join(out, "pics"), exist_ok=True)
    anim_dir = os.path.join(out, "pics", "anim")
    os.makedirs(anim_dir, exist_ok=True)
    moving = total = 0
    bpr = PIC_W // 8
    for i in range(n):
        raw = unhuff(d[offs[i]:offs[i + 1]])
        pal = palette(raw, 16)
        rgb = [(((c >> 8) & 15) * 17, ((c >> 4) & 15) * 17, (c & 15) * 17)
               for c in pal]
        body = raw[32:]
        pic, used = unrle(body)
        planar_png(os.path.join(out, "pics", "pic%02d.png" % i), pic, pal,
                   PIC_W, PIC_H, PIC_PLANES)
        chans = channels(body[used + (used & 1):])
        if not chans:
            continue
        moving += 1
        for c, s in enumerate(chans):
            canvas = [[bytearray(pic[p * bpr * PIC_H + y * bpr:
                                     p * bpr * PIC_H + (y + 1) * bpr])
                       for p in range(4)] for y in range(PIC_H)]
            for k, ticks in enumerate(
                    patch_frames(s, canvas, PIC_TOP, PIC_LEFT, PIC_H, bpr), 1):
                rows = []
                for y in range(PIC_H):
                    line = []
                    for x in range(PIC_W):
                        v = 0
                        for p in range(4):
                            if canvas[y][p][x >> 3] >> (7 - (x & 7)) & 1:
                                v |= 1 << p
                        line.append(rgb[v])
                    rows.append(line)
                write_png(os.path.join(anim_dir, "pic%02d_ch%d_frame%02d_%dticks.png"
                                       % (i, c, k, ticks)), rows, 2)
                total += 1
    log("pics: %d pictures, %d of them animated, %d frames in all"
        % (n, moving, total))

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
        raw = unrle(unhuff(open(os.path.join(boot, name), "rb").read()))[0]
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
    total = CITY_PALETTE + count * n + sum(c * s for c, s, _ in CITY_OTHER)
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
    os.makedirs(os.path.join(out, "city_walls"), exist_ok=True)
    walls = 0
    for count, size, nslice in CITY_OTHER:
        for k in range(count):
            blk = raw[at:at + size]
            at += size
            for n in range(nslice):
                lx, rx, w, h = slice_shape(n)
                half = w * 2 * h * 4
                base = CITY_SLICE[n] * 2
                for side, o, x in (("l", base, lx), ("r", base + half, rx)):
                    interleaved_png(
                        os.path.join(out, "city_walls",
                                     "wall%d_%02d_depth%d_%s_x%d.png"
                                     % (size, k, n, side, x)),
                        blk[o:o + half], pal, w, h)
                    walls += 1
    log("big_city: %d wall slices, %d depths on the wide blocks and %d on the "
        "narrow, each a left and a right half" % (walls, 8, 6))


def do_icons(boot, out, log):
    """The five spell indicators, and the three of them that animate."""
    os.makedirs(out, exist_ok=True)
    pal = palette(unhuff(open(os.path.join(boot, "bards_data/control_panel"), "rb").read()), 16)
    rgb = [(((c >> 8) & 15) * 17, ((c >> 4) & 15) * 17, (c & 15) * 17) for c in pal]
    moving = 0
    for i, (left, top, w, h) in enumerate(ICONS):
        raw = unhuff(open(os.path.join(boot, "bards_data", "icon%d" % i), "rb").read())
        anim, stated = struct.unpack_from(">HH", raw)
        if stated != h:
            raise SystemExit("icon%d says it is %d tall, the Image struct says %d"
                             % (i, stated, h))
        img = raw[4:4 + ICON_BPR * h * ICON_PLANES]

        # the picture is byte aligned in its own data but drawn at LeftEdge, and
        # the patches are screen aligned, so both live on a shifted canvas
        shift = left & 7
        wide = ICON_BPR + 1                           # 133 + 30 crosses a fifth byte
        canvas = [[bytearray(wide) for _ in range(4)] for _ in range(h)]
        for y in range(h):
            for p in range(4):
                o = p * ICON_BPR * h + y * ICON_BPR
                v = int.from_bytes(img[o:o + ICON_BPR], "big") << (wide * 8 - 32)
                canvas[y][p][:] = (v >> shift).to_bytes(wide, "big")

        def draw(path):
            rows = []
            for y in range(h):
                line = []
                for x in range(shift, shift + w):
                    v = 0
                    for p in range(4):
                        if canvas[y][p][x >> 3] >> (7 - (x & 7)) & 1:
                            v |= 1 << p
                    line.append(rgb[v])
                rows.append(line)
            write_png(path, rows, 3)

        draw(os.path.join(out, "icon%d.png" % i))
        if anim > 4:
            n = 0
            for n, ticks in enumerate(
                    patch_frames(raw[anim:], canvas, top, left >> 3, h, wide), 1):
                draw(os.path.join(out, "icon%d_frame%d_%dticks.png" % (i, n, ticks)))
            moving += 1
            log("icon%d: %dx%d at (%d,%d), and %d animation frames"
                % (i, w, h, left, top, n))
        else:
            log("icon%d: %dx%d at (%d,%d), still" % (i, w, h, left, top))
    log("icons: 5 spell indicators, %d of them animated" % moving)


def main(boot, out):
    lines = []
    log = lines.append
    do_pictures(boot, out, log)
    do_sounds(boot, os.path.join(out, "sound"), log)
    do_views(boot, out, log)
    do_icons(boot, os.path.join(out, "icons"), log)
    for l in lines:
        print("  " + l)
    print("\n-> %s" % out)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("amiga_res.py <boot-dir> <outdir>")
    main(sys.argv[1], sys.argv[2])
