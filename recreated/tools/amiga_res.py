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

Not solved here, and written out as .bin rather than guessed at: big_city,
big_dung and icon0 to icon4.  big_dung is 96-pixel-wide one-bit wall art --
render it as a mono strip and the brickwork is plain to see -- but nothing in
the bytes marks where one piece ends and the next begins, and the icons carry
a four-byte width and height that does not divide their length.  Those need
the Amiga executable, which is crunched.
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


def do_unsolved(boot, out, log):
    os.makedirs(out, exist_ok=True)
    for name in ("big_city", "big_dung", "icon0", "icon1", "icon2", "icon3", "icon4"):
        raw = unhuff(open(os.path.join(boot, "bards_data", name), "rb").read())
        open(os.path.join(out, "%s.bin" % name), "wb").write(raw)
    # big_dung is plainly 96-pixel one-bit wall art, so show it even though
    # where one piece stops and the next starts is still unknown.
    raw = unhuff(open(os.path.join(boot, "bards_data/big_dung"), "rb").read())
    mono_png(os.path.join(out, "big_dung_strip.png"), raw, 96)
    log("unsolved: 7 files written as .bin, plus big_dung as a mono strip")


def main(boot, out):
    lines = []
    log = lines.append
    do_pictures(boot, out, log)
    do_sounds(boot, os.path.join(out, "sound"), log)
    do_unsolved(boot, os.path.join(out, "unsolved"), log)
    for l in lines:
        print("  " + l)
    print("\n-> %s" % out)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("amiga_res.py <boot-dir> <outdir>")
    main(sys.argv[1], sys.argv[2])
