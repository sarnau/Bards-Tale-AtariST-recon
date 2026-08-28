#!/usr/bin/env python3
"""Turn the Macintosh port's packed resources into PNGs, WAVs and text.

    mac_res.py <Data-dir> <outdir>

The Mac disk needs no unpacking of its own -- Data/ is already plain files --
so this starts where the Amiga tool does, at the compression.

Huffman first, the codec every port shares; bt_huffman.py has it.  Then, where
the Amiga has its own run-length scheme, the Mac uses PackBits: a control byte
under 128 introduces that many plus one literal bytes, over 128 repeats the
next byte 257 minus n times, and 128 exactly is skipped.  Start settles that
it really is PackBits -- it unpacks to 21888 bytes, which is 512x342 to the
byte, one whole Macintosh screen.

Graphics are one bit deep and a set bit is black.

The 63 pictures in the images container are two bitmaps each, a picture and
the mask that goes with it, and the layout is not guesswork -- it is what the
Macintosh code does.  CODE 6 "interfac" opens images, seeks to the entry
through the offset table, Huffman-decodes it into one buffer, and then:

    63e:  movel %a5@(-14120),%d0     the decompressed buffer
    642:  addql #2,%d0               skip two bytes
    646:  addqw #8,%a5@(-24150)      width 216 -> 224 for the unpack
    650:  jsr %a5@(426)              unpack the picture, returns the next source
    664:  jsr %a5@(426)              unpack the mask

and that unpacker, CODE 1 at 0x334a, computes rowBytes as ((width+7)/8 + 1) &
~1 and then calls _UnpackBits (trap A8D0) once per row.

Per row is the whole point.  _UnpackBits stops when it has produced rowBytes,
so a run that would spill past the end of a row is cut off there and the rest
of it thrown away.  Decoding the entry as one continuous PackBits stream --
which is what this tool did at first -- keeps those runs, and every row after
the first spill is displaced.  The pictures come out recognisable and wrong,
which is worse than obviously broken.

So: skip two bytes, then 185 rows of 28, then 185 more for the mask.  The rows
hold 224 pixels but the BitMap that draws them, built at CODE 1 0x2656, has
bounds.right = 216, so the last eight are stored and never shown; the pictures
here are written at 216.

Start is the reason the mistake survived as long as it did.  No run in it
crosses a row, so decoding it as one stream and decoding it row by row give
the same 21888 bytes, and it renders perfectly either way -- which looked like
proof that the continuous reading was right.

Past the mask each entry carries its animation: four independent patch lists,
because CODE 6 0x678 loops the reader four times and CODE 6 0x480 ticks four
countdowns.  A list is a count byte and then that many frames, and a frame is

    byte   duration, times six -- the countdown at 0x4fa
    word   how many patches go to the picture
    word   how many go to the mask
    then that many patches, each a word of 3 bits length-1 and 13 bits offset
           followed by that many bytes

and the patcher at 0x3e6 does nothing but BlockMove those bytes over the
buffer at that offset.  Frames patch cumulatively and the list loops.  So the
four lists animate four separate parts of one picture at their own speeds; the
frames written here apply each list to the base picture on its own, which is
the only way to show one list at a time.  All 63 entries parse to the last
byte, 1252 frames and 49465 patches, and no offset lands outside the 5180-byte
buffer.

Sound is unsigned 8-bit, centred on 128, where the Amiga's is signed.  Both
Chant and Harp decode to clean PCM for their whole length -- Harp's amplitude
even decays the way a plucked string does -- but each stream ends exactly on
the bit count in its header while holding fewer bytes than the header's first
figure claims: 18176 of 27576, and 12032 of 31104.  What comes out is sound
all the way to the last sample, so it is written as it is.  As on the Amiga,
nothing in the data gives a sample rate.

bigpic is not a picture.  It is a stub file of the game's own function names --
get_current_drive_num, bard_screen_draw, uncompress_buf, vro_cpyfm, make_night,
flip_city, reset_dung_clr -- shipped by accident, and worth more to this
project than any of the artwork.  It is written out as text.

The ten banks -- Walls, Sides, Fronts, Fronts1, Sky, Plain, DWalls, Portals,
Faces, Icons -- hold the view pieces, each bank several sprites of different
sizes, unpacked one after another out of one stream by the same per-row
_UnpackBits.  How big each one is is not in the file; it is in a table in the
application's A5 globals, which mac_a5.py rebuilds from the %A5Init segment.
CODE 1 reads those tables two ways, and which a bank gets depends on which
loader it goes through:

    0x340a   32-byte records, width = (v[+4]+1)*4, height = v[+6]+1,
             sprites unpacked from the last index down to the first
    0x34d0    4-byte records, width = (v[+0]+1)*2, height = v[+2]+1,
             sprites unpacked from the first index up

Both then unpack (width+7)/8 bytes a row -- see row_len below for why that is
not the same as the BitMap's rowBytes, and what goes wrong if you use the
other one.

What says the tables and the orders are right, rather than merely plausible,
is that with those sizes not one row in any of the ten banks truncates a run,
and every bank consumes its file to the last byte.  A wrong width shows up
immediately: _UnpackBits swallows the run it cut, the source drifts, and the
rest of the bank turns to noise.  Walls comes out as nine pieces from 96x39 up
to 48x166, the dungeon wall at each depth, and Sides, Fronts and Faces are the
same idea.
"""
import os, shutil, struct, sys

from amiga_res import write_png, write_wav
from bt_huffman import decompress, header
from mac_a5 import globals_of

SCREEN = (512, 342)                       # one Macintosh screen, to the byte
PIC_W, PIC_H = 216, 185                   # bounds.right/bottom, CODE 1 0x2656
PITCH = 28                                # rowBytes; rows hold 224, 216 are drawn
PIC_SKIP = 2                              # the addql #2 in CODE 6 0x642

# Already plain in the file; the ST and Amiga pack these.  city.path and
# city.name are the two 900-byte planes of the city map -- g_city_map and
# g_city_map2 in the recreated Atari sources -- padded here to 1024 each.  The
# Atari keeps both in one CITY.PAT stream and reads 900 twice; the Amiga splits
# them into CITY/city.path and CITY/city.name and packs each on its own.  All
# three hold the same bytes: both planes are identical across the Atari, the
# Amiga and the Macintosh, as are levs and items.
UNCOMPRESSED = ("levs", "items", "city.name", "city.path")
SOUND = ("Chant", "Harp")
# name -> (A5 offset of the size table, sprite count, which loader).
# "down" is CODE 1 0x340a with 32-byte records; "up" is 0x34d0 with 4-byte ones.
BANKS = {
    "Fronts1": (-7094, 1, "down"),
    "Sky":     (-8194, 1, "down"),
    "Plain":   (-8194, 1, "down"),
    "Fronts":  (-7350, 8, "down"),
    "Walls":   (-8142, 9, "down"),
    "Sides":   (-7802, 13, "down"),
    "Portals": (-6966, 9, "up"),
    "Faces":   (-6692, 5, "up"),
    "DWalls":  (-6562, 10, "up"),
    "Icons":   (-7062, 5, "up"),
}


def unpack_rows(b, at, rowbytes, rows):
    """_UnpackBits once per row, which is what CODE 1 0x334a does.

    Each row stops at rowbytes even if a run wanted to carry on, and the rest
    of that run is dropped -- decoding the rows as one stream instead is what
    made the pictures come out sheared.
    """
    out = bytearray()
    for _ in range(rows):
        end = len(out) + rowbytes
        while len(out) < end and at < len(b):
            c = b[at]
            at += 1
            if c < 128:
                out += b[at:at + c + 1]
                at += c + 1
            elif c > 128:
                out += bytes([b[at]]) * (257 - c)
                at += 1
            del out[end:]
    return bytes(out), at


def unpackbits(b, limit=None):
    out = bytearray()
    i = 0
    while i < len(b) and (limit is None or len(out) < limit):
        n = b[i]
        i += 1
        if n < 128:
            out += b[i:i + n + 1]
            i += n + 1
        elif n > 128:
            if i >= len(b):
                break
            out += bytes([b[i]]) * (257 - n)
            i += 1
    return bytes(out)


def mono_png(path, data, w, h=None, scale=1, pitch=None):
    """One bit deep, and a set bit is black -- the Macintosh way round.

    pitch is the row stride in bytes when it is wider than the picture, as it
    is for the images entries: 28 bytes carrying 216 pixels.
    """
    bpr = pitch or w // 8
    if h is None:
        h = len(data) // bpr
    rows = []
    for y in range(h):
        line = []
        for x in range(w):
            k = y * bpr + (x >> 3)
            v = data[k] if k < len(data) else 0
            line.append((0, 0, 0) if v >> (7 - (x & 7)) & 1 else (255, 255, 255))
        rows.append(line)
    write_png(path, rows, scale)


def load(path, partial=False):
    return unpackbits(decompress(open(path, "rb").read(), partial=partial))


def animation(b, at):
    """The four patch lists that follow a picture and its mask."""
    lists = []
    for _ in range(4):
        count = b[at]
        at += 1
        frames = []
        for _ in range(count):
            ticks = b[at] * 6
            at += 1
            npic = struct.unpack_from(">H", b, at)[0]
            nmask = struct.unpack_from(">H", b, at + 2)[0]
            at += 4
            patches = []
            for i in range(npic + nmask):
                w = struct.unpack_from(">H", b, at)[0]
                at += 2
                n = ((w >> 13) & 7) + 1
                patches.append((i >= npic, w & 0x1FFF, b[at:at + n]))
                at += n
            frames.append((ticks, patches))
        lists.append(frames)
    return lists, at


def do_pictures(data, out, log):
    d = open(os.path.join(data, "images"), "rb").read()
    n = struct.unpack_from(">I", d)[0] // 4
    offs = [struct.unpack_from(">I", d, 4 * i)[0] for i in range(n)] + [len(d)]
    os.makedirs(os.path.join(out, "images"), exist_ok=True)
    anim = os.path.join(out, "images", "anim")
    os.makedirs(anim, exist_ok=True)
    frames = patches = 0
    for i in range(n):
        b = decompress(d[offs[i]:offs[i + 1]])
        at = PIC_SKIP
        planes = []
        for what in ("", "_mask"):
            plane, at = unpack_rows(b, at, PITCH, PIC_H)
            mono_png(os.path.join(out, "images", "pic%02d%s.png" % (i, what)),
                     plane, PIC_W, PIC_H, pitch=PITCH)
            planes.append(plane)
        lists, at = animation(b, at)
        if at != len(b):
            log("pic%02d: %d bytes past the animation unaccounted for"
                % (i, len(b) - at))
        for k, seq in enumerate(lists):
            if not seq:
                continue
            picture, mask = bytearray(planes[0]), bytearray(planes[1])
            for f, (ticks, ps) in enumerate(seq):
                for to_mask, off, blob in ps:
                    buf = mask if to_mask else picture
                    buf[off:off + len(blob)] = blob
                    patches += 1
                mono_png(os.path.join(anim, "pic%02d_%d_%02d.png" % (i, k, f)),
                         picture, PIC_W, PIC_H, pitch=PITCH)
                frames += 1
    log("images: %d pictures and their masks, %dx%d, rows unpacked one at a time"
        % (n, PIC_W, PIC_H))
    log("animation: %d frames from %d patches, each list applied to its "
        "picture on its own" % (frames, patches))

    b = load(os.path.join(data, "Start"))
    mono_png(os.path.join(out, "start.png"), b, *SCREEN)
    log("start: one %dx%d screen, %d bytes exactly" % (SCREEN + (len(b),)))


def do_sounds(data, out, log):
    os.makedirs(out, exist_ok=True)
    for name in SOUND:
        raw = open(os.path.join(data, name), "rb").read()
        want = header(raw)[0]
        pcm = decompress(raw, partial=True)
        write_wav(os.path.join(out, "%s.wav" % name.lower()),
                  [b - 128 for b in pcm])          # write_wav re-adds the bias
        log("%s: %d samples, where its header says %d" % (name, len(pcm), want))


def row_len(w):
    """Bytes per row in the file: (w+7)/8, and NOT rounded up to even.

    CODE 1 0x334a computes both.  d3 = (width+7)/8 is what it hands
    _UnpackBits as the destination count, and ((d3+1) & ~1) is only the
    rowBytes of the scratch BitMap it then blits from.  Using the even one to
    unpack costs a byte a row wherever (w+7)/8 is odd, and since _UnpackBits
    swallows the whole of a run it truncates, that byte is taken out of the
    source: the sprite still fills, and every sprite after it in the bank is
    read from the wrong place.  Only the first one of each bank looks right.
    """
    return (w + 7) // 8


def sizes(g, a5, count, kind):
    at = a5 + len(g)
    if kind == "down":
        return [((struct.unpack_from(">H", g, at + i * 32 + 4)[0] + 1) * 4,
                 struct.unpack_from(">H", g, at + i * 32 + 6)[0] + 1)
                for i in range(count)]
    return [((struct.unpack_from(">H", g, at + i * 4)[0] + 1) * 2,
             struct.unpack_from(">H", g, at + i * 4 + 2)[0] + 1)
            for i in range(count)]


def do_banks(data, rsrc, out, log):
    g = globals_of(rsrc)
    os.makedirs(out, exist_ok=True)
    total = 0
    for name, (a5, count, kind) in sorted(BANKS.items()):
        dims = sizes(g, a5, count, kind)
        b = decompress(open(os.path.join(data, name), "rb").read())
        at = 0
        order = range(count - 1, -1, -1) if kind == "down" else range(count)
        for i in order:
            w, h = dims[i]
            plane, at = unpack_rows(b, at, row_len(w), h)
            mono_png(os.path.join(out, "%s%d.png" % (name.lower(), i)),
                     plane, w, h, pitch=row_len(w))
        total += count
        log("%-8s %2d pieces %-28s %s" % (name, count,
            " ".join("%dx%d" % d for d in dims[:4]) + ("..." if count > 4 else ""),
            "consumed exactly" if at == len(b) else "LEFT %d BYTES" % (len(b) - at)))
    log("banks: %d view pieces" % total)


def do_rest(data, out, log):
    os.makedirs(out, exist_ok=True)
    text = open(os.path.join(data, "bigpic"), "rb").read().decode("mac-roman")
    names = [l.strip()[:-3] for l in text.replace("\r", "\n").split("\n")
             if l.strip().endswith("()")]
    open(os.path.join(out, "bigpic.txt"), "w").write(text.replace("\r", "\n"))
    log("bigpic: not a picture -- %d of the game's own function names, as text"
        % len(names))

    for name in UNCOMPRESSED:
        shutil.copyfile(os.path.join(data, name), os.path.join(out, name))
    log("copied unchanged, being uncompressed already: %s" % ", ".join(UNCOMPRESSED))




def main(data, out):
    rsrc = os.path.join(os.path.dirname(data.rstrip("/")), "BardsTale",
                        "..namedfork", "rsrc")
    lines = []
    do_pictures(data, out, lines.append)
    do_banks(data, rsrc, os.path.join(out, "banks"), lines.append)
    do_sounds(data, os.path.join(out, "sound"), lines.append)
    do_rest(data, os.path.join(out, "other"), lines.append)
    for l in lines:
        print("  " + l)
    print("\n-> %s" % out)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("mac_res.py <Data-dir> <outdir>")
    main(sys.argv[1], sys.argv[2])
