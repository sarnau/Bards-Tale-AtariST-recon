#!/usr/bin/env python3
"""Read the Amstrad CPC release's disks and write the files out.

    cpc_dsk.py <image.dsk> [<outdir>]

Both disks are Extended CPC DSK images of 42 declared tracks, of which 40 are
formatted: single sided, nine 512-byte sectors a track, sector ids &41 to &49.
Those ids make it the CPC SYSTEM format -- two reserved tracks, the catalogue
on track 2, 1024-byte blocks, 64 directory entries.  Tracks 40 and 41 are
present in the size table at zero length, which is an ordinary 40-track dump,
not a protection track.  Disk 2's track 39 has eight sectors rather than nine.

The catalogue is plain CP/M: 32 bytes an entry, the top bit of each filename
character carrying an attribute, and a file's extents chained by the extent
number at +12 and +14.  Sixteen block numbers follow at +16, and block b is the
two logical sectors 2b and 2b+1 counted from the start of track 2.

Every file has a valid AMSDOS header -- the checksum at +67 is the sum of the
first 67 bytes, and all 22 of them agree -- so the block mapping above is
right, which matters because a wrong one would still produce files of the
right length, just shuffled.

What is on them:

  disk 1  EDITOR.BIN and nine data files
  disk 2  BOOT.BAS, DISC.BIN, BOOT.BIN, BARD1.BIN and eight data files

The boot chain reads cleanly.  BOOT.BAS is one line, RUN"disc".  DISC.BIN is a
protected BASIC program of twelve bytes.  BOOT.BIN is plain Z80 with an AMSDOS
header claiming load &5555 and entry &6666, both of which are nonsense: the
code addresses itself from &7bd4, which is where the string "bard1" at &7ccc
puts it.  It calls MC START PROGRAM to reset the firmware, opens "bard1" with
CAS IN OPEN, loads it to &0200 with CAS IN DIRECT, copies a 371-byte table to
&0050 and then erases the copy it came from, sets mode 0, programs the gate
array with seventeen ink values from a table at &4760, and jumps to &0c31.

Every file whose type byte is odd -- 1 for protected BASIC, 3 for protected
binary -- is enciphered, and with the same thing: a fixed 128-byte keystream,
XORed, repeating.  KEY below is it.  Nothing on the disks generates it and it
is not in any Amstrad ROM; it is the game's own, and it is applied on the way
in rather than by anything in the files, which is why no amount of staring at
them turned it up.  BOOT.BIN is type 2 and is not enciphered, which is the
control: XOR it with KEY and its entropy goes up, from 5.72 to 7.86.

It was recovered by running the loader.  cpc_boot.py boots the machine from
sector &41 with an emulated uPD765 and the Amstrad ROMs, the track-0 chain
brings the firmware up and loads BOOT.BIN, BOOT.BIN opens "bard1" and loads it
to &0200, and the plaintext is then simply sitting in memory: XOR it against
the bytes on the disk and the keystream falls out, repeating every 128.
Decrypting BARD1.BIN with it reproduces the loaded image byte for byte.

What comes out is unmistakable.  BARD1.BIN holds the keyboard table
"Z43EWSDCX65RTGFBV87UYHJN 09OILKM," and the roster the game ships with --
BRIAN THE FIST, EL CID, SAMSON, MERLIN, OMAR -- and a name that is not the
game's, EREMY THORPE, the J eaten by the sixteen-byte boundary the string
starts on.  BOOT.BIN's call into &096e lands on xor a / ld (hl),a / dec hl /
djnz, which is exactly the clear-memory routine its hl and b are set up for.

The seventeen 15789-byte files are not data at all: every one begins with six
jp instructions and loads at &6e2f, so they are code overlays sharing one slot
above the resident engine.  That is why two of them can match at 72.7% of all
positions -- common code, not shared artwork.

Deciphered, the tables can be set against the Atari's:

  spell codes     all 79 identical and in the same order.  Only the framing
                  differs: the Atari writes a level number with a class marker
                  at each class change, the CPC one byte cycling &f1 to &f6
                  and &f0.
  item names      125 of 127 identical, and both differences are the CPC
                  spelling out what the Atari abbreviated -- "Leather Glvs."
                  becomes "Leather Gloves" and "Kiels Compass" gets its
                  apostrophe back.  The eleven item types, seven races and ten
                  classes that follow are identical.
  chest traps     six of seven identical, and the seventh is a bug: where the
                  Atari has "GAS CLOUD" the CPC has a second "BLADES".  It is
                  not aliasing -- the pointer table in front of the strings
                  holds seven distinct addresses and the fourth points at its
                  own copy of the word -- so on the CPC a gas cloud announces
                  itself as blades.

The sixteen dungeon levels are in the overlays, one to each, near the top of
the slot at about &a000.  Each is 484 bytes -- 22 by 22 -- and every one is
identical to the Atari's, which only shows if the Atari's LEVS is unpacked
first: it is a Huffman archive with a four-byte offset table, and each entry
decompresses to a 2048-byte BT_MAZE whose first 484 bytes are the map.  The
CPC keeps only that map.  Searching LEVS as it sits on the disk finds nothing,
which is what had this filed as absent.

    level  0  !+   level  4  ##   level  8  $!   level 12  !@
    level  1  ++   level  5  #!   level  9  !&   level 13  @@
    level  2  +!   level  6  !$   level 10  &&   level 14  @!
    level  3  !#   level  7  $$   level 11  &!   level 15  $@

which leaves !! as the only overlay without a level, presumably the city.

The monster statistics are in BARD1.BIN at &3a61, all 128 bytes identical to
the Atari's g_monster_stats.  g_monster_flags at &39e0 and g_monster_xp at
&3bd9 start the same way and then part company after nineteen entries, so the
CPC rebalanced those; g_monster_hd is not there at all.

Still not found: the monster names and the city map.

Two things about the code are worth knowing before looking further.  BOOT.BIN
writes &c3 to &0010 and &324b to &0011, so RST &10 is the game's own, and the
handler at &324b reads the byte after the call site, doubles it, indexes a
table of addresses at &33f9 and calls through it.  Every "d7 nn" in this code
is therefore a two-byte call, which is most of why the disassembly looks like
nonsense until you know.  And every overlay opens with about 3K at 7.1 to 7.4
bits a byte -- data, not code -- with the level map far above it at &a000.
!!.BIN is the odd one: three of its six entries jump below the overlay slot
entirely and its data runs at 7.74.

The names have been ruled out as: plain text in any case, a constant XOR, a
constant additive shift, five-bit packing, and the Huffman codec the other
three ports share.  What is on the disks as readable text is the password
phrase, stored with its spaces removed for comparison --
LIEWITHPASSIONANDBEFOREVERDAMNED, in the level 13 overlay -- so text does
survive in the clear when the game needs to match on it.  The monster stat
table lying unpacked at &3a61 says the names ought to be reachable too.

The loader itself is not in the filesystem.  Disk 2's track 0 -- a reserved
track no directory entry covers -- holds it in sectors &41 to &43.  BOOT.BAS
runs DISC.BIN, twelve bytes of protected BASIC, and that starts the sector.
Sector &41 is a uPD765 driver talking to the controller at ports &FA7E and
&FB7E, so no AMSDOS and no firmware; its command blocks decode as

    01c9  03 0f 00 00              seek, drive 0, cylinder 0
    01cd  01 08                    sense interrupt status
    01cf  02 4a 00                 read id, MFM
    01d2  09 46 00 00 00 42 02 47 2a ff
                                   read data, R=&42 EOT=&47 -- six sectors

which it reads to &1d83 before jumping there.  cpc_boot.py describes what
happens next.
"""
import os, struct, sys

RESERVED, SPT, BLOCK = 2, 9, 1024
FIRST_ID = 0x41


def sectors(path):
    """(track, side, sector id) -> bytes, for a standard or extended DSK."""
    d = open(path, "rb").read()
    ext = d[:16] == b"EXTENDED CPC DSK"
    ntr, nsd = d[0x30], d[0x31]
    if ext:
        sizes = [d[0x34 + i] * 256 for i in range(ntr * nsd)]
    else:
        sizes = [struct.unpack_from("<H", d, 0x32)[0]] * (ntr * nsd)
    out, at = {}, 0x100
    for i in range(ntr * nsd):
        if not sizes[i]:
            continue
        ti = d[at:at + sizes[i]]
        if ti[:10] != b"Track-Info":
            raise SystemExit("track %d has no Track-Info block" % i)
        trk, side, cnt = ti[0x10], ti[0x11], ti[0x15]
        p = 0x100
        for sct in range(cnt):
            e = 0x18 + 8 * sct
            R, N = ti[e + 2], ti[e + 3]
            ln = struct.unpack_from("<H", ti, e + 6)[0] if ext else 0
            ln = ln or (128 << N)
            out[(trk, side, R)] = ti[p:p + ln]
            p += ln
        at += sizes[i]
    return out, ntr


def block(sec, b):
    out = bytearray()
    for half in (0, 1):
        L = b * 2 + half
        out += sec.get((RESERVED + L // SPT, 0, FIRST_ID + L % SPT), b"\0" * 512)
    return bytes(out)


def catalogue(sec):
    cat = b"".join(sec[(RESERVED, 0, FIRST_ID + i)] for i in range(4))
    return [cat[i * 32:(i + 1) * 32] for i in range(64)]


def files(sec):
    """name -> bytes, extents joined in order."""
    ents = {}
    for e in catalogue(sec):
        if e[0] == 0xE5 or e[0] > 15:
            continue
        stem = bytes(c & 0x7F for c in e[1:9]).decode("latin-1").rstrip()
        ext = bytes(c & 0x7F for c in e[9:12]).decode("latin-1").rstrip()
        name = "%s.%s" % (stem, ext) if ext else stem
        ents.setdefault(name, []).append(
            (e[12] | (e[14] << 5), e[15], [b for b in e[16:32]]))
    out = {}
    for name, parts in sorted(ents.items()):
        data = bytearray()
        for _, rc, blocks in sorted(parts):
            want = (rc or 128) * 128
            got = bytearray()
            for b in blocks:
                if not b:
                    break
                got += block(sec, b)
            data += got[:want]
        out[name] = bytes(data)
    return out


def header(d):
    """The AMSDOS header, when its checksum agrees."""
    if len(d) < 128 or (sum(d[:67]) & 0xFFFF) != struct.unpack_from("<H", d, 67)[0]:
        return None
    return {"type": d[18],
            "load": struct.unpack_from("<H", d, 21)[0],
            "length": d[64] | (d[65] << 8) | (d[66] << 16),
            "entry": struct.unpack_from("<H", d, 26)[0]}


TYPES = {0: "BASIC", 1: "protected BASIC", 2: "binary", 3: "protected binary"}

# The 128-byte keystream, lifted by running the loader; see above.
KEY = bytes((
    0xAB, 0x2C, 0xED, 0xEA, 0x6C, 0x37, 0x3F, 0xEC,
    0x9B, 0xDF, 0x7A, 0x0C, 0x3B, 0xD4, 0x6D, 0xF5,
    0x04, 0x44, 0x03, 0x11, 0xDF, 0x59, 0x8F, 0x21,
    0x73, 0x7A, 0xCC, 0x83, 0xDD, 0x30, 0x6A, 0x30,
    0xD3, 0x8F, 0x02, 0xF0, 0x60, 0x6B, 0x94, 0xE4,
    0xB7, 0xF3, 0x03, 0xA8, 0x60, 0x88, 0xF0, 0x43,
    0xE8, 0x8E, 0x43, 0xA0, 0xCA, 0x84, 0x31, 0x53,
    0xF3, 0x1F, 0xC9, 0xE8, 0xAD, 0xC0, 0xBA, 0x6D,
    0x93, 0x08, 0xD4, 0x6A, 0x2C, 0xB2, 0x07, 0x27,
    0xC0, 0x99, 0xEE, 0x89, 0xAF, 0xC3, 0x53, 0xAB,
    0x2B, 0x34, 0x5C, 0x2F, 0x13, 0xEE, 0xAA, 0x2C,
    0xD9, 0xF4, 0xBC, 0x12, 0xB3, 0xC5, 0x1C, 0x68,
    0x01, 0x20, 0x2C, 0xFA, 0x77, 0xA6, 0xB5, 0xA4,
    0xFC, 0x9B, 0xF1, 0x32, 0x5B, 0xC3, 0x70, 0x77,
    0x85, 0x36, 0xBE, 0x5B, 0x8C, 0xC8, 0xB5, 0xC2,
    0xF0, 0x0B, 0x98, 0x0F, 0x36, 0x9D, 0xD8, 0x96,
))


def decipher(body):
    return bytes(b ^ KEY[i % len(KEY)] for i, b in enumerate(body))


def main(image, out=None):
    sec, ntr = sectors(image)
    tracks = sorted({t for t, _, _ in sec})
    print("  %d tracks declared, %d formatted (%d..%d), %d sectors"
          % (ntr, len(tracks), min(tracks), max(tracks), len(sec)))
    short = [t for t in tracks if sum(1 for k in sec if k[0] == t) != SPT]
    if short:
        print("  tracks not holding nine sectors: %s" % short)
    fs = files(sec)
    if out:
        os.makedirs(out, exist_ok=True)
    for name, d in fs.items():
        h = header(d)
        body = d[128:128 + h["length"]] if h else d
        if h and h["type"] & 1:                      # 1 and 3 are enciphered
            body = decipher(body)
        if out:
            open(os.path.join(out, name), "wb").write(body)
        print("  %-12s %6d bytes  %-17s load %04x entry %04x%s"
              % (name, len(body), TYPES.get(h["type"], "?") if h else "no header",
                 h["load"] if h else 0, h["entry"] if h else 0,
                 "  deciphered" if h and h["type"] & 1 else ""))
    print("\n  %d files%s" % (len(fs), " -> %s" % out if out else ""))


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("cpc_dsk.py <image.dsk> [<outdir>]")
    main(*sys.argv[1:])
