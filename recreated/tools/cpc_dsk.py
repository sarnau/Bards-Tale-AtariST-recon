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

What is not solved, but is now much narrower.  Every type 3 file -- BARD1.BIN,
EDITOR.BIN and all seventeen data files -- is 7.98 bits a byte with no quieter
region, and they are written out as they are.  Two candidates are ruled out
rather than left open.  It is not the Huffman codec the other three ports
share: the offsets that look like they give a plausible tree decode to output
that is half one byte value, which is what a misparsed tree does, and decoded
EDITOR.BIN is not Z80 code.  And it is not a repeating XOR: d[i] ^ d[i+128]
gives 7.83 bits where a real repeating key would collapse it.

What the seventeen data files are is a two-time pad.  XOR any two of them and
the entropy falls to 7.05 on average and to 2.91 for the closest pair, against
7.99 for either XORed with random bytes; one pair matches at 72.7% of all
positions, including a run of 6053 identical bytes.  Twenty-four positions in
the first sixty-four are the same byte in all seventeen -- 0, 3, 6, 9, 12, 15,
then 18 to 25, then 28, 29, 32, 33, 50, 51, 60 to 63.

Take the modal byte at each position across the seventeen and XOR it back out,
and every file resolves into six three-byte records, 00 lo hi, whose 16-bit
fields are small and round: 0x230, 0x210, 0x270, 0x210, 0x630, 0x2d0 for one
file, 0x40, 0x40, 0xc0, 0x1c0, 0x1c0, 0x64 for another, with zeros through
18 to 25.  That is the argument for a keystream rather than mere shared
content: compressed streams that happened to hold the same items would not
XOR into a clean header of round 16-bit values.  The keystream cancels and
what is left is the difference between two headers.

So the seventeen share one keystream, BARD1.BIN and EDITOR.BIN do not -- both
give 7.89 and 7.92 against the data files, indistinguishable from random --
and the way in is more known plaintext for the data files, or the unpacker
itself.  The unpacker is not in BOOT.BIN: it loads bard1 and calls into it at
&096e with no pass over the bytes between, and the 371-byte table is data.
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
        if out:
            open(os.path.join(out, name), "wb").write(body)
        print("  %-12s %6d bytes  %-17s load %04x entry %04x"
              % (name, len(body), TYPES.get(h["type"], "?") if h else "no header",
                 h["load"] if h else 0, h["entry"] if h else 0))
    print("\n  %d files%s" % (len(fs), " -> %s" % out if out else ""))


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("cpc_dsk.py <image.dsk> [<outdir>]")
    main(*sys.argv[1:])
