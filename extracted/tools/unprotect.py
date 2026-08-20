#!/usr/bin/env python3
"""Undo The Bard's Tale's copy protection, the way the program does it itself.

BARD.PRG on disk A is not the game.  It is the game encrypted, with a stub
appended to the end of its data segment that checks the disk, works a key out of
what it reads there, decrypts the game in place, rebuilds the program header and
jumps in.  The stub is itself encrypted, and decrypts itself first.

This reproduces all of it, in order, from the program and the three sectors of
track 79 that the check reads.  The proof that it is right is that the result is
BARD_unpacked.PRG, byte for byte.

tools/unpack.py does the same job by running the stub under the 68000 emulator
in m68k.py.  This one does not emulate anything: every step is written out in
Python, so the file doubles as the commentary on what the stub does and why.
The two agree byte for byte, which is worth something -- they share no code.

    unprotect.py [out.prg]

See protection_track/check_routine.txt for the annotated listing.
"""
import struct, sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
PRG = ROOT / "disk_a" / "BARD.PRG"
TRACK = ROOT / "protection_track"

TBASE = 0x10100                 # where the notes' addresses assume it loads


class Image:
    """The program as loaded, addressed by run address."""

    def __init__(self, path):
        raw = path.read_bytes()
        self.tlen, self.dlen, self.blen = struct.unpack_from(">III", raw, 2)
        self.mem = bytearray(raw[0x1C:0x1C + self.tlen + self.dlen])
        self.mem += bytearray(self.blen)          # bss, zeroed by the loader
        self.reloc = raw[0x1C + self.tlen + self.dlen:]

    def off(self, addr):
        return addr - TBASE

    def w(self, addr):
        return struct.unpack_from(">H", self.mem, self.off(addr))[0]

    def setw(self, addr, value):
        struct.pack_into(">H", self.mem, self.off(addr), value & 0xFFFF)

    def l(self, addr):
        return struct.unpack_from(">I", self.mem, self.off(addr))[0]


def self_decrypt(img, bbase):
    """Stage 1 and 2: the stub decrypts its own body.

        lea  keytab(pc),a1        a1 = bbase-0x244
        lea  target(pc),a2        a2 = bbase-0x1F2, the dbra's own displacement
        move.w #$EB,d1
    loop:
        move.w (a1)+,d0
        eor.w  d0,(a2)+
        dbra   d1,loop

    The first pass writes over the dbra's displacement word, but the 68000 has
    already prefetched the old one -- 0x01DA -- so instead of looping it jumps
    forward into a second stage.  That stage inverts fifteen words of the key
    table, zeroes the first, rewinds a1 and re-enters the loop, which from then
    on behaves as written.

    a1 trails a2 by 0x52, so after the first few words the key stream is the
    stub's own plaintext, decrypted forty-one iterations earlier.
    """
    keytab, target = bbase - 0x244, bbase - 0x1F2
    a1, a2, d1 = keytab, target, 0xEB

    # pass one: one word, then the prefetched branch goes to stage two
    img.setw(a2, img.w(a2) ^ img.w(a1))
    a1 += 2
    a2 += 2
    d1 -= 1

    for i in range(15):                      # not.w (a1)+ fifteen times
        img.setw(keytab + 2 + i * 2, ~img.w(keytab + 2 + i * 2))
    img.setw(keytab, 0)                      # move.w #0,(a1)
    a1 = keytab

    while True:                              # now a real loop
        img.setw(a2, img.w(a2) ^ img.w(a1))
        a1 += 2
        a2 += 2
        d1 = (d1 - 1) & 0xFFFF
        if d1 == 0xFFFF:
            break
    return a2


def clip_reloc(tail):
    """Cut the relocation table out of what is left of the data segment.

    Everything after the table is whatever the packed image happened to leave
    there; the loader never looks at it, so neither does the file.  The table is
    a longword offset followed by one byte per step, terminated by a zero.
    """
    if tail[:4] == b"\0\0\0\0":
        return b"\0\0\0\0"
    end = tail.index(b"\0", 4) + 1
    return tail[:end]


def main():
    img = Image(PRG)
    bbase = TBASE + img.tlen + img.dlen
    a5 = bbase                                   # the check reads into the bss

    self_decrypt(img, bbase)
    print("stub decrypted at %05X" % (bbase - 0x216))

    read_track(img, a5)
    first, key = make_key(img, a5, bbase)
    print("track mixer %04X, key %04X" % (first, key))

    decrypt(img, TBASE, bbase, key)

    # the stub's own header fixup: the data segment loses the packed remainder
    # and the bss grows to what the game actually wants
    dlen = img.dlen - 0x7C06
    blen = 0x88CA
    body = bytes(img.mem[:img.tlen + dlen])
    reloc = clip_reloc(bytes(img.mem[img.tlen + dlen:img.tlen + img.dlen]))
    header = struct.pack(">HIIIIIIH", 0x601A, img.tlen, dlen, blen, 0, 0, 0, 0)
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "/tmp/BARD_unpacked.PRG")
    out.write_bytes(header + body + reloc)
    print("wrote %s: text %d, data %d, bss %d" % (out, img.tlen, dlen, blen))




# ---------------------------------------------------------------------------
# the disk
# ---------------------------------------------------------------------------

SEC9_IN_247 = 90        # sector 9's data field starts this far into 247's
FILLER = 0xF7           # what the protection pads the track with


def track_sectors():
    """Sector data off the raw track-79 image, by sector number.

    The track carries the nine ordinary sectors plus three the protection wants:
    245, 246 and 247.  247 is laid down 90 bytes before sector 9's address mark,
    so the two overlap -- a drive can read either, but nothing that writes a
    track sector by sector can reproduce the pair.  Two of the three are written
    with bad CRCs on purpose.

    The track image is a READ TRACK dump, and a WD1772 reading a whole track
    does not resynchronise on the $A1 marks: the image holds $14 where the first
    $A1 of every mark belongs, and after sector 247's marks it loses the bit
    stream altogether and runs to zeros.  So it is only good for the layout --
    where the marks are and which sector follows which.  The sector data has to
    come from real READ SECTOR results.
    """
    # The three special sectors were dumped on their own; those files are the
    # authority.  Sector 9 has no dump, but it does not need one: its data field
    # starts 90 bytes into sector 247's, so reading 247 reads straight through
    # it.  What follows 247's data field is the same $F7 the rest of the track
    # is padded with.
    out = {}
    for path in sorted(TRACK.glob("diskA_track79_sector*.bin")):
        num = int(path.name.split("sector")[1].split("_")[0])
        out[num] = path.read_bytes()[:512]

    out[9] = out[247][SEC9_IN_247:] + bytes([FILLER]) * SEC9_IN_247

    raw = (TRACK / "diskA_track79_trackimage.bin").read_bytes()
    i = 0
    while i < len(raw) - 8:
        if raw[i] == 0xFE:
            cyl, head, sec = raw[i + 1], raw[i + 2], raw[i + 3]
            j = i + 5
            while j < len(raw) and raw[j] not in (0xFB, 0xF8):
                j += 1
            if cyl == 79 and sec not in out and j + 513 <= len(raw):
                out[sec] = raw[j + 1:j + 513]
            i += 5
        else:
            i += 1
    return out


def read_track(img, a5):
    """What the check leaves in the buffer, in the order it puts it there."""
    sec = track_sectors()
    base = img.off(a5)
    for n in range(1, 10):                       # Floprd sectors 1..9
        img.mem[base + (n - 1) * 512:base + n * 512] = sec[n]
    for offset, n in ((0x0000, 0xF7), (0x0400, 0xF5), (0x0600, 0xF6)):
        img.mem[base + offset:base + offset + 512] = sec[n]
    src = base + 0x1000                          # sector 9 over sector 2's slot
    img.mem[base + 0x200:base + 0x400] = img.mem[src:src + 512]


# ---------------------------------------------------------------------------
# the key
# ---------------------------------------------------------------------------

class Vec:
    """The two words the stub hid in the 68000 exception vectors.

    They are written over the TRACE vector at $24 and $26 and then read back as
    the seed and the polynomial for the key -- so single-stepping the stub both
    crashes it and changes the key it would have produced.
    """
    def __init__(self):
        self.w = {0x24: 0x6E1B, 0x26: 0x2A9F}


def crc_pass(img, addr, nwords, d0, vec):
    """The bit-serial mixer the stub runs twice.

    Sixteen times per word, and note where the loop starts: the dbra comes back
    to the `moveq #0,d2`, so d2 is cleared for every bit, not once per word.
    Each pass shifts the top bit of the data out through X, rotates it into the
    top of d2, exclusive-ors that into the accumulator, shifts the accumulator
    up, and folds in the polynomial whenever a one falls off the top.
    """
    d3 = 0
    for _ in range(nwords):
        d1 = struct.unpack_from(">H", img.mem, img.off(addr))[0]
        addr += 2
        for _ in range(16):
            d2 = 0                               # moveq #0,d2 -- inside the loop
            x = (d1 >> 15) & 1                   # lsl.w #1,d1
            d1 = (d1 << 1) & 0xFFFF
            d2 = (x << 15) & 0xFFFF              # roxr.w #1,d2
            d0 ^= d2                             # eor.w d2,d0
            c = (d0 >> 15) & 1                   # lsl.w #1,d0
            d0 = (d0 << 1) & 0xFFFF
            if c:
                d3 = vec.w[0x26]
                d0 ^= d3
    return d0, d3


def make_key(img, a5, bbase):
    vec = Vec()
    first, d3 = crc_pass(img, a5, 841, vec.w[0x24], vec)
    vec.w[0x26] = first                          # the result becomes the next polynomial
    count = img.w(bbase - 0x002)                 # 0x121 words, stored at the stub's end
    key, _ = crc_pass(img, bbase - 0x244, count, d3, vec)
    return first, key


# ---------------------------------------------------------------------------
# the decryption
# ---------------------------------------------------------------------------

def decrypt(img, tbase, bbase, key):
    """The chained exclusive-or that turns the data segment back into a program.

        move.w (a1)+,d0     the word just decrypted
        move.w sr,d1        *** the status register goes into the key stream ***
        eor.w  d1,d0
        eor.w  d3,d0
        eor.w  d0,(a1)      into the next word
        roxr.w #1,d3        and the key turns over

    d1 is the flags left by the move: N and Z from the word, plus X from the
    previous roxr, with the supervisor bit and interrupt level in the top byte.
    The program therefore only comes out right in supervisor mode at interrupt
    level 3, on a processor whose flags behave exactly like a 68000's.
    """
    # the first ten words were replaced by the loader's own entry code; the
    # originals are kept in the stub and go back first
    src = img.off(bbase - 0x238)
    img.mem[img.off(tbase):img.off(tbase) + 20] = img.mem[src:src + 20]

    a1 = tbase + 20
    d3, x = key, 0
    lo, hi = 0x59E7, 0x0001                      # the 32-bit dbra pair
    while True:
        lo = (lo - 1) & 0xFFFF                   # dbf d2
        if lo == 0xFFFF:
            hi = (hi - 1) & 0xFFFF               # dbf d4
            if hi == 0xFFFF:
                break
        d0 = struct.unpack_from(">H", img.mem, img.off(a1))[0]
        a1 += 2
        n, z = (d0 >> 15) & 1, int(d0 == 0)
        d0 ^= 0x2300 | (x << 4) | (n << 3) | (z << 2)     # move.w sr,d1 / eor
        d0 ^= d3
        at = img.off(a1)
        struct.pack_into(">H", img.mem, at,
                         struct.unpack_from(">H", img.mem, at)[0] ^ d0)
        nx = d3 & 1                              # roxr.w #1,d3
        d3 = ((d3 >> 1) | (x << 15)) & 0xFFFF
        x = nx


if __name__ == "__main__":
    main()
