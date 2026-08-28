#!/usr/bin/env python3
"""Decrypt the Amiga release's protected executables.

    amiga_decrypt.py <boot-dir> <outdir>

Run tools/adf.py first; this reads the boot disk's extracted tree and writes
plain hunk files that any Amiga disassembler will load.

Two of the four executables on the disk are encrypted: c/xxx, and c/BardsTale.dat
which holds the game itself.  The cipher is in c/zzz, hunk 8, and it is a keyed
additive random number generator:

    state[0] = 0x56317753
    state[i] = state[i-1] * 31 + i                    i = 1..54
    state[i] ^= key[i]                                i < min(keylen, 55)

then a mixing pass whose values do not come from the file at all -- it reads the
68000 exception vectors at 0x08..0x20 and 0x28..0x38, all sixteen TRAP vectors at
0x80..0xBC, and the running task's tc_ExceptCode and tc_TrapCode, taking
(x >> 16) & 0xFF of each:

    state[10..16] ^= byte2(vector)     state[30] ^= byte2(tc_ExceptCode)
    state[10..14] ^= byte2(vector)     state[31] ^= byte2(tc_TrapCode) >> 4
    state[32..47] ^= byte2(vector)

That is a debugger and freezer check rather than a key: hook a vector and the
file decodes to noise.  Under Kickstart 1.x every one of those handlers lives in
ROM at 0x00FCxxxx, so every byte is 0xFC -- which is what the files were encrypted
under, and what MIX below assumes.  The two passes over 10..14 cancel.

The keystream generator is hunk 11, a lagged-Fibonacci ring of 55 longs:

    state[p1] += state[p2] ; p1 = (p1+1) mod 55 ; p2 = (p2+2) mod 55 ; return state[p1]

Framing: hunk type tags are stored in the clear and a SYMBOL's name text is
skipped, but every other long -- sizes, payload, relocation counts and offsets --
is XORed with the next value the generator gives.  So the file has to be walked
structurally; a flat XOR gets nowhere.

The encryptor stops at HUNK_OVERLAY, taking its size long and nothing more: the
overlay table and every overlay node behind it are stored in the clear.  Running
the cipher over the table turns a good table into noise, which is what tipped
this off -- twelve entries with plainly wrong seek offsets.

c/xxx is decrypted with no key at all: the launcher passes a parameter block
whose key length is zero.  BardsTale.dat is keyed with twenty longs that sit in
the launcher itself at file offset 0xd1c.

What c/xxx turns out to be is the key-disk check, which is why it is encrypted
at all.  Its hunk 6 is the string "trackdisk.device", its hunk 12 the exec
stubs it needs -- OpenDevice, DoIO, AllocMem, AllocSignal -- and hunk 5 the
check itself: allocate 0x3e80 bytes of MEMF_CHIP | MEMF_CLEAR, which is a whole
raw Amiga track with room to spare, then read and test, up to five times before
giving up.  It goes to the drive directly rather than through the filesystem,
so what it is looking at is the MFM on the surface.  That is the other half of
c/sigfile, described in adf.py: a directory entry that reserves blocks 11 to 21
so nothing writes over them, holding nothing but "DOW" and a counter byte over
and over.  xxx never opens that file -- the string does not appear in it -- it
reads the track underneath.

One thing that makes the header look wrong until you know it: the hunk sizes
carry AmigaDOS memory flags in their top two bits, 0x40000000 for CHIP, so they
are not small numbers.

Both files kept their HUNK_SYMBOL blocks, so symbols.txt comes out with them.
BardsTale.dat has 282, and three of them name the Huffman decoder the recreated
Atari sources call build_huffman_tree and huffman_decompress.
"""
import os, struct, sys

M = 0xFFFFFFFF
MIX = 0xFC                                  # Kickstart ROM bank byte
KEY_AT = 0xD1C                              # in the launcher, twenty longs
KEY_LEN = 20

NAMES = {0x3E9: "CODE", 0x3EA: "DATA", 0x3EB: "BSS", 0x3EC: "RELOC32",
         0x3ED: "RELOC16", 0x3EE: "RELOC8", 0x3EF: "EXT", 0x3F0: "SYMBOL",
         0x3F1: "DEBUG", 0x3F2: "END", 0x3F3: "HEADER", 0x3F5: "OVERLAY",
         0x3F6: "BREAK", 0x3F7: "RELOC32SHORT"}


class Keystream:
    def __init__(self, key=()):
        s = [0] * 55
        s[0] = 0x56317753
        for i in range(1, 55):
            s[i] = (s[i - 1] * 31 + i) & M
        for i in range(10, 17):
            s[i] ^= MIX
        for i in range(10, 15):
            s[i] ^= MIX
        for i in range(32, 48):
            s[i] ^= MIX
        s[30] ^= MIX
        s[31] ^= MIX >> 4
        for i, k in enumerate(key[:55]):
            s[i] ^= k
        self.s, self.p1, self.p2 = s, 0, 27

    def next(self):
        s = self.s
        s[self.p1] = (s[self.p1] + s[self.p2]) & M
        self.p1 = 0 if self.p1 == 54 else self.p1 + 1
        self.p2 += 2
        if self.p2 >= 55:
            self.p2 -= 55
        return s[self.p1]


def decrypt(d, key=()):
    """Walk the hunk structure, decrypting everything that is not a tag."""
    out = bytearray(d)
    k = Keystream(key)
    hunks = 0
    syms = []                                   # (hunk, value, name)
    hunk = -1

    def dec(o):
        v = struct.unpack_from(">I", d, o)[0] ^ k.next()
        struct.pack_into(">I", out, o, v)
        return v

    def tag(o):
        return struct.unpack_from(">I", d, o)[0] & 0x3FFFFFFF

    if tag(0) != 0x3F3:
        raise SystemExit("not a hunk file")
    at = 4
    while dec(at):                                  # resident library names
        at += 4
    at += 4
    dec(at); first = dec(at + 4); last = dec(at + 8)
    at += 12
    for _ in range(last - first + 1):
        dec(at); at += 4
    while at < len(d) - 3:
        name = NAMES.get(tag(at))
        if name is None:
            break
        at += 4                                     # the tag is not encrypted
        if name in ("CODE", "DATA"):
            hunk += 1
            n = dec(at) & 0x3FFFFFFF; at += 4 + n * 4
            for i in range(n):
                dec(at - n * 4 + i * 4)
        elif name == "BSS":
            hunk += 1
            dec(at); at += 4
        elif name in ("RELOC32", "RELOC16", "RELOC8"):
            while True:
                c = dec(at); at += 4
                if not c:
                    break
                dec(at); at += 4
                for _ in range(c):
                    dec(at); at += 4
        elif name == "SYMBOL":
            while True:
                c = dec(at); at += 4
                if not c:
                    break
                nm = d[at:at + c * 4].rstrip(b"\0")  # the name text is plain
                at += c * 4
                syms.append((hunk, dec(at), nm.decode("latin-1"))); at += 4
        elif name == "DEBUG":
            n = dec(at); at += 4 + n * 4
        elif name == "END":
            hunks += 1
        elif name == "OVERLAY":
            n = dec(at); at += 4 + n * 4             # only the size long is enciphered
            break                                    # table and nodes are already plain
        else:
            break
    return bytes(out), at, hunks, syms


def main(boot, out):
    os.makedirs(out, exist_ok=True)
    launcher = open(os.path.join(boot, "BardsTale"), "rb").read()
    key = [struct.unpack_from(">I", launcher, KEY_AT + 4 * i)[0] for i in range(KEY_LEN)]
    open(os.path.join(out, "key.bin"), "wb").write(
        b"".join(struct.pack(">I", k) for k in key))

    for name, k in (("xxx", ()), ("BardsTale.dat", key)):
        d = open(os.path.join(boot, "c", name), "rb").read()
        plain, end, hunks, syms = decrypt(d, k)
        open(os.path.join(out, name), "wb").write(plain)
        with open(os.path.join(out, "%s.symbols.txt" % name), "w") as f:
            for h in sorted(set(s[0] for s in syms)):
                f.write("hunk %d\n" % h)
                for _, v, nm in sorted(s for s in syms if s[0] == h):
                    f.write("  %08x  %s\n" % (v, nm))
        tail = "to the last byte" if end == len(d) else "up to 0x%x of 0x%x" % (end, len(d))
        print("  %-14s %7d bytes, %3d hunks, %3d symbols, decrypted %s"
              % (name, len(d), hunks, len(syms), tail))
    print("\n-> %s" % out)


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("amiga_decrypt.py <boot-dir> <outdir>")
    main(sys.argv[1], sys.argv[2])
