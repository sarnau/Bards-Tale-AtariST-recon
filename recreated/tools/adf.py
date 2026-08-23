#!/usr/bin/env python3
"""Read an OFS AmigaDOS floppy image -- the Amiga port's disks.

The Amiga release keeps its data in an ordinary filesystem, so the files come
out without having to understand the game at all.  880K, 512-byte blocks,
1760 of them, root at block 880.

A directory block hashes its entries into a 72-slot table at offset 24 and
chains collisions through the block named at BS-16.  A file header uses the
same 72 slots to name its data blocks, but backwards -- slot 71 is the first
block, slot 70 the second -- and runs on into extension blocks named at BS-8
when a file needs more than 72.  OFS, unlike FFS, gives every data block a
24-byte header of its own, so only 488 bytes of each block is payload and the
block itself says how much of that it is using.

Those headers are worth checking rather than assuming.  Each carries the type
word, the block its file starts at, its own sequence number and a checksum,
and a directory entry that points somewhere it should not will fail all four
at once.  On the boot disk c/sigfile does exactly that: it claims 93 bytes but
names blocks 11 to 21, which hold no filesystem structure at all -- just
"DOW\\x80", "DOW\\x81", ... repeating, the signature the key-disk check reads
off raw sectors.  The entry exists to reserve the sectors, not to describe a
file.  Blocks like that are written out verbatim and said so, because the
alternative is a plausible-looking file made of misread bytes.

    adf.py <image.adf>              list what is on it
    adf.py <image.adf> <outdir>     write it all out
"""
import os, struct, sys

BS = 512
ROOT = 880
T_HEADER, T_DATA, T_LIST = 2, 8, 16
ST_USERDIR, ST_FILE = 2, 0xFFFFFFFD
SLOTS = 72

# Offsets counted back from the end of a block, where AmigaDOS puts them.
O_SIZE, O_NAME, O_HASH, O_EXT, O_SEC = BS - 188, BS - 80, BS - 16, BS - 8, BS - 4


def be(b, o):
    return struct.unpack_from(">I", b, o)[0]


def checksum(b):
    """Every longword but the checksum itself, summed and negated."""
    s = 0
    for o in range(0, BS, 4):
        if o != 20:
            s = (s + be(b, o)) & 0xFFFFFFFF
    return (-s) & 0xFFFFFFFF


class Image:
    def __init__(self, path):
        self.d = open(path, "rb").read()
        if self.d[:3] != b"DOS":
            raise SystemExit("%s: not an AmigaDOS image" % path)
        if self.d[3] & 1:
            raise SystemExit("%s: FFS, which has no data-block headers" % path)
        self.problems = []
        self.raw = set()

    def blk(self, n):
        if not 0 < n < len(self.d) // BS:
            raise SystemExit("block %d is outside the image" % n)
        return self.d[n * BS:(n + 1) * BS]

    def name(self, b):
        return b[O_NAME + 1:O_NAME + 1 + b[O_NAME]].decode("latin-1")

    def walk(self, no, path, out):
        """Follow one hash chain, and recurse into any directory on it."""
        while no:
            b = self.blk(no)
            sec, nm = be(b, O_SEC), self.name(b)
            if sec == ST_USERDIR:
                out.append((path + nm + "/", None, 0))
                for i in range(SLOTS):
                    self.walk(be(b, 24 + 4 * i), path + nm + "/", out)
            elif sec == ST_FILE:
                out.append((path + nm, no, be(b, O_SIZE)))
            no = be(b, O_HASH)

    def entries(self):
        out = []
        root = self.blk(ROOT)
        for i in range(SLOTS):
            self.walk(be(root, 24 + 4 * i), "", out)
        return sorted(out)

    def read(self, head, size, label):
        """Assemble one file, checking every block it is built from."""
        data, no, seq = b"", head, 1
        while no:
            b = self.blk(no)
            if be(b, 0) not in (T_HEADER, T_LIST):
                self.problems.append("%s: block %d is not a header" % (label, no))
            if be(b, 4) != no:
                self.problems.append("%s: block %d misnames itself" % (label, no))
            if be(b, 20) != checksum(b):
                self.problems.append("%s: block %d checksum" % (label, no))
            for i in range(be(b, 8)):
                dn = be(b, 24 + 4 * (SLOTS - 1 - i))
                db = self.blk(dn)
                if be(db, 0) != T_DATA:
                    # Not a filesystem block.  The entry is pointing at raw
                    # sectors; take them as they are and let the caller know.
                    self.raw.add(label)
                    data += db
                    seq += 1
                    continue
                if be(db, 4) != head:
                    self.problems.append("%s: block %d belongs elsewhere" % (label, dn))
                if be(db, 8) != seq:
                    self.problems.append("%s: block %d out of sequence" % (label, dn))
                if be(db, 20) != checksum(db):
                    self.problems.append("%s: block %d checksum" % (label, dn))
                data += db[24:24 + be(db, 12)]
                seq += 1
            no = be(b, O_EXT)
        if len(data) != size and label not in self.raw:
            self.problems.append("%s: %d bytes, header says %d" % (label, len(data), size))
        return data


def main(path, outdir):
    img = Image(path)
    files = 0
    for name, head, size in img.entries():
        if head is None:
            if outdir:
                os.makedirs(os.path.join(outdir, name), exist_ok=True)
            else:
                print("  %s" % name)
            continue
        data = img.read(head, size, name)
        files += 1
        if outdir:
            dest = os.path.join(outdir, name)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "wb") as f:
                f.write(data)
        else:
            print("  %-30s %7d" % (name, len(data)))

    print("\n%d files%s" % (files, " -> " + outdir if outdir else ""))
    for r in sorted(img.raw):
        print("  %s points at raw sectors, not filesystem blocks; "
              "written as they are" % r)
    for p in img.problems:
        print("  PROBLEM %s" % p)
    if not img.problems and not img.raw:
        print("  every block checked: types, keys, sequence, checksums, sizes")
    return 1 if img.problems else 0


if __name__ == "__main__":
    if not 2 <= len(sys.argv) <= 3:
        raise SystemExit("\n".join(l.strip() for l in
                                   __doc__.strip().splitlines()[-2:]))
    sys.exit(main(sys.argv[1], sys.argv[2] if len(sys.argv) > 2 else None))
