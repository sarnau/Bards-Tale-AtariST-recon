#!/usr/bin/env python3
"""Build an Atari floppy image, FAT12, in the shape the game's own disks use.

The BPB is copied from disk B, a real one, so TOS reads it without argument:
512-byte sectors, two per cluster, one reserved, two FATs of five sectors, 112
root entries, 800 sectors, media 0xF8, ten sectors a track, one head.  Only the
sector count and the FAT size move if a bigger disk is asked for.

    mkdisk.py <out.st> <sectors> <file> [file ...]
"""
import sys, struct, pathlib

SECTOR = 512
SPC = 2                       # sectors per cluster
RESERVED = 1
NFATS = 2
ROOT_ENTRIES = 112


def fat_sectors(total):
    """Enough sectors to hold twelve bits per cluster, settled by iteration."""
    n = 1
    while True:
        root = (ROOT_ENTRIES * 32 + SECTOR - 1) // SECTOR
        data = total - RESERVED - NFATS * n - root
        clusters = data // SPC + 2
        need = ((clusters * 3 + 1) // 2 + SECTOR - 1) // SECTOR
        if need <= n:
            return n
        n = need


def build(out, total, files):
    spf = fat_sectors(total)
    root_sectors = (ROOT_ENTRIES * 32 + SECTOR - 1) // SECTOR
    first_data = RESERVED + NFATS * spf + root_sectors
    clusters = (total - first_data) // SPC

    img = bytearray(b"\0" * (total * SECTOR))
    # The first eleven bytes are the branch, the OEM field and the serial, and
    # they are copied from a real Bard's Tale disk rather than invented: a
    # PC-style jump instruction there is enough for the emulator to give up on
    # the geometry and report the drive as not responding.
    img[0:512] = b"\x4e" * 512
    img[0:11] = b"\x00\x00" + b"NNNNNN" + b"\x83\x75\x79"
    # ten sectors a track, as the game's own disks have; a second side once
    # eighty tracks are not enough
    sides = 1 if total <= 800 else 2
    struct.pack_into("<HBHBHHBHHHII", img, 11,
                     SECTOR, SPC, RESERVED, NFATS, ROOT_ENTRIES, total,
                     0xF9 if sides == 2 else 0xF8, spf, 10, sides, 0, 0)

    fat = bytearray(b"\0" * (spf * SECTOR))
    fat[0:3] = bytes([0xF8, 0xFF, 0xFF])

    def set_fat(n, value):
        off = n * 3 // 2
        if n % 2 == 0:
            fat[off] = value & 0xFF
            fat[off + 1] = (fat[off + 1] & 0xF0) | ((value >> 8) & 0x0F)
        else:
            fat[off] = (fat[off] & 0x0F) | ((value << 4) & 0xF0)
            fat[off + 1] = (value >> 4) & 0xFF

    root = bytearray(b"\0" * (root_sectors * SECTOR))
    next_cluster, entry = 2, 0

    for path in files:
        path = pathlib.Path(path)
        data = path.read_bytes()
        need = (len(data) + SPC * SECTOR - 1) // (SPC * SECTOR)
        if next_cluster + need - 2 > clusters:
            raise SystemExit("%s does not fit" % path.name)
        if entry >= ROOT_ENTRIES:
            raise SystemExit("too many files")

        start = next_cluster
        for k in range(need):
            here = start + k
            set_fat(here, 0xFFF if k == need - 1 else here + 1)
            at = (first_data + (here - 2) * SPC) * SECTOR
            img[at:at + SPC * SECTOR] = data[k * SPC * SECTOR:
                                             (k + 1) * SPC * SECTOR].ljust(
                                                 SPC * SECTOR, b"\0")
        next_cluster += need

        name, _, ext = path.name.partition(".")
        rec = (name.upper()[:8].ljust(8).encode("ascii")
               + ext.upper()[:3].ljust(3).encode("ascii"))
        # name, attribute, ten reserved bytes, time, date, first cluster, size
        struct.pack_into("<11sB10xHHHI", root, entry * 32,
                         rec, 0x20, 0x2861, 0x0C21, start, len(data))
        entry += 1

    for i in range(NFATS):
        at = (RESERVED + i * spf) * SECTOR
        img[at:at + len(fat)] = fat
    at = (RESERVED + NFATS * spf) * SECTOR
    img[at:at + len(root)] = root

    pathlib.Path(out).write_bytes(bytes(img))
    used = (next_cluster - 2) * SPC * SECTOR
    print("  %s  %d sectors, %d files, %d of %d bytes used"
          % (out, total, entry, used, clusters * SPC * SECTOR))


if __name__ == "__main__":
    build(sys.argv[1], int(sys.argv[2]), sys.argv[3:])
