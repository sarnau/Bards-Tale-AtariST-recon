#!/usr/bin/env python3
"""Huffman decompressor for The Bard's Tale (Atari ST) resource files.

Ported from the game's own routines in BARD_unpacked.PRG:
open_compressed_file, build_huffman_tree, huffman_read_bit, huffman_read_byte
and huffman_decompress.

Container
---------
Every compressed resource begins with an 8-byte header.  The first longword is
the uncompressed size; the code skips all 8 bytes and starts the bit stream at
offset 8.  Bits are read MSB first, continuously -- the game refills a 512-byte
buffer as it goes, which is an I/O detail and not part of the format.

Tree
----
The code tree is written into the front of the same bit stream:

    bit 0   internal node: build the left subtree, READ AND DISCARD ONE BIT,
            then build the right subtree
    bit 1   leaf: the next 8 bits are the byte value

The discarded bit between the two subtrees is genuinely read and thrown away --
build_huffman_tree calls huffman_read_bit and never tests the result -- so the
encoder must emit a spare bit there.

Decoding walks the tree per bit: 0 takes the left branch, 1 the right, and a node
with no left child is a leaf.
"""

class BitReader:
    def __init__(self, data, start_bit_offset=8 * 8):
        self.d = data
        self.pos = start_bit_offset

    def bit(self):
        byte = self.d[self.pos >> 3]
        b = (byte >> (7 - (self.pos & 7))) & 1
        self.pos += 1
        return b

    def byte(self):
        v = 0
        for _ in range(8):
            v = (v << 1) | self.bit()
        return v & 0xFF


class Node:
    __slots__ = ("left", "right", "value")
    def __init__(self):
        self.left = self.right = None
        self.value = 0


MAX_NODES = 0x300           # the game's pool; more than this and it prints
                            # "out of nodes for Huffman" and returns NULL


def build_tree(br, budget=None):
    if budget is None:
        budget = [MAX_NODES]
    node = Node()
    if br.bit() == 0:
        budget[0] -= 2
        if budget[0] < 0:
            raise ValueError("out of nodes for Huffman")
        node.left = build_tree(br, budget)
        br.bit()                      # the spare bit, read and discarded
        node.right = build_tree(br, budget)
    else:
        node.value = br.byte()
    return node


def decompress(data, count=None, start=8):
    """Decode one stream.  count defaults to the size in the header."""
    if count is None:
        count = int.from_bytes(data[0:4], "big")
    br = BitReader(data, start * 8)
    root = build_tree(br)
    out = bytearray()
    for _ in range(count):
        n = root
        while n.left is not None:
            n = n.right if br.bit() else n.left
        out.append(n.value & 0xFF)
    return bytes(out), br


def uncompressed_size(data):
    return int.from_bytes(data[0:4], "big")


if __name__ == "__main__":
    import sys, pathlib
    for p in map(pathlib.Path, sys.argv[1:]):
        raw = p.read_bytes()
        want = uncompressed_size(raw)
        try:
            out, _ = decompress(raw)
            print("%-14s %6d packed -> %6d unpacked (header says %d) %s"
                  % (p.name, len(raw), len(out), want,
                     "OK" if len(out) == want else "MISMATCH"))
        except Exception as e:
            print("%-14s %6d  FAILED: %s" % (p.name, len(raw), e))
