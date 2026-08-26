#!/usr/bin/env python3
"""The Huffman reader every port of the game shares.

recreated/src/huffman.c is the Atari version of it, and the Amiga and
Macintosh releases use the same one byte for byte: an 8-byte header of
(uncompressed bytes, compressed bits), then the code tree written into the bit
stream, then the data.  Reading the tree:

    0 -> internal node: left subtree, ONE SPARE BIT, right subtree
    1 -> leaf, and the next 8 bits are its byte

The spare bit is real -- build_huffman_tree calls huffman_read_bit between the
two subtrees and throws the answer away -- and a decoder that does not skip it
comes apart on the first tree it reads.

What settles that this is one codec and not three lookalikes: the Amiga's
CITY/city.path unpacks to the 900 bytes of g_city_map, which is what the
running Atari game has in memory and what the Macintosh release ships with no
compression at all.

One caveat the Atari code does not have to care about.  On the ST a picture's
tree comes from the shared CITYTREE file rather than the picture -- see
load_citytree, which builds the tree once and then points the bit reader at
the picture's own handle -- so ST pictures carry data with no tree in front of
it.  The Amiga and Mac put a tree in every file.  Pass a prebuilt root to
decompress() for the ST case.
"""
import struct


class Bits:
    """MSB first, starting past the 8-byte header, as huffman_read_bit does."""

    def __init__(self, data, at=8):
        self.d, self.at, self.mask = data, at, 0x80

    def bit(self):
        b = 1 if self.d[self.at] & self.mask else 0
        self.mask >>= 1
        if not self.mask:
            self.mask, self.at = 0x80, self.at + 1
        return b

    def byte(self):
        v = 0
        for _ in range(8):
            v = v << 1 | self.bit()
        return v & 0xFF


def read_tree(bs, depth=0):
    if depth > 64:
        raise ValueError("code tree runs too deep to be one")
    if bs.bit() == 0:
        left = read_tree(bs, depth + 1)
        bs.bit()                                     # the spare bit
        return (left, read_tree(bs, depth + 1))
    return bs.byte()


def header(data):
    """(uncompressed bytes, compressed bits)."""
    return struct.unpack_from(">II", data)


def decompress(data, count=None, root=None, partial=False):
    """Unpack one stream.

    count   how many bytes to produce; the header's figure by default.
    root    a tree built elsewhere, for the ST's shared-CITYTREE pictures.
    partial return what was decoded instead of raising when the bits run out.
            The Mac's two sound files need this: their streams end exactly on
            the bit count in the header but hold fewer bytes than its first
            figure claims, and what does come out is clean PCM throughout.
    """
    if count is None:
        count = header(data)[0]
    bs = Bits(data)
    if root is None:
        root = read_tree(bs)
    out = bytearray()
    try:
        while len(out) < count:
            n = root
            while isinstance(n, tuple):
                n = n[bs.bit()]
            out.append(n)
    except IndexError:
        if not partial:
            raise
    return bytes(out)
