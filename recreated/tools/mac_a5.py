"""Rebuild a classic Macintosh application's A5 globals from its %A5Init segment.

The tables that say how big each view piece is live in those globals, so the
artwork banks cannot be read without them.

The decoder is the segment's own code, CODE 7 at 0x4: a long size, a long base
(zero meaning A5-size), the block cleared, then a word run count and a stream
of runs.  Each run opens with a flag byte -- low nibble a length, bit 4 and
bit 7 extending it, bit 5 selecting add-into instead of copy, bit 6 adding A5
afterwards -- then a two- or three-byte offset from the base, then the bytes.
"""
import struct, sys


def rebuild(seg, at=0xCC):
    def u8():
        nonlocal at
        v = seg[at]; at += 1; return v

    size = struct.unpack_from(">i", seg, at)[0]; at += 4
    base = struct.unpack_from(">I", seg, at)[0]; at += 4
    if size <= 0:
        return b""
    g = bytearray(size)
    nruns = struct.unpack_from(">H", seg, at)[0]; at += 2
    at += 2                                    # d7, unused by the loop
    for _ in range(nruns):
        flag = u8()
        n = flag & 0x0F
        if flag & 0x10:
            n = (n << 8) | u8()
            if n & 0x800:                      # bclr #11 tested the old bit
                n = ((n & ~0x800) << 8) | u8()
        if flag & 0x80:                        # a count the loop never uses,
            d2 = u8()                          # but its bytes are still there
            if d2 & 0x80:
                d2 = ((d2 & 0x7F) << 8) | u8()
                if d2 & 0x4000:
                    u8()
        off = (u8() << 8) | u8()
        if off & 0x8000:
            off = ((off & 0x7FFF) << 8) | u8()
        if flag & 0x20:                        # add a value in, do not copy
            v = 0
            for _ in range(n):
                v = (v << 8) | u8()
            width = 4 if n > 2 else (2 if n == 2 else 1)
            old = int.from_bytes(g[off:off + width], "big")
            g[off:off + width] = ((old + v) & ((1 << (8 * width)) - 1)).to_bytes(width, "big")
        else:
            g[off:off + n] = seg[at:at + n]
            at += n
    return bytes(g)


def resources(path):
    """Every resource in a fork, as (type, id, name, bytes)."""
    d = open(path, "rb").read()
    doff, moff, dlen, mlen = struct.unpack_from(">IIII", d)
    m = d[moff:moff + mlen]
    tlo, nlo = struct.unpack_from(">HH", m, 24)
    out = []
    for i in range(struct.unpack_from(">H", m, tlo)[0] + 1):
        typ, cnt, rlo = struct.unpack_from(">4sHH", m, tlo + 2 + i * 8)
        for j in range(cnt + 1):
            rid, noff, attr_off, _ = struct.unpack_from(">hHII", m, tlo + rlo + j * 12)
            base = doff + (attr_off & 0xFFFFFF)
            ln = struct.unpack_from(">I", d, base)[0]
            name = ""
            if noff != 0xFFFF:
                k = nlo + noff
                name = m[k + 1:k + 1 + m[k]].decode("mac-roman")
            out.append((typ.decode("mac-roman"), rid, name, d[base + 4:base + 4 + ln]))
    return out


def globals_of(path):
    """The A5 globals of the application whose resource fork this is."""
    for typ, rid, name, body in resources(path):
        if typ == "CODE" and name == "%A5Init":
            return rebuild(body)
    raise SystemExit("%s: no %%A5Init segment" % path)


if __name__ == "__main__":
    g = globals_of(sys.argv[1])
    print("rebuilt %d bytes of globals" % len(g))
    for want, off in (("Start", 0x413E), ("Walls", 0x4158), ("images", 0x489A)):
        got = g[off:off + len(want)].decode("mac-roman", "replace")
        print("   0x%04x  %-8s %s" % (off, got, "OK" if got == want else "expected " + want))
