#!/usr/bin/env python3
"""A dependency-free animated-GIF writer for 16-colour indexed frames.

Only what is needed here: one global palette, one image per frame, LZW with a
4-bit minimum code size, and a Netscape block so the result loops forever.
"""
import struct


def _lzw(indices, min_code_size):
    clear, end = 1 << min_code_size, (1 << min_code_size) + 1
    width = min_code_size + 1
    table = {bytes([i]): i for i in range(1 << min_code_size)}
    nxt = end + 1

    out, bits, nbits = bytearray(), 0, 0

    def emit(code):
        nonlocal bits, nbits
        bits |= code << nbits
        nbits += width
        while nbits >= 8:
            out.append(bits & 0xFF)
            bits >>= 8
            nbits -= 8

    emit(clear)
    prefix = b""
    for b in indices:
        cur = prefix + bytes([b])
        if cur in table:
            prefix = cur
            continue
        emit(table[prefix])
        if nxt < 4096:
            table[cur] = nxt
            nxt += 1
            if nxt - 1 == (1 << width) and width < 12:
                width += 1
        else:
            emit(clear)
            table = {bytes([i]): i for i in range(1 << min_code_size)}
            nxt, width = end + 1, min_code_size + 1
        prefix = bytes([b])
    if prefix:
        emit(table[prefix])
    emit(end)
    if nbits:
        out.append(bits & 0xFF)

    blocks = bytearray()
    for i in range(0, len(out), 255):
        chunk = out[i:i + 255]
        blocks.append(len(chunk))
        blocks += chunk
    blocks.append(0)
    return bytes(blocks)


def write_gif(path, width, height, frames, palette, scale=1):
    """frames is a list of (delay_centiseconds, index bytes)."""
    pal = list(palette)
    while len(pal) < 16:
        pal.append((0, 0, 0))
    pal = pal[:16]

    if scale > 1:
        scaled = []
        for delay, idx in frames:
            row_out = bytearray()
            for y in range(height):
                row = idx[y * width:(y + 1) * width]
                big = bytes(b for b in row for _ in range(scale))
                row_out += big * scale
            scaled.append((delay, bytes(row_out)))
        frames = scaled
        width, height = width * scale, height * scale

    g = bytearray(b"GIF89a")
    g += struct.pack("<HHBBB", width, height, 0xF3, 0, 0)   # 16-entry global table
    for c in pal:
        g += bytes(c)
    g += b"\x21\xFF\x0BNETSCAPE2.0\x03\x01\x00\x00\x00"     # loop forever

    for delay, idx in frames:
        g += b"\x21\xF9\x04\x04" + struct.pack("<H", max(2, delay)) + b"\x00\x00"
        g += b"\x2C" + struct.pack("<HHHHB", 0, 0, width, height, 0)
        g += bytes([4]) + _lzw(idx, 4)
    g += b"\x3B"
    open(path, "wb").write(bytes(g))
