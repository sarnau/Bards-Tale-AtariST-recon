#!/usr/bin/env python3
"""Unpack a classic Macintosh resource fork, decoding what can be decoded.

    mac_rsrc.py <file/..namedfork/rsrc> <outdir>

Every resource is written out raw as TYPE_ID.bin so nothing is lost, and the
kinds worth reading get a companion file next to it: icons and the font as
PNGs, and the string lists, menus, dialogs and the rest as text.

The fork itself is four longs -- where the data is, where the map is, and how
big each is.  The map holds a type list, each entry naming a four-character
type, how many of that type there are, and where its reference list starts;
each reference gives an id, an offset into the name list, and an offset into
the data, where the resource is a long length followed by its bytes.

The Bard's Tale keeps its code here rather than in a fork of its own, so the
CODE segments come out too: Main, city, combat, guild, dungeon, interfac and
%A5Init, which is the same split the recreated Atari sources use.
"""
import os, struct, sys, zlib

# DITL item types, low seven bits; the high bit means disabled.
DITL_KIND = {0: "userItem", 1: "helpItem", 4: "button", 5: "checkBox",
             6: "radioButton", 7: "control", 8: "staticText", 16: "editText",
             32: "icon", 64: "picture"}


def pstr(b, at):
    n = b[at]
    return b[at + 1:at + 1 + n].decode("mac-roman", "replace"), at + 1 + n


def resources(path):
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
                name = m[k + 1:k + 1 + m[k]].decode("mac-roman", "replace")
            out.append((typ.decode("mac-roman"), rid, name,
                        attr_off >> 24, d[base + 4:base + 4 + ln]))
    return out


# ---- pictures --------------------------------------------------------------

def png(path, rows, scale=1):
    lines = []
    for r in rows:
        line = bytearray()
        for v in r:
            line += bytes(v) * scale
        for _ in range(scale):
            lines.append(line)
    raw = b"".join(b"\0" + bytes(l) for l in lines)

    def chunk(tag, data):
        return (struct.pack(">I", len(data)) + tag + data +
                struct.pack(">I", zlib.crc32(tag + data)))

    hdr = struct.pack(">IIBBBBB", len(rows[0]) * scale, len(lines), 8, 2, 0, 0, 0)
    open(path, "wb").write(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", hdr) +
                           chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def bits(data, at, w, h, pitch=None):
    """One-bit rows, set means black."""
    pitch = pitch or (w + 7) // 8
    rows = []
    for y in range(h):
        line = []
        for x in range(w):
            k = at + y * pitch + (x >> 3)
            v = data[k] if k < len(data) else 0
            line.append((0, 0, 0) if v >> (7 - (x & 7)) & 1 else (255, 255, 255))
        rows.append(line)
    return rows


def do_icon(body, stem):
    """ICN# is a 32x32 icon and the mask that goes with it.

    These are drawn the other way up from the usual Mac icon: three quarters
    of the bits are set, so the artwork is white on black rather than black on
    white, and every mask is a solid square.  That is the art, not a misread.
    """
    icon = bits(body, 0, 32, 32)
    mask = bits(body, 128, 32, 32)
    gap = [[(255, 0, 0)] * 2 for _ in range(32)]
    png(stem + ".png", [i + g + m for i, g, m in zip(icon, gap, mask)], scale=2)
    ink = sum(bin(b).count("1") for b in body[:128])
    solid = all(b == 0xFF for b in body[128:256])
    return "32x32, %d%% ink%s" % (100 * ink // 1024, ", solid mask" if solid else "")


def do_font(body, stem):
    """A bitmap strike: one row of glyphs, with a table saying where each starts."""
    (_, first, last, widmax, kernmax, ndesc, fw, fh,
     owt, asc, desc, lead, roww) = struct.unpack_from(">13h", body)
    image = 26
    png(stem + ".png", bits(body, image, roww * 16, fh, pitch=roww * 2), scale=2)
    loc = image + roww * 2 * fh
    n = last - first + 3
    with open(stem + ".txt", "w") as f:
        f.write("chars %d..%d  rect %dx%d  ascent %d descent %d leading %d\n"
                "widMax %d kernMax %d  strike %d px wide\n\n"
                % (first, last, fw, fh, asc, desc, lead, widmax, kernmax, roww * 16))
        for i in range(n - 1):
            a = struct.unpack_from(">H", body, loc + i * 2)[0]
            b = struct.unpack_from(">H", body, loc + i * 2 + 2)[0]
            if b > a:
                c = first + i
                ch = chr(c) if 32 <= c < 127 else ""
                f.write("  %3d %-3s x %4d width %2d\n" % (c, ch, a, b - a))
    return "%d..%d, %dx%d cell" % (first, last, fw, fh)


# ---- text ------------------------------------------------------------------

def do_strings(body, stem):
    n = struct.unpack_from(">H", body)[0]
    at = 2
    with open(stem + ".txt", "w") as f:
        for i in range(n):
            s, at = pstr(body, at)
            f.write("%3d  %s\n" % (i + 1, s))
    return "%d strings" % n


def do_menu(body, stem):
    mid, _, _, proc, _ = struct.unpack_from(">hhhhh", body)
    title, at = pstr(body, 14)
    lines = ["menu %d  %r" % (mid, title)]
    while at < len(body) and body[at]:
        name, at = pstr(body, at)
        icon, key, mark, style = body[at:at + 4]
        at += 4
        lines.append("    %-24s%s" % (name, "  cmd-" + chr(key) if key else ""))
    open(stem + ".txt", "w").write("\n".join(lines) + "\n")
    return "%r, %d items" % (title, len(lines) - 1)


def do_ditl(body, stem):
    n = struct.unpack_from(">h", body)[0] + 1
    at = 2
    lines = []
    for i in range(n):
        at += 4
        t, l, b, r = struct.unpack_from(">hhhh", body, at)
        at += 8
        kind = body[at]
        at += 1
        what = DITL_KIND.get(kind & 0x7F, "type %d" % (kind & 0x7F))
        if kind & 0x7F in (4, 5, 6, 8, 16):
            text, at = pstr(body, at)
            text = repr(text)
        else:
            ln = body[at]
            at += 1 + ln
            text = ""
        at += at & 1
        lines.append("  %2d %-10s %-9s (%d,%d)-(%d,%d) %s"
                     % (i + 1, what, "disabled" if kind & 0x80 else "", t, l, b, r, text))
    open(stem + ".txt", "w").write("\n".join(lines) + "\n")
    return "%d items" % n


def do_rect_res(body, stem, extra):
    t, l, b, r = struct.unpack_from(">hhhh", body)
    proc, vis = struct.unpack_from(">hh", body, 8) if len(body) >= 12 else (0, 0)
    open(stem + ".txt", "w").write(
        "bounds (%d,%d)-(%d,%d)  %dx%d\nproc %d\n%s\n" % (t, l, b, r, r - l, b - t, proc, extra))
    return "%dx%d at (%d,%d)" % (r - l, b - t, l, t)


def do_fref(body, stem):
    typ = body[:4].decode("mac-roman", "replace")
    icon = struct.unpack_from(">h", body, 4)[0]
    open(stem + ".txt", "w").write("file type %r uses local icon id %d\n" % (typ, icon))
    return "%r -> icon %d" % (typ, icon)


DECODE = {"ICN#": do_icon, "FONT": do_font, "STR#": do_strings,
          "MENU": do_menu, "DITL": do_ditl, "FREF": do_fref}


def main(path, out):
    os.makedirs(out, exist_ok=True)
    counts = {}
    for typ, rid, name, attrs, body in resources(path):
        safe = "".join(c if c.isalnum() else "_" for c in typ)
        stem = os.path.join(out, "%s_%d" % (safe, rid))
        open(stem + ".bin", "wb").write(body)
        note = ""
        try:
            if typ in DECODE:
                note = DECODE[typ](body, stem)
            elif typ in ("WIND", "DLOG", "ALRT"):
                tail = ("dialog item list %d" % struct.unpack_from(">h", body, 12)[0]
                        if typ != "WIND" and len(body) >= 14 else "")
                note = do_rect_res(body, stem, tail)
        except Exception as exc:                    # a malformed resource is data, not a crash
            note = "left raw: %s" % exc
        counts[typ] = counts.get(typ, 0) + 1
        print("  %-4s %6d  %7d bytes  %-18s %s"
              % (typ, rid, len(body), name, note))
    print("\n%d resources of %d types -> %s"
          % (sum(counts.values()), len(counts), out))


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("mac_rsrc.py <resource fork> <outdir>")
    main(sys.argv[1], sys.argv[2])
