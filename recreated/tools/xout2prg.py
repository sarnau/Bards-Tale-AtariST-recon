#!/usr/bin/env python3
"""Convert Mark Williams C's x.out (magic 0x0701) to a GEMDOS 0x601a PRG.

    python3 tools/xout2prg.py <x.out> --info        decode and report
    python3 tools/xout2prg.py <x.out> -o out.prg    convert

LINK LIKE THIS, or there will be no relocation table to convert:
    LD.PRG -r -d -o bt.prg S.O 00.O .. 16.O E.A V.A C.A L.A
`-r` alone emits relocations but leaves commons unallocated (bss collapses);
`-d` allocates them; `-R relocbase` does nothing.  A plain link emits none.

THE X.OUT LAYOUT, established empirically and verified on the full game image.
Header is 0x30 bytes.  Longs are MIDDLE-ENDIAN -- two words, HIGH word first,
each word itself little-endian: b0 b1 b2 b3 -> ((b1<<8|b0)<<16) | (b3<<8|b2).

    +0x06 word  little-endian 0x30, header size / offset to the first segment
    +0x08 long  TEXT     +0x0C seg2   +0x10 seg3   +0x14 seg4
    +0x18 long  DATA     +0x1C long BSS
    +0x24 long  symbol table size      +0x28 long  relocation size

SIX CONSECUTIVE SEGMENTS, in this file order:
    header, text, seg2, seg3, seg4, data, symbols, relocations, [trailer]
SIZE.PRG prints the six segment sizes in order, which is how they were
identified.  Verified on the game: 48+111680+32+1158+34226 = 147144 is exactly
where the symbol table starts, walked entry by entry to its end at 167450,
where 8360 relocation records then parse with zero failures.

Symbols: 22-byte entries -- 16-byte NUL-padded name, word type, ME long value.
Relocations: 5-byte records -- one opcode byte, then a ME long ADDRESS, the
offset being patched.  The opcode's low nibble is the target SEGMENT (0 text,
4 data, 7 bss/common; 1/3/5 also occur).  The value already at the patch site
is the target's segment-relative address.  A GEMDOS table needs ONLY the
addresses: TOS adds one load delta to the whole image, so segment and addend
are the linker's business, not ours.  Confirmed by reading an unlinked .O,
where records are still 5 bytes even though nothing is resolved yet.

*** THE ONE ASSUMPTION IN HERE ***
seg2 folds into PRG TEXT, seg4 into PRG DATA.  On the game image seg2 is 32 bytes
holding crystal/i_ptr/i_ptr2 -- library CODE -- and seg4 is 1158 bytes of
compiler dispatch tables.  The shipped program keeps both inside text (its jump
tables are what gen_c's halt_baddata() marks).  That is strong evidence but not
proof, and it has not been confirmed against the linker.  If it is wrong the
PRG will look structurally sound and misbehave at run time, so --info reports
the fold explicitly.  Do not treat the output as verified until it is checked.

A trailing section after the relocations (16 bytes on a small link, 12540 on
the game) is NOT identified.  It is not needed here: -r output is relocatable,
so it legitimately carries linkage data a final executable would not.
"""
import sys, struct

def me_long(b, o):
    return (((b[o + 1] << 8) | b[o]) << 16) | ((b[o + 3] << 8) | b[o + 2])

def le_word(b, o):
    return (b[o + 1] << 8) | b[o]

def read_xout(path):
    d = open(path, 'rb').read()
    if d[:2] != b'\x07\x01':
        raise SystemExit("%s: not an x.out (magic %s)" % (path, d[:2].hex()))
    h = {'hdrsize': le_word(d, 6), 'text': me_long(d, 8), 'f2': me_long(d, 0x0c),
         'f3': me_long(d, 0x10), 'f4': me_long(d, 0x14), 'data': me_long(d, 0x18),
         'bss': me_long(d, 0x1c), 'syms': me_long(d, 0x24), 'reloc': me_long(d, 0x28)}
    o = h['hdrsize']
    h['o_text'] = o;                      o += h['text'] + h['f2'] + h['f3']
    h['textlen'] = o - h['o_text']        # text + seg2 + seg3, contiguous
    h['o_data'] = o;                      o += h['f4'] + h['data']
    h['datalen'] = o - h['o_data']        # seg4 + data, contiguous
    h['o_syms'] = o;                      o += h['syms']
    h['o_reloc'] = o;                     o += h['reloc']
    h['o_trail'] = o
    h['trail'] = len(d) - o
    return d, h

def relocs(d, h):
    """Fixup addresses, from the 5-byte records."""
    out = []
    for i in range(h['o_reloc'], h['o_reloc'] + h['reloc'] - 4, 5):
        out.append((d[i], me_long(d, i + 1)))
    return out

def gemdos_table(addrs):
    """GEMDOS fixup table: first offset as a long, then delta bytes."""
    if not addrs:
        return struct.pack('>L', 0)
    out = struct.pack('>L', addrs[0]); prev = addrs[0]
    for a in addrs[1:]:
        dlt = a - prev
        if dlt == 0:
            continue                      # same longword patched twice
        while dlt > 254:
            out += b'\x01'; dlt -= 254
        out += bytes([dlt]); prev = a
    return out + b'\x00'

def main(argv):
    if len(argv) < 2:
        print(__doc__); return 2
    d, h = read_xout(argv[1])
    r = relocs(d, h)
    addrs = sorted(a for _, a in r)
    limit = h['textlen'] + h['datalen']
    print("  PRG text = text %d + seg2 %d + seg3 %d = %d"
          % (h['text'], h['f2'], h['f3'], h['textlen']))
    print("  PRG data = seg4 %d + data %d = %d" % (h['f4'], h['data'], h['datalen']))
    print("  bss %d  syms %d  reloc %d (%d records)  trailer %d"
          % (h['bss'], h['syms'], h['reloc'], len(r), h['trail']))
    bad = [a for a in addrs if a % 2 or a >= limit]
    print("  fixups: %d, range %d..%d, image is %d bytes -- %s"
          % (len(addrs), min(addrs) if addrs else 0, max(addrs) if addrs else 0, limit,
             "all even and in range" if not bad else "%d OUT OF RANGE/ODD" % len(bad)))
    if '--info' in argv:
        return 0
    if not r:
        print("\n  REFUSING: no relocation table; link with -r -d."); return 1
    if bad:
        print("\n  REFUSING: %d fixups fall outside the image." % len(bad)); return 1
    out = argv[argv.index('-o') + 1] if '-o' in argv else 'a.prg'
    hdr = struct.pack('>HLLLLLLH', 0x601A, h['textlen'], h['datalen'], h['bss'], 0, 0, 0, 0)
    body = d[h['o_text']:h['o_text'] + h['textlen']] + d[h['o_data']:h['o_data'] + h['datalen']]
    tab = gemdos_table(addrs)
    open(out, 'wb').write(hdr + body + tab)
    print("\n  wrote %s: %d bytes (28 hdr + %d text + %d data + %d fixup table)"
          % (out, 28 + len(body) + len(tab), h['textlen'], h['datalen'], len(tab)))
    return 0

if __name__ == '__main__':
    sys.exit(main(sys.argv))
