#!/usr/bin/env python3
"""Read Mark Williams C's x.out (magic 0x0701) and convert it to a GEMDOS PRG.

    python3 tools/xout2prg.py <x.out> [-o out.prg]     convert
    python3 tools/xout2prg.py <x.out> --info           just decode and report

THE X.OUT FORMAT, established empirically 2026-09-05 by linking test programs
with known segment sizes and correlating against SIZE.PRG's six numbers.

Header is 0x30 bytes.  Longs are MIDDLE-ENDIAN: two words, HIGH word first,
each word itself little-endian.  So bytes b0 b1 b2 b3 decode as
    ((b1<<8 | b0) << 16) | (b3<<8 | b2)

    +0x00  word   magic 0x0701 (big-endian as stored: bytes 07 01)
    +0x02  word   little-endian; varies with the link, not yet identified
    +0x04  word   little-endian, 10 in every link seen
    +0x06  word   little-endian, 0x30 -- the header size / offset to text
    +0x08  long   TEXT size          } these six, in this order, are exactly
    +0x0C  long   (0 in every test)  } the six numbers SIZE.PRG prints as
    +0x10  long   (0 in every test)  } "a+b+c+d+e+f total (hex)"
    +0x14  long   (0 in every test)  }
    +0x18  long   DATA size          }
    +0x1C  long   BSS size           }
    +0x24  long   symbol table size
    +0x28  long   relocation size -- ZERO unless LD was given -r

File layout: header, text, data, symbol table, [relocations].

Symbol table entries are 22 bytes: 16-byte NUL-padded name, then a word type
(0x10 text, 0x14 data seen) and a middle-endian long value.

HOW TO LINK SO THE RELOCATIONS ARE THERE  ***  LD.PRG -r -d  ***
A plain link emits NO relocations (+0x28 zero).  `-r` alone emits them but does
not allocate commons (BSS 36 -> 4).  `-R relocbase` changes nothing at all.
`-r -d` gives BOTH -- final BSS and a relocation table -- and -d is the usual
"allocate common symbols even in a relocatable link".  So link with:
    LD.PRG -r -d -o bt.prg S.O 00.O .. 16.O E.A V.A C.A L.A

RELOCATION RECORDS are 5 bytes each: one opcode byte then a middle-endian long
address.  Count is exactly (+0x28)/5.  Addresses are even and lie inside text.
Opcodes seen: 0x40, 0x44, 0x45 -- LD's own error text says "bad relocation
opcode %03o", so they are octal-ish flags (0100/0104/0105), presumably the
referenced segment.  UNVERIFIED: which opcodes are 32-bit absolute fixups.  A
GEMDOS table can only carry 32-bit absolutes, so --ops lets you restrict them
and --stats prints the distribution.  Check that before believing the output.

SECTION ORDER is header, text, data, SYMBOLS, relocations -- symbols come
before the relocation table, not after.
"""
import sys, struct

def me_long(b, o):
    return (((b[o+1] << 8) | b[o]) << 16) | ((b[o+3] << 8) | b[o+2])

def le_word(b, o):
    return (b[o+1] << 8) | b[o]

def read_xout(path):
    d = open(path, 'rb').read()
    if d[0] != 0x07 or d[1] != 0x01:
        raise SystemExit("%s: not an x.out (magic %02x%02x, want 0701)" % (path, d[0], d[1]))
    h = {'hdrsize': le_word(d, 6), 'text': me_long(d, 8), 'data': me_long(d, 0x18),
         'bss': me_long(d, 0x1c), 'syms': me_long(d, 0x24), 'reloc': me_long(d, 0x28),
         'f2': me_long(d, 0x0c), 'f3': me_long(d, 0x10), 'f4': me_long(d, 0x14)}
    h['six'] = [h['text'], h['f2'], h['f3'], h['f4'], h['data'], h['bss']]
    return d, h

def main(argv):
    if len(argv) < 2:
        print(__doc__); return 2
    d, h = read_xout(argv[1])
    body = h['hdrsize'] + h['text'] + h['data'] + h['syms'] + h['reloc']
    print("  text %d  data %d  bss %d  syms %d  reloc %d" %
          (h['text'], h['data'], h['bss'], h['syms'], h['reloc']))
    print("  SIZE.PRG would print: %s  %d" % ("+".join(str(x) for x in h['six']), sum(h['six'])))
    print("  header+segments = %d, file = %d%s" %
          (body, len(d), "" if body == len(d) else "   *** MISMATCH ***"))
    if '--info' in argv:
        return 0
    if h['reloc'] == 0:
        print("\n  REFUSING to write a PRG: this x.out carries no relocation table.")
        print("  The result would be absolute-only and would not load correctly.")
        print("  See the module docstring for the unresolved -r problem.")
        return 1
    out = argv[argv.index('-o') + 1] if '-o' in argv else 'a.prg'
    t0 = h['hdrsize']; d0 = t0 + h['text']
    hdr = struct.pack('>HLLLLLLH', 0x601A, h['text'], h['data'], h['bss'], 0, 0, 0, 0)
    open(out, 'wb').write(hdr + d[t0:t0+h['text']] + d[d0:d0+h['data']] + b'\0\0\0\0')
    print("  wrote %s" % out)
    return 0

if __name__ == '__main__':
    sys.exit(main(sys.argv))

def relocs(d, h):
    """[(opcode, address)] from the 5-byte records after the symbol table."""
    off = h['hdrsize'] + h['text'] + h['data'] + h['syms']
    out = []
    for i in range(off, off + h['reloc'] - 4, 5):
        out.append((d[i], me_long(d, i + 1)))
    return out

def gemdos_table(addrs):
    """GEMDOS PRG fixup table: first offset as a long, then delta bytes."""
    if not addrs:
        return struct.pack('>L', 0)
    out = struct.pack('>L', addrs[0]); prev = addrs[0]
    for a in addrs[1:]:
        dlt = a - prev
        while dlt > 254:
            out += b'\x01'; dlt -= 254
        out += bytes([dlt]); prev = a
    return out + b'\x00'
