#!/usr/bin/env python3
"""Convert Mark Williams C's x.out (magic 0x0701) to a GEMDOS 0x601a PRG.

    python3 tools/xout2prg.py <x.out> --info        decode and report
    python3 tools/xout2prg.py <x.out> -o out.prg    convert

GEMFIX.PRG IS THE OFFICIAL CONVERTER and ships in the same directory; the
driver's own last step is `gemfix.prg l.out c:\\hello.prg`.  This exists to
read an x.out statically on the host, and as a cross-check on GEMFIX.

** CHECKED AGAINST GEMFIX ON THE WHOLE GAME, 2026-09-05, and the loadable image
is BYTE-IDENTICAL. ** Both were run on the same -r -d l.out (17 modules, four
archives).  GEMFIX's file is 175075 bytes, ours 154567, and ours is an exact
PREFIX: header, text, data and the whole relocation table agree byte for byte.
The 20508 GEMFIX adds are a 48-byte x.out header followed by that l.out's own
symbol table unchanged (48 + 20460 = 20508 exactly) -- appended AFTER the fixup
table, with the GEMDOS header's symbol field left at 0, so TOS loads none of
it.  It is there for a debugger, not for the loader.  We do not write it; if a
byte-for-byte match with GEMFIX is ever wanted, that block is the only
difference.

LINK LIKE THIS, or there will be no relocation table to convert:
    LD.PRG -r -d -o bt.prg S.O 00.O .. 16.O E.A V.A C.A L.A
`-r` alone emits relocations but leaves commons unallocated (bss collapses);
`-d` allocates them.  A plain link emits none.  `-R base` is NOT a no-op --
LD parses it and it sets the output base; our output was byte-identical only
because the value we passed happened to match the default.

THE HEADER.  Longs are MIDDLE-ENDIAN -- two words, HIGH word first, each word
itself little-endian: b0 b1 b2 b3 -> ((b1<<8|b0)<<16) | (b3<<8|b2).  Header
size is a FIELD at +0x06 and is read, not assumed; the word at +0x04 says how
many size fields follow (10 on both files here, the last one always zero).

NINE SEGMENTS, from LD's own NULL-terminated name table -- {shared, private,
bss} x {instruction, data}, PDP-11 separate-I&D with shareable pure text:

    +0x08 SHRI   shared instruction (text)        file-resident
    +0x0C PRVI   private instruction             file-resident
    +0x10 BSSI   uninitialised instruction       NOT resident
    +0x14 SHRD   shared data = READ-ONLY data    file-resident
    +0x18 PRVD   private data (writable init)    file-resident
    +0x1C BSSD   bss                             NOT resident
    +0x20 DEBUG                                  file-resident
    +0x24 SYM    symbol table
    +0x28 REL    relocations

    PRG TEXT = SHRI + PRVI     PRG DATA = SHRD + PRVD     PRG BSS = BSSD

THE FOLD IS NOT AN ASSUMPTION ANY MORE.  GEMFIX -- the vendor's own converter
-- decides it, and was run on a small l.out to read the answer off directly:
    l.out SHRI 10380 PRVI 0 SHRD 138 PRVD 612 BSSD 332
    PRG   TEXT 10380        DATA 750          BSS 332
so TEXT = SHRI+PRVI (not +SHRD, which would give 10518) and DATA = SHRD+PRVD
(not PRVD alone, which would give 612).  SHRD is read-only DATA, not text.

That run had PRVI = 0, so it could not show where a NON-ZERO PRVI goes.  The
shipped game settles that, because it was built by this same toolchain: our
PRVI is 32 bytes (crystal, i_ptr, i_ptr2), and the LAST 32 BYTES OF THE
ORIGINAL'S TEXT are those same 32 bytes -- 28 of 32 identical, and the 4 that
differ are two absolute address operands, both of them relocation sites in our
own fixup table, both shifted by the same constant (our data sits 11522 bytes
off the original's).  So PRVI is appended to SHRI at the END of text.

The fold cannot crash either way -- GEMDOS loads TEXT and DATA contiguously
under one delta, so it changes only the declared sizes.
SHRD is the compiler's doing, not the linker's: cc0 assigns it for MWC's
`readonly` keyword, and `readonly int t[4]={1,2,3,4}` was observed to emit
.shrd where a plain one emits .prvd.  PRVI is likewise hand-declared -- the
shipped CRYSTAL.S says `.prvi` on line 9, which is why crystal lands there.

FILE ORDER is the resident segments in segment order, so BSSI and BSSD take no
file space and DEBUG sits between PRVD and the symbols:

    header, SHRI, PRVI, SHRD, PRVD, DEBUG, symbols, relocations, [trailer]

Verified on the game image: 48+111680+32+1158+34226+0 = 147144 is exactly where
the symbol table starts, and it ends at 167450 where the relocations parse with
zero failures.  The same arithmetic closes CRTS0.O to the byte (614).

Symbols: 22-byte entries -- 16-byte NUL-padded name, word type, ME long value.

Relocations: VARIABLE LENGTH, and the type byte's low nibble is the class.
Classes 0-5 are segment-relative and take 5 bytes (type, then a ME long
ADDRESS -- the offset being patched).  Class 7 is EXTERNAL and takes 7: a
segment-relative addend at the patch site already says where it points, but an
external one cannot say WHICH external, so a little-endian word symbol index
follows.  A common is an external until the linker allocates it.  NEVER size
this table by dividing.  A completed -r -d link resolves everything, so the
game image carries no class 7 at all and every record there is 5 bytes; the
wide form shows up in unlinked objects -- CRTS0.O is 9 class-7 records at 7
bytes plus 1 class-4 at 5, which is exactly its declared 68.

A GEMDOS table needs ONLY the addresses: TOS adds one load delta to the whole
image, so segment and addend are the linker's business, not ours.

THE TRAILING BYTES AFTER THE RELOCATIONS ARE SLACK, NOT A SECTION.  Truncate
at reloc_offset + REL and ignore them; never try to parse them.

LD sizes and pre-grows the output before pass 2 runs: size = filesize(area)
sums every area, and at that moment the relocation area is the sum of the INPUT
objects' relocation sections, which count every external record at its full 7
bytes.  Pass 2 then resolves those references, rewrites each as a 5-byte
segment-relative record, and decrements the declared size by the 2 the symbol
index no longer needs.  Grown for 7-byte records, written with 5-byte ones,
and nothing overwrites the difference.  So the header stays RIGHT -- REL
matches what was written, because a_len was decremented in step -- and the file
is simply longer than its header describes.

The content is LD's own stack residue: fextend_ fills from an uninitialised
512-byte buffer, written repeatedly.  Verified on the game image: the 12540
bytes are one 512-byte block repeated 25 times and truncated (24 full blocks,
all byte-identical, remainder the same block's prefix).  That is why it looks
55% zero with plausible-looking big-endian longs in it -- they are LD's
addresses, not the program's.

Unlinked objects have no such tail: nothing has been rewritten, so there is no
over-estimate.  One mechanism, three faces -- it is also why CRTS0.O carries
the 7-byte form and a completed link carries none.

Consequence: any tool that hashes or diffs whole l.out files is comparing stack
residue.  Compare segments, not files.
"""
import sys, struct

SEGS = ["SHRI", "PRVI", "BSSI", "SHRD", "PRVD", "BSSD", "DEBUG", "SYM", "REL"]
RESIDENT = (0, 1, 3, 4, 6)          # BSSI and BSSD occupy no file space


def me_long(b, o):
    return (((b[o + 1] << 8) | b[o]) << 16) | ((b[o + 3] << 8) | b[o + 2])


def le_word(b, o):
    return (b[o + 1] << 8) | b[o]


def read_xout(path):
    d = open(path, 'rb').read()
    if d[:2] != b'\x07\x01':
        raise SystemExit("%s: not an x.out (magic %s)" % (path, d[:2].hex()))
    h = {'hdrsize': le_word(d, 6)}
    for i, n in enumerate(SEGS):
        h[n] = me_long(d, 8 + 4 * i)
    # BSSI is address space with no bytes behind it.  It is zero everywhere we
    # have looked, and we have no file that shows how a non-zero one is meant
    # to join TEXT, so refuse rather than guess and emit a plausible wrong PRG.
    if h['BSSI']:
        raise SystemExit("BSSI is %d, not 0: unhandled, refusing" % h['BSSI'])
    o = h['hdrsize']
    h['o_text'] = o;   h['textlen'] = h['SHRI'] + h['PRVI'];  o += h['textlen']
    h['o_data'] = o;   h['datalen'] = h['SHRD'] + h['PRVD'];  o += h['datalen']
    h['o_debug'] = o;                                         o += h['DEBUG']
    h['o_syms'] = o;                                          o += h['SYM']
    h['o_reloc'] = o;                                         o += h['REL']
    h['o_trail'] = o
    h['trail'] = len(d) - o
    return d, h


def relocs(d, h):
    """(class, address) pairs.  Records are 5 bytes, or 7 for class 7."""
    out, i, end = [], h['o_reloc'], h['o_reloc'] + h['REL']
    while i < end:
        t = d[i]
        wide = (t & 0x0f) == 7
        if i + (7 if wide else 5) > end:
            raise SystemExit("relocation record at %d runs past the table" % i)
        out.append((t & 0x0f, me_long(d, i + 1)))
        i += 7 if wide else 5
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
    print("  segments: " + "  ".join("%s %d" % (n, h[n]) for n in SEGS))
    print("  PRG text = SHRI %d + PRVI %d = %d" % (h['SHRI'], h['PRVI'], h['textlen']))
    print("  PRG data = SHRD %d + PRVD %d = %d" % (h['SHRD'], h['PRVD'], h['datalen']))
    print("  PRG bss  = BSSD %d" % h['BSSD'])
    wide = sum(1 for c, _ in r if c == 7)
    print("  syms %d (%d entries)  reloc %d (%d records, %d external)  trailer %d"
          % (h['SYM'], h['SYM'] // 22, h['REL'], len(r), wide, h['trail']))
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
    hdr = struct.pack('>HLLLLLLH', 0x601A, h['textlen'], h['datalen'], h['BSSD'], 0, 0, 0, 0)
    body = d[h['o_text']:h['o_text'] + h['textlen']] + d[h['o_data']:h['o_data'] + h['datalen']]
    tab = gemdos_table(addrs)
    open(out, 'wb').write(hdr + body + tab)
    print("\n  wrote %s: %d bytes (28 hdr + %d text + %d data + %d fixup table)"
          % (out, 28 + len(body) + len(tab), h['textlen'], h['datalen'], len(tab)))
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
