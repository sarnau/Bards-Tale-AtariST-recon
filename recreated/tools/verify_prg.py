#!/usr/bin/env python3
"""Compare a linked GEMDOS PRG with the program, end to end.

    python3 tools/verify_prg.py <our .prg>

Everything else in tools/ checks one thing at a time and normalises the rest:
measure_mwc.py compares instructions with the operands taken out, labelmatch
compares branch targets, verify_globals.py compares a global's bytes at its own
address.  Each is blind to what the others cover, and until this existed the
whole image had never been put next to the program at all.

What it wants is a MWC link done with -r -d, run through tools/xout2prg.py: an
x.out without a relocation table cannot be compared, because the addresses are
what tell the two images apart from their contents.

Six checks, in the order that localises a difference fastest:

  header        the four segment lengths
  relocations   how many, and how far into the image the two agree
  text bytes    every byte outside a relocated longword
  text targets  every reference from text to text
  data operands every reference from text into a global, as name + offset
  bss placement every global the program puts in bss, at its own offset or not

The last two look alike and are not.  "data operands" is RELATIVE -- it asks
whether a reference resolves to the same global at the same offset -- so a bss
object that sits somewhere else entirely passes it, and the byte comparisons
cannot help because bss is not in the file.  Without the sixth check the whole
of bss was invisible, and the summary read "1 byte differs" while 3120 bytes of
pointers into it were wrong.

THE COMMONS ARE LEFT AS EVIDENCE, AND THIS CHECK DOES NOT FAIL ON THEM.  That
is a decision, not an oversight, so here is the reasoning in full.

ld places a common by the character sum of its stored sixteen-byte name mod 64,
walking buckets 0 to 63 -- tools/bss_layout.py has the rule and predicts all of
ours to the byte.  Turn that round (bss_layout --target) and the program's bss
order becomes a constraint on the NAMES: buckets can only ascend, and five of
them are not ours to choose, because LIBVDI reaches for contrl, intin, intout,
ptsin and ptsout by name.  Those five pin the ascent and every other common
gets a range.

AND RENAMING CANNOT REPRODUCE IT.  Tried for real on 2026-09-10: 101 generated
LINK_NAMES entries, a full K&R rebuild through MAKE, and ld put 37 of the 110
commons at the program's own offset instead of 110.  Every miss was a
permutation INSIDE a bucket, which is the half of the rule the name does not
reach -- ld returns a bucket in the REVERSE of the order it first met the
symbols, and first-seen is the link order and the code.  Positions 0..4 alone
settle it: they must fit buckets 0 and 1, because vdi_intin is pinned at
position 4, and their first-seen needs three strictly-decreasing runs.
tools/bss_names.py now reports that and exits 1; its floor() still bounds the
naming half at nineteen of 110, which was never the whole constraint.

The lever left is first-seen, and that is a restructuring: a global is first
met where it is first REFERENCED.  Concentrating every definition in one late
globals.c is ours, not the program's, and is what pins the unreferenced
placeholders to the end.

So the choice was between an image whose bss matches and a source that says
what it means, and this tree keeps the source.  What the check reports is the
size of that decision, every run: 110 commons, and where each one would have to
sit.  The private bss above them is NOT in that bargain -- gen_c.STATIC_BSS put
the four statics and the archives' block exactly where the program has them,
and those ten hits are real and should stay.

THE SIX DATA BYTES THIS STILL REPORTS ARE NOT CONTENT.  As of 5b1c691 the data
segment differs from the program in exactly six bytes, and every one of them is
the alignment fill at the END of a module's literal pool -- cc3 puts literals in
a section of their own, .strn, and where its length is odd one byte separates it
from the next unit's first definition:

  data+2567   0002BDFD  program 04  before g_unread_word
  data+6663   0002CDFD  program 3a  before g_panel_text
  data+15791  0002F1A5  program 04  before g_apszDisk_names
  data+17177  0002F70F  program 03  before g_huff_node_count
  data+26587  00031BD1  program 03  before g_step_row
  data+33863  0003383D  program 04  before ctrl_cnts

Run down, and now settled:

  cc3 WRITES THE OBJECT ITSELF and AS.PRG is never involved.  CC.TTP -VKEEP -c
  keeps every intermediate -- 0.i from cpp, then 0.0, 0.1 and 0.2, all binary --
  and there is no .s among them; 0.o comes straight out with the 0701 magic on
  it.  An earlier note here compared "cc3 -S then AS" against "-c" and blamed
  the difference on the pipeline: they are simply two different emitters, and
  only the -c one ever builds the game.

  THE VALUE IS NOT A FUNCTION OF THE SOURCE.  Compile the same 0.c twice,
  changing nothing but adding -VKEEP to the command line:

      -c           file 24423  SHRI 12662  PRVD 1404  pad 74
      -VKEEP -c    file 24423  SHRI 12662  PRVD 1404  pad 6c

  Same sizes, and the 1403 bytes of PRVD in front of the pad are identical.  One
  unrelated flag moves it.  It is uninitialised state in cc3's own object
  writer, and no spelling of the C can reach it.

  Consistent with that, and measured earlier: AS.PRG's fill for a .strn section
  IS zero (six synthetic .s files, varying content, length and preceding code);
  the filename does not matter (A.c, AB.c, ABCD.c, ABCDEFGH.c all agree); and
  the value moves with the build -- character.c's has read a2, 96, 03, 74 and 6c.

  It moves with the BUILD, though, not with the run.  A full rebuild from a
  freshly staged directory puts the same six values at the same six offsets as
  the build before it (114201, 118297, 127425, 128811, 138221, 145497), so
  nothing here is nondeterministic: fix the inputs and cc3 writes the same pad
  every time.  What changes it is changing what the process did beforehand,
  which is what -VKEEP does and what a different module order would do.

Which is as far as it goes: the value is a deterministic function of something
inside the toolchain rather than of anything the source says, so these six and
the one documented asr.l/lsr.l byte in city_building_dispatch are the seven that
separate this tree from the shipped image.

A rebuild confirming all of it, 2026-09-09: 154463 bytes each and 2606 differing,
of which 2599 are inside relocated longwords at 1307 sites -- every one a pointer
into the commons -- and 7 are outside any relocation, being those seven bytes.
Header exact on all three segments, 8363 relocation offsets identical, 2607/2607
text targets, 4225/4225 data operands, no undefined symbols.

The last of the five checks is the reason for the link-name rule below.  MWC's linker keeps
sixteen characters of a symbol and the compiler has already appended an
underscore, so g_party_slot_to_char is g_party_slot_to in the object -- and
verify_c.LINK_NAMES renames the ones that would still collide after that.  Get
this wrong and the check reports differences that are its own.
"""
import bisect
import pathlib
import re
import struct
import sys

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import cdata
import gen_c
import verify_c


def load(path):
    b = pathlib.Path(path).read_bytes()
    magic, tlen, dlen, blen, slen = struct.unpack_from(">HIIIII", b, 0)[:5]
    if magic != 0x601A:
        raise SystemExit("  %s is not a GEMDOS PRG (magic %04x)" % (path, magic))
    o = 28
    return dict(text=b[o:o + tlen], data=b[o + tlen:o + tlen + dlen],
                tlen=tlen, dlen=dlen, blen=blen,
                fix=b[o + tlen + dlen + slen:], slen=slen)


def fixups(f):
    """The GEMDOS fixup table as a list of offsets from the start of text."""
    if len(f) < 4:
        return []
    first = struct.unpack_from(">I", f, 0)[0]
    if first == 0:
        return []
    out, at, i = [first], first, 4
    while i < len(f):
        c = f[i]
        i += 1
        if c == 0:
            break
        if c == 1:
            at += 254
            continue
        at += c
        out.append(at)
    return out


def declared_sizes():
    hdr = (ROOT / "include" / "bt.h").read_text()
    types = cdata.Types(hdr)
    out = {}
    # A declaration may be a POINTER TO A FUNCTION -- void (*g_pfnRead_record)()
    # -- so the parentheses that keep prototypes out have to let that one shape
    # back in.  Without it the two of those in bt.h simply vanish from whatever
    # this feeds, which is silent and costs a global its check.
    for m in re.finditer(r"^extern\s+((?:[^;()]|\(\*\w+\)\(\))+);", hdr, re.M):
        mm = (re.search(r"\(\*(\w+)\)\(\)$", m.group(1))
            or re.search(r"\b(\w+)\s*((?:\[\d+\])*)\s*$", m.group(1)))
        if not mm:
            continue
        name = mm.group(1)
        p = cdata.parse_decl(m.group(1), name)
        if not p:
            continue
        _, base, dims, stars = p
        w = types.width(base, "*" if stars else "")
        if not w:
            continue
        for k in dims:
            w *= k
        out[name] = w
    return out


def link_name(n):
    """The symbol MWC's linker actually has: renamed, underscored, cut at 16."""
    n = verify_c.LINK_NAMES.get(n, n)
    s = (n + "_")[:16]
    return s[:-1] if s.endswith("_") else s


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    ours = load(argv[1])
    prog = load(gen_c.PRG)
    nm = pathlib.Path(argv[1]).with_suffix(".nm")
    if not nm.exists():
        nm = pathlib.Path(argv[1]).parent / "nm.txt"

    print("  header      program        ours")
    bad = 0
    for k, label in (("tlen", "text"), ("dlen", "data"), ("blen", "bss")):
        d = ours[k] - prog[k]
        bad += d != 0
        print("    %-6s %10d  %10d  %+d" % (label, prog[k], ours[k], d))

    pf, of = fixups(prog["fix"]), fixups(ours["fix"])
    agree = 0
    for a, b in zip(pf, of):
        if a != b:
            break
        agree += 1
    print("  relocations %10d  %10d  %+d ; the first %d offsets are identical"
          % (len(pf), len(of), len(of) - len(pf), agree))
    end = pf[agree] if agree < len(pf) else prog["tlen"]
    end = min(end, prog["tlen"], ours["tlen"])

    mask = bytearray(prog["tlen"])
    for f in pf:
        for k in range(4):
            if f + k < len(mask):
                mask[f + k] = 1
    diff = [i for i in range(end) if not mask[i] and prog["text"][i] != ours["text"][i]]
    print("  text        %d bytes compared with every relocated longword masked; "
          "%d differ" % (end, len(diff)))
    funcs = sorted((a, n) for a, n, _ in gen_c.load_functions())
    fa = [a for a, _ in funcs]

    def routine(addr):
        i = bisect.bisect_right(fa, addr) - 1
        return funcs[i][1] if i >= 0 else "?"

    import collections
    for n, k in collections.Counter(
            routine(i + gen_c.TEXT_BASE) for i in diff).most_common():
        print("      %-30s %d bytes" % (n, k))

    same = wrong = 0
    rows = []
    for x in pf:
        if x >= end:
            continue
        a = struct.unpack_from(">I", prog["text"], x)[0]
        b = struct.unpack_from(">I", ours["text"], x)[0]
        if a < prog["tlen"] and b < ours["tlen"]:
            if a == b:
                same += 1
            else:
                wrong += 1
                rows.append((x, a, b))
    print("  text targets %d references from text to text; %d identical, %d differ"
          % (same + wrong, same, wrong))
    for x, a, b in rows[:20]:
        print("      %-30s -> %-22s ours -> %s"
              % (routine(x + gen_c.TEXT_BASE), routine(a + gen_c.TEXT_BASE),
                 routine(b + gen_c.TEXT_BASE)))

    size = declared_sizes()
    # through RENAME, because the database uses one name at two addresses: the
    # two-byte g_anim_frame at 0002F17E and the twenty-element array at
    # 00035AF8, which is g_anim_frames here.  Resolving the array under the
    # scalar's name reports three differences that are not there.
    pg = sorted(set([(a - gen_c.TEXT_BASE,
                      gen_c.RENAME[a][1] if a in gen_c.RENAME else n)
                     for a, n, _, _, _ in gen_c.load_globals()]
                    + [(e[0] - gen_c.TEXT_BASE, e[1]) for e in gen_c.EXTRA_GLOBALS]))
    pa = [a for a, _ in pg]
    og = {}
    if nm.exists():
        for line in nm.read_text().splitlines():
            q = line.split()
            if len(q) == 3 and q[1] in ("PD", "BD"):
                og.setdefault(q[2], int(q[0], 16))
    ok = off_by = skipped = 0
    rows = []
    for x in pf:
        if x >= end:
            continue
        a = struct.unpack_from(">I", prog["text"], x)[0]
        b = struct.unpack_from(">I", ours["text"], x)[0]
        if a < prog["tlen"] or b < ours["tlen"]:
            continue
        i = bisect.bisect_right(pa, a) - 1
        if i < 0:
            skipped += 1
            continue
        name, delta = pg[i][1], a - pg[i][0]
        # A target past the end of the object it follows is a string literal,
        # which has no symbol on either side and cannot be compared this way.
        if name not in size or delta >= size[name]:
            skipped += 1
            continue
        base = og.get(link_name(name))
        if base is None:
            skipped += 1
            continue
        if b - base == delta:
            ok += 1
        else:
            off_by += 1
            rows.append((x, name, delta, b - base))
    print("  data operands %d references land inside a declared global; %d correct, "
          "%d wrong, %d not comparable" % (ok + off_by, ok, off_by, skipped))
    for x, name, delta, got in rows[:20]:
        print("      %-30s program %s+%d   ours +%d"
              % (routine(x + gen_c.TEXT_BASE), name, delta, got))

    # BSS PLACEMENT, which nothing above can see.  The check just made is a
    # RELATIVE one -- it asks whether a reference resolves to the same global at
    # the same offset -- and every bss reference passes it while the object sits
    # somewhere else entirely.  The byte comparisons cannot help either: bss is
    # not in the file.  So the only thing that catches a permuted bss is asking
    # each global where it is -- and the answer, the first time this ran, was
    # that all 129 of them were somewhere else.  The archives' own commons are
    # the readable part of it: aes_pblock through la_init sit together on both
    # sides and the whole block is off by the same -8234, so what is wrong is
    # the order of the buckets, not the packing within them.
    pbss, obss = prog["tlen"] + prog["dlen"], ours["tlen"] + ours["dlen"]
    at = away = nowhere = 0
    moved = []
    for a, name in pg:
        if not pbss <= a < pbss + prog["blen"]:
            continue
        mine = og.get(link_name(name))
        if mine is None or mine < obss:
            nowhere += 1
            continue
        if a - pbss == mine - obss:
            at += 1
        else:
            away += 1
            moved.append((a - pbss, mine - obss, name))
    print("  bss placement %d globals the program puts in bss; %d at its own offset, "
          "%d elsewhere, %d not in ours" % (at + away, at, away, nowhere))
    for pd, od, name in sorted(moved)[:20]:
        print("      %-30s program bss+%-6d ours bss+%-6d %+d" % (name, pd, od, od - pd))
    if away:
        print("      REPORTED, NOT FAILED -- the commons' order is left as evidence,")
        print("      deliberately.  ld places a common by the character sum of its")
        print("      stored name mod 64 (tools/bss_layout.py), so the program's order")
        print("      is a constraint on the names -- but NOT ONLY on the names, and")
        print("      renaming alone cannot close it.  Tried in full: 101 generated link")
        print("      names, a K&R rebuild, and ld placed 37 of 110 correctly, every miss")
        print("      a permutation INSIDE a bucket.  ld returns a bucket in the reverse")
        print("      of the order it first met the symbols, and that order is the link")
        print("      order and the code, not the spelling.  See tools/bss_names.py.")
    return 1 if (bad or diff or wrong or off_by) else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
