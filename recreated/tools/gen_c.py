#!/usr/bin/env python3
"""Rebuild compilable C sources for The Bard's Tale from the Ghidra database.

Everything here is generated.  The inputs are the cached decompilation in
.cache/, the cached disassembly in .cache_asm/, and the three symbol exports in
../extracted/symbols/.

Module boundaries are address ranges.  A 1987 linker lays translation units down
in order, so a contiguous run of functions is very close to one original source
file; the names are mine, the groupings are the binary's.

The standard library is not recreated.  Everything from crys_if at 0x2AD30 to the
end of the text is the toolchain's own: the AES and VDI bindings, the GEMDOS and
BIOS trap stubs, the Line-A entries, the 32-bit multiply and divide helpers, and
exit.  Those are declared in bt.h and left alone.

Two blocks are hand-written assembly, not C, and are emitted as .s rather than
guessed at: the interrupt and blitter module at 0x2015A, and the digitised-sound
driver at 0x2A958.  Their parameters arrive in registers, so giving them C
prototypes with stack arguments would be wrong.
"""
import re, struct, pathlib, collections, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gas

ROOT = pathlib.Path(__file__).resolve().parents[1]
SYM = ROOT.parent / "extracted" / "symbols"
PRG = ROOT.parent / "extracted" / "disk_a" / "BARD_unpacked.PRG"
CACHE, ACACHE = ROOT / ".cache", ROOT / ".cache_asm"
SRC, INC = ROOT / "src", ROOT / "include"

TEXT_BASE, FILE_HDR = 0x10000, 0x1C
LIB_START = 0x2AD30                      # crys_if: the toolchain's own code

# One name in the database covers two different objects: a scalar tick counter
# and, elsewhere, the per-animation frame counters.  The array gets a distinct
# name here, and the uses that index it are rewritten to match.
RENAME = {0x35af8: ("g_anim_frame", "g_anim_frames")}

# (first address, file name, one-line description)
MODULES = [
    (0x10000, "start.s",    "startup stub"),
    (0x10054, "character.c","main, the character screen, items, and the small helpers"),
    (0x131ca, "combat.c",   "combat, spells and monsters"),
    (0x1a488, "guild.c",    "the Adventurer's Guild and character creation"),
    (0x1b41a, "gem.c",      "GEM, the status panels, the mouse and the timers"),
    (0x1bdc8, "savefile.c", "the character directory and the character files"),
    (0x1c8e4, "screen.c",   "the cast list, the palette and text output"),
    (0x1e67e, "picture.c",  "pictures, the icon row and the interface widgets"),
    (0x1f438, "mainloop.c", "the character records, the main loop and chests"),
    (0x1fd7a, "huffman.c",  "the resource reader and the Huffman decoder"),
    (0x2015a, "isr.s",      "interrupts and the view blitters"),
    (0x214be, "font.c",     "the font and the element lists"),
    (0x21742, "city.c",     "Skara Brae: the buildings and what happens in them"),
    (0x251b4, "cityview.c", "the city view and its tiles"),
    (0x25e3c, "dungeon.c",  "the dungeon: movement, the view and the specials"),
    (0x2a348, "sound.c",    "the sound driver and the instruments"),
    (0x2a958, "digi.s",     "the digitised-sound output loop"),
    (LIB_START, None,       "the toolchain's own library -- not recreated"),
]


def load_functions():
    out = []
    for line in (SYM / "functions.txt").read_text().splitlines():
        p = line.split(None, 2)
        if len(p) == 3 and len(p[0]) == 8:
            try:
                out.append((int(p[0], 16), p[1], p[2]))
            except ValueError:
                pass
    return out


def load_globals():
    out = []
    pat = re.compile(r"([0-9a-f]{8})\s+(\S+)\s+(.+?)\s+(\d+)\s+(\S*)\s*$")
    for line in (SYM / "globals.txt").read_text().splitlines():
        if line.startswith("#") or not line.strip():
            continue
        m = pat.match(line.rstrip() + " ")
        if m:
            out.append((int(m.group(1), 16), m.group(2), m.group(3).strip(),
                        int(m.group(4)), m.group(5)))
    return out


def module_of(addr):
    pick = MODULES[0]
    for m in MODULES:
        if addr >= m[0]:
            pick = m
    return pick


def prg():
    return PRG.read_bytes()


def read_at(data, addr, n):
    off = addr - TEXT_BASE + FILE_HDR
    return data[off:off + n]


def relocated():
    """The program as the loader leaves it in memory.

    A GEMDOS PRG stores every absolute address relative to zero and carries a
    table of the places to fix up: a first longword offset, then bytes, where 1
    means skip 254 and anything else is the distance to the next one.  Without
    this the file's addresses are all short by the load address, which is exactly
    what a byte-for-byte comparison would trip over.
    """
    d = bytearray(PRG.read_bytes())
    tlen, dlen, blen, slen = struct.unpack_from(">IIII", d, 2)
    pos = FILE_HDR + tlen + dlen + slen
    if pos + 4 > len(d):
        return bytes(d)
    off = struct.unpack_from(">I", d, pos)[0]
    pos += 4
    if off == 0:
        return bytes(d)
    at = FILE_HDR + off
    while True:
        v = struct.unpack_from(">I", d, at)[0]
        struct.pack_into(">I", d, at, (v + TEXT_BASE) & 0xFFFFFFFF)
        if pos >= len(d):
            break
        b = d[pos]
        pos += 1
        if b == 0:
            break
        at += 254 if b == 1 else b
    return bytes(d)


# --------------------------------------------------------------------------
# types
# --------------------------------------------------------------------------

# What Ghidra prints for a value whose type it never pinned down.
UNDEF = {
    "undefined8": "unsigned long long", "undefined4": "uint", "undefined3": "uint",
    "undefined2": "ushort", "undefined1": "byte", "undefined": "byte",
}

TYPEMAP = {
    "pointer": "void *", "dword": "uint", "word": "ushort",
    "TerminatedCString": "char", "code": "void",
    "int8_t": "signed char", "uint8_t": "byte",
    "int16_t": "short", "uint16_t": "ushort",
    "int32_t": "int", "uint32_t": "uint",
}


def c_type(t):
    """A globals.txt type string turned into a declarator prefix and suffix."""
    t = t.strip()
    m = re.match(r"^(.*?)((?:\[\d+\])+)$", t)
    arr = ""
    if m:
        t, arr = m.group(1).strip(), m.group(2)
    stars = ""
    while t.endswith("*"):
        stars += "*"
        t = t[:-1].strip()
    t = TYPEMAP.get(t, t)
    if t.endswith("*"):
        stars, t = stars + "*", t[:-1].strip()
    if t in ("BOOL16", "BOOL8") or t.startswith("BT_") or t in (
            "AESPB", "AES_CTRL_CNT", "MFDB", "MFORM", "VDIPB", "VDI_RECT",
            "LINEA_REGS", "HUFF_NODE", "SND_CHANNEL", "SCENE_ROW", "HOTSPOT",
            "PANEL_DESC", "TEXT_ELEMENT", "MOUSE_SHAPE", "RES_READER",
            "FONT_HDR", "SWITCH_16BIT_VAL", "AES_OPCODE", "VDI_OPCODE"):
        pass
    return (t + " " + stars).strip(), arr


ENUM_SIZE = {1: "byte", 2: "short", 4: "int"}


def recovered_types():
    """Turn the exported type dump into declarations a C compiler accepts.

    Three things need doing.  An enum in C is int-sized, but the program's are
    one and two bytes and their widths are part of the struct layouts, so each
    becomes a typedef of the right width plus its constants in an anonymous enum.
    Ghidra writes an array member as `ushort[8] pItems`, which C spells the other
    way round.  And nothing in the dump is typedef'd, though everything uses the
    bare names.
    """
    text = (SYM / "bardstale.h").read_text()
    text = text.split("#define BARDSTALE_H", 1)[1].rsplit("#endif", 1)[0]

    enums, structs, seen = [], [], {}
    consts = []
    # the export already typedefs the wide mirrors of a couple of enums
    enums += re.findall(r"^typedef .*?;$", text, re.M)
    for size, name, block in re.findall(
            r"/\* (\d+) bytes \*/\nenum (\w+) \{(.*?)\n\};", text, re.S):
        if name in ("BOOL16", "bool"):
            continue
        enums.append("typedef %s %s;" % (ENUM_SIZE.get(int(size), "int"), name))
        body = []
        for cname, val in re.findall(r"(\w+)\s*=\s*(-?\d+)", block):
            if cname in seen:
                if seen[cname] != val:
                    body.append("    /* %s = %s in %s, and %s elsewhere */"
                                % (cname, val, name, seen[cname]))
                continue
            seen[cname] = val
            body.append("    %-24s = %s," % (cname, val))
        if body:
            consts.append("/* %s */\nenum {\n%s\n};" % (name, "\n".join(body)))

    fwd, defs = [], []
    for name, block in re.findall(r"/\* \d+ bytes \*/\nstruct (\w+) \{(.*?)\n\};",
                                  text, re.S):
        fwd.append("typedef struct %s %s;" % (name, name))
        members = []
        for line in block.strip("\n").split("\n"):
            m = re.match(r"(\s*/\* \+0x[0-9a-f]+ \*/\s*)(.+?)\s+(\w+);(.*)$", line)
            if not m:
                members.append(line)
                continue
            off, typ, mname, rest = m.groups()
            am = re.match(r"^(.*?)((?:\[\d+\])+)$", typ)
            if am:
                typ, arr = am.group(1), am.group(2)
            else:
                arr = ""
            stars = ""
            while typ.endswith("*"):
                stars, typ = stars + "*", typ[:-1].strip()
            typ = TYPEMAP.get(typ, typ)
            members.append("%s%-20s %s%s%s;%s" % (off, typ, stars, mname, arr, rest))
        defs.append("struct %s {\n%s\n};" % (name, "\n".join(members)))

    return ("\n".join(enums) + "\n\n" + "\n\n".join(consts) + "\n\n"
            + "\n".join(fwd) + "\n\n" + "\n\n".join(defs) + "\n")


def header():
    out = ["""/* The Bard\'s Tale (Atari ST, Electronic Arts 1987) -- reconstructed sources.
 *
 * GENERATED by tools/gen_c.py.  Do not edit by hand; edit the generator.
 *
 * The original was built with a 68000 C compiler in which `int` was 16 bits.
 * This reconstruction keeps the widths the code actually uses -- `short` for 16
 * bits and `long`/`uint` for 32 -- so it means the same thing on a host where
 * `int` is 32 bits.  `int` appears only where the decompiler emitted it for a
 * 32-bit value.
 */
#ifndef BT_H
#define BT_H

typedef unsigned char  byte;
typedef unsigned char  undefined;
typedef unsigned short ushort;
typedef unsigned int   uint;
typedef unsigned long  ulong;
typedef byte           BOOL8;
typedef short          BOOL16;
typedef short          bool;
#define FALSE 0
#define TRUE  1
#define false 0
#define true  1
#ifndef NULL
#define NULL ((void *)0)
#endif

/* The 68000 idioms the decompiler prints.  They are spelled out here rather
   than left as intrinsics so the sources compile as ordinary C. */
#define CONCAT11(a, b)   ((ushort)(((ushort)(byte)(a) << 8) | (byte)(b)))
#define CONCAT12(a, b)   ((uint)(((uint)(byte)(a) << 16) | (ushort)(b)))
#define CONCAT13(a, b)   ((uint)(((uint)(byte)(a) << 24) | ((b) & 0xFFFFFF)))
#define CONCAT21(a, b)   ((uint)(((uint)(ushort)(a) << 8) | (byte)(b)))
#define CONCAT22(a, b)   ((uint)(((uint)(ushort)(a) << 16) | (ushort)(b)))
#define CONCAT31(a, b)   ((uint)(((uint)(a) << 8) | (byte)(b)))
#define CONCAT44(a, b)   ((unsigned long long)(((unsigned long long)(uint)(a) << 32) | (uint)(b)))
typedef uint int3;
#define SUB41(x, n)      ((byte)((uint)(x) >> ((n) * 8)))
#define SUB42(x, n)      ((ushort)((uint)(x) >> ((n) * 8)))
#define SUB84(x, n)      ((uint)((unsigned long long)(x) >> ((n) * 8)))
#define ZEXT12(x)        ((ushort)(byte)(x))
#define ZEXT14(x)        ((uint)(byte)(x))
#define ZEXT24(x)        ((uint)(ushort)(x))
#define ZEXT48(x)        ((unsigned long long)(uint)(x))
#define SEXT14(x)        ((int)(signed char)(x))
#define SEXT24(x)        ((int)(short)(x))
#define SEXT48(x)        ((long long)(int)(x))
#define halt_baddata()   /* the jump table\'s own bytes; never executed */

/* The 68000 trap instructions.  The real thing is a `trap #n` with the call
   number and arguments already pushed; see the GEMDOS, BIOS and XBIOS stubs in
   the library, which is where these end up. */
extern long __m68k_trap(short which, ...);
"""]
    out.append(recovered_types())
    return out


def globals_decls(gl, funcs):
    """Every labelled global, as an extern.  Hardware and vector-table addresses
    are not objects the linker can place, so they come out as macros pointing at
    the fixed address instead."""
    fn_names = {n for _, n, _ in funcs}
    body, fixed = [], []
    # A few labels name the same storage twice -- an array and the scalar its
    # first element is also known by.  Keep the wider one; the other is a view.
    widest = {}
    gl = [(a, RENAME[a][1] if a in RENAME else n, t, sz, m)
          for a, n, t, sz, m in gl]
    for addr, name, typ, size, mut in gl:
        if name not in widest or size > widest[name][3]:
            widest[name] = (addr, name, typ, size, mut)
    for addr, name, typ, size, mut in gl:
        if name in fn_names or widest[name][0] != addr or widest[name][3] != size:
            continue
        base, arr = c_type(typ)
        vol = "volatile " if mut == "volatile" else ""
        con = "const " if mut == "const" else ""
        if addr < 0x10000 or 0xFF0000 <= addr:
            fixed.append("#define %-26s (*(%s%s%s volatile *)0x%08XL)"
                         % (name, con, base, arr and "*" or "", addr))
        else:
            body.append("extern %s%s%s%s%s;" % (con, vol, base,
                                                "" if base.endswith("*") else " ",
                                                name + arr))
    return fixed, body


# wind_set's four value slots take either four shorts or one pointer split
# across two of them, so the call sites do not all pass six arguments.
SIG_OVERRIDE = {
    "wind_set": "short wind_set(short handle, WIND_FIELD what, ...)",
    "wind_get": "short wind_get(short handle, WIND_FIELD what, ...)",
}


def clean_sig(sig, name):
    """A functions.txt signature, made into a prototype."""
    sig = sig.strip().rstrip(";")
    for k, v in UNDEF.items():
        sig = re.sub(r"\b%s\b" % k, v, sig)
    sig = re.sub(r"\bcode\b", "void", sig)
    return SIG_OVERRIDE.get(name, sig) + ";"


def prototypes(funcs):
    game, lib = [], []
    for addr, name, sig in funcs:
        (lib if addr >= LIB_START else game).append("%-40s /* %08X */" %
                                                    (clean_sig(sig, name), addr))
    return game, lib


# --------------------------------------------------------------------------
# function bodies
# --------------------------------------------------------------------------

WARN = re.compile(r"[ \t]*/\* WARNING:.*?\*/[ \t]*\n", re.S)
STRAY = re.compile(r"\b(in_[AD]\d\w*|unaff_\w+|extraout_\w+|in_stack_\w+)\b")


def stray_type(name):
    if re.match(r"(in|unaff|extraout)_A\d", name):
        return "void *"
    if name.endswith("b"):
        return "byte"
    if name.endswith("w"):
        return "ushort"
    return "uint"


def switch_table(data, addr, count):
    """SWITCH_16BIT_VAL is {short nKey; void *pTarget;} -- six bytes."""
    raw = read_at(data, addr, count * 6)
    # The file holds addresses unrelocated -- the loader adds the text base.
    return [(k, t + TEXT_BASE)
            for k, t in (struct.unpack_from(">hI", raw, i * 6) for i in range(count))]


def rewrite_switch(text, jts, data):
    """Put the real case values back.

    The compiler turned a switch into a linear search of {value, target} pairs
    and a jump, so the decompiler can only label a case with where it goes.  The
    table is still in the binary and still says which value picks which target,
    so the search collapses back into an ordinary switch on the original value.
    """
    m = re.search(r"(\w+) = (jt_\w+);", text)
    if not m:
        return text, None
    var, table = m.group(1), m.group(2)
    if table not in jts:
        return text, None
    entries = switch_table(data, jts[table][0], jts[table][1])

    sel = re.search(r"while \(\((\w+) != %s->nKey" % re.escape(var), text)
    if not sel:
        return text, None
    subject = sel.group(1)

    by_target = collections.OrderedDict()
    for key, target in entries[:-1]:
        by_target.setdefault(target, []).append(key)
    default_target = entries[-1][1]

    # drop the search loop and the table walk that fed it
    text = re.sub(r"[ \t]*%s = %s;\n" % (re.escape(var), re.escape(table)), "", text)
    text = re.sub(r"[ \t]*\w+ = \d+;\n(?=[ \t]*while \(\(%s !=)" % re.escape(subject),
                  "", text)
    text = re.sub(r"[ \t]*while \(\(%s != %s->nKey.*?\n[ \t]*\}\n"
                  % (re.escape(subject), re.escape(var)), "", text, flags=re.S)
    text = text.replace("switch(%s->pTarget) {" % var, "switch (%s) {" % subject)

    def case(mo):
        target = int(mo.group(1), 16)
        if target == default_target:
            return "  default:"
        keys = by_target.get(target)
        if keys is None:
            return "  /* unreachable target %08X */\n  default:" % target
        return "\n".join("  case %d:" % k for k in keys)

    text = re.sub(r"[ \t]*case \(undefined \*\)0x([0-9a-f]+):", case, text)
    # the search variable is now unused
    text = re.sub(r"[ \t]*SWITCH_16BIT_VAL \*%s;\n" % re.escape(var), "", text)
    return text, subject


C_ESCAPE = {0x07: "\\a", 0x08: "\\b", 0x09: "\\t", 0x0A: "\\n", 0x0B: "\\v",
            0x0C: "\\f", 0x0D: "\\r", 0x22: '\\"', 0x5C: "\\\\"}


def c_string(data, addr):
    """The literal the decompiler left behind as a label."""
    off = addr - TEXT_BASE + FILE_HDR
    if off < 0 or off >= len(data):
        return None
    end = data.find(b"\0", off)
    if end < 0 or end - off > 400:
        return None
    out = []
    for b in data[off:end]:
        if b in C_ESCAPE:
            out.append(C_ESCAPE[b])
        elif 0x20 <= b < 0x7F:
            out.append(chr(b))
        else:
            out.append("\\%03o" % b)
    return '"' + "".join(out) + '"'


def put_strings_back(text, data):
    """s_Who_will_open_it__0002F6EA is a place, and the program wants what is
    there.  Everything the decompiler labelled that way is a string constant
    still sitting in the file, so put the literal back where it belongs."""
    def one(m):
        addr = int(m.group(2), 16)
        if m.group(3):                       # written to: it is the byte there
            return "(*(char *)0x%08XL)%s" % (addr, m.group(3))
        lit = c_string(data, addr)
        return lit if lit is not None else m.group(0)
    return re.sub(r"\b(_?s_[\w]*?_)([0-9a-fA-F]{8})\b(\s*=(?!=))?", one, text)


def transform(raw, jts, data):
    text = WARN.sub("", raw).strip("\n")
    text, _ = rewrite_switch(text, jts, data)
    for k, v in UNDEF.items():
        text = re.sub(r"\b%s\b" % k, v, text)
    text = re.sub(r"\bcode \*", "void *", text)
    text = put_strings_back(text, data)
    text = re.sub(r"\bg_anim_frame(?=\s*\[|\s*\+)", "g_anim_frames", text)
    text = re.sub(r"\b_(g_\w+)\b", r"\1", text)
    # A call through something the database only types as void *.  The cast
    # says what the instruction does; the pointer itself stays as it is.
    text = re.sub(r"\(\*(\w+(?:\[[^\]\[]*\])?)\)\(",
                  lambda m: "((long (*)())%s)(" % m.group(1), text)
    # a bare RAM address the database never labelled
    text = re.sub(r"\bpvRam([0-9a-fA-F]{8})\b",
                  lambda m: "(*(void **)0x%sL)" % m.group(1), text)
    text = re.sub(r"\b[ui]Ram([0-9a-fA-F]{8})\b",
                  lambda m: "(*(uint *)0x%sL)" % m.group(1), text)
    # x._2_2_ is the decompiler naming a slice of a wider object: two bytes at
    # offset two.  Spell it out rather than leave a member reference that is not
    # a member of anything.
    SLICE = {1: "byte", 2: "ushort", 4: "uint"}
    text = re.sub(r"\b(\w+(?:\[[^\]\[]*\])?(?:(?:\.|->)\w+(?:\[[^\]\[]*\])?)*)"
                  r"\._(\d+)_(\d+)_",
                  lambda m: "(*(%s *)((char *)&%s + %s))"
                            % (SLICE.get(int(m.group(3)), "uint"), m.group(1), m.group(2)),
                  text)
    text = re.sub(r"\bcode\b(?=\s*\*)", "void", text)

    # collapsing the switch search can leave its counter behind
    head, sep, body = text.partition("\n{\n")
    if sep:
        decl, _, rest = body.partition("\n  \n")
        if rest:
            keep = [l for l in decl.split("\n")
                    if not (re.match(r"^  [\w ]+ \*?(\w+);$", l)
                            and not re.search(r"\b%s\b"
                                              % re.match(r"^  [\w ]+ \*?(\w+);$",
                                                         l).group(1), rest))]
            body = "\n".join(keep) + "\n  \n" + rest
        text = head + sep + body

    # give the decompiler's leftover register and stack names somewhere to live
    head, sep, body = text.partition("\n{\n")
    if sep:
        declared = set(re.findall(r"^\s*[A-Za-z_][\w \*]*?\b(\w+);\s*$",
                                  body.split("\n  \n")[0], re.M))
        used = sorted(set(STRAY.findall(body)) - declared)
        slots = sorted(set(re.findall(r"\bstack0x[0-9a-f]+\b", body)))
        if used:
            decls = "".join("  %s%s%s;\n" % (stray_type(u),
                                             "" if stray_type(u).endswith("*") else " ", u)
                            for u in used)
            body = ("  /* The decompiler could not place these: they are values the\n"
                    "     routine finds already in a register or on the stack. */\n"
                    + decls + "\n" + body)
        if slots:
            body = ("  /* Stack slots the routine reaches by address rather than by\n"
                    "     name; the switch above left the frame open. */\n"
                    + "".join("  byte %s;\n" % v for v in slots) + "\n" + body)
        text = head + sep + body
    return text + "\n"


# --------------------------------------------------------------------------
# assembly modules
# --------------------------------------------------------------------------

def asm_module(items, title, note, funcs, gl):
    """Emit the hand-written routines as assembly rather than guessing at C.

    Their arguments arrive in registers and several of them end in rte, so a C
    prototype with stack arguments would be a lie.  The instructions are the
    program's own; only the spelling changes, from the Motorola form the listing
    uses to the one GNU as accepts.

    An address that names something gets the name.  Anything else keeps its
    number, and every line carries its original address in the margin together
    with the listing it came from, so it can be checked against the binary.
    """
    names = {a: n for a, n, _ in funcs}
    for a, n, _, _, _ in gl:
        names.setdefault(a, n)

    out = ["| The Bard's Tale (Atari ST) -- %s" % title,
           "|",
           "| GENERATED by tools/gen_c.py from the program's own instructions.",
           "| %s" % note,
           "|",
           "\t.text", ""]
    for addr, name, sig in items:
        lines = []
        for line in (ACACHE / ("%08x.s" % addr)).read_text().splitlines():
            if ": " in line:
                at, ins = line.split(": ", 1)
                lines.append((int(at, 16), ins.strip()))
        own = {a for a, _ in lines}
        local = {}
        for a, ins in lines:
            for t in re.findall(r"\b0x([0-9a-fA-F]{8})\b", ins):
                t = int(t, 16)
                if t in own and t != addr:
                    local[t] = ".L%08X" % t
        labels = dict(local)
        for a, n in names.items():
            if a:                        # 0 is the vector table, not a name
                labels.setdefault(a, n)

        out.append("\t.globl\t%s" % name)
        out.append("| %s" % sig)
        out.append("%s:" % name)
        for a, ins in lines:
            if a in local:
                out.append("%s:" % local[a])
            out.append("\t%-38s| %08X  %s" % (gas.convert(ins, labels), a, ins))
        out.append("")
    return "\n".join(out) + "\n"


# --------------------------------------------------------------------------
# driving it
# --------------------------------------------------------------------------

def jump_tables(gl):
    jts = {}
    for addr, name, typ, size, mut in gl:
        m = re.match(r"SWITCH_16BIT_VAL\[(\d+)\]", typ)
        if m:
            jts[name] = (addr, int(m.group(1)))
    return jts


def main():
    SRC.mkdir(exist_ok=True)
    INC.mkdir(exist_ok=True)
    funcs, gl = load_functions(), load_globals()
    jts, data = jump_tables(gl), prg()

    # ---- bt.h
    fixed, externs = globals_decls(gl, funcs)
    game_p, lib_p = prototypes(funcs)
    h = header()
    h.append("\n/* Fixed addresses: the 68000 vector table and the ST's hardware.\n"
             "   These are places, not objects, so they are macros. */\n")
    h += fixed
    h.append("\n/* Every global the program defines. */\n")
    h += externs
    h.append("\n/* The program's own routines. */\n")
    h += game_p
    h.append("\n/* The toolchain's library.  Declared, not recreated. */\n")
    h += lib_p
    h.append("\n#endif /* BT_H */")
    (INC / "bt.h").write_text("\n".join(h) + "\n")

    # ---- one file per module
    buckets = collections.OrderedDict((m[1], []) for m in MODULES if m[1])
    for f in funcs:
        m = module_of(f[0])
        if m[1]:
            buckets[m[1]].append(f)

    counts = {}
    for m in MODULES:
        name, note = m[1], m[2]
        if not name:
            continue
        items = buckets[name]
        if not items:
            continue
        if name.endswith(".s"):
            (SRC / name).write_text(asm_module(items, note,
                "Written in assembly in the original: the arguments arrive in "
                "registers and\n| several of these end in rte.", funcs, gl))
        else:
            out = ["/* The Bard's Tale (Atari ST) -- %s\n *\n"
                   " * GENERATED by tools/gen_c.py from the Ghidra database.\n"
                   " * Functions %08X to %08X, in the order the binary has them.\n */\n"
                   "#include \"bt.h\"\n" % (note, items[0][0], items[-1][0])]
            for addr, fname, sig in items:
                out.append("\n/* ---- %s  %08X ---- */\n" % (fname, addr))
                out.append(transform((CACHE / ("%08x.c" % addr)).read_text(), jts, data))
            (SRC / name).write_text("\n".join(out))
        counts[name] = len(items)

    for name, n in counts.items():
        print("  %-14s %3d functions" % (name, n))
    print("  %-14s %3d functions declared, not recreated"
          % ("(library)", sum(1 for a, _, _ in funcs if a >= LIB_START)))


if __name__ == "__main__":
    main()
