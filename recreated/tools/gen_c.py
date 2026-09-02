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
import re, struct, pathlib, collections, bisect, sys
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gas

ROOT = pathlib.Path(__file__).resolve().parents[1]
SYM = ROOT.parent / "extracted" / "symbols"
PRG = ROOT.parent / "extracted" / "disk_a" / "BARD_unpacked.PRG"
CACHE, ACACHE = ROOT / ".cache", ROOT / ".cache_asm"
SRC, INC = ROOT / "src", ROOT / "include"
KNR = ROOT / "knr"        # the same sources for Mark Williams C, with --knr

TEXT_BASE, FILE_HDR = 0x10000, 0x1C
SYMBOL_NAMES, PATCHED_SLOTS, SYMBOL_STARTS = {}, set(), []

PROGRAM_LO, PROGRAM_HI = 0x10000, 0x3C2EA   # text, data and bss together

LIB_START = 0x2AD30                      # crys_if: the toolchain's own code

# One name in the database covers two different objects: a scalar tick counter
# and, elsewhere, the per-animation frame counters.  The array gets a distinct
# name here, and the uses that index it are rewritten to match.
RENAME = {0x35af8: ("g_anim_frame", "g_anim_frames"),
          # Nothing to do with a message, and monsters_attack_party is the only
          # routine that touches it.  It counts the targets down -- from 6 for
          # the party, where its value is also the slot, and from the group size
          # for monsters, where cmpi.w #1 turns it into "a " or "some ".
          0x2cd5c: ("g_attack_msg", "g_targets_left"),
          0x2cdfc: ("g_fItems_loaded", "g_fGarth_stock_read"),
          # Ghidra put one 128-byte blob at 0x2E120 -- g_gate_facing -- across
          # five separate tables, so everything after the first ten bytes is
          # reached as g_gate_facing plus a constant.  These are the three the
          # code really uses by name.
          0x2e140: ("d_0002E140", "g_scroll_units_by_speed"),
          0x2e14a: ("d_0002E14A", "g_attribute_name_ptrs"),
          0x2e15e: ("d_0002E15E", "g_spell_names_by_class"),
          # the third of the five, indexed like g_light_turns and g_light_detect
          0x2e134: ("d_0002E134", "g_light_radius_by_spell"),
          # g_text_elements' 320 bytes are three objects, and Ghidra now says so:
          # eight elements, then the party's seven cast rows, then the single one
          # print_char draws a character through.
          0x2c9f6: ("d_0002C9F6", "g_cast_rows"),
          0x2ca82: ("d_0002CA82", "g_cursor_element"),
          # not widths: the one line wrap_text builds and hands to the drawer
          0x39616: ("g_wrap_widths", "g_wrap_line")}

# Renames that have to reach the code as well as the declaration.  RENAME above
# only relabels the global; these are names the routines spell out.
RENAME_ALL = {
    # ITEMS is Garth's stock, and the flag says it has been read once this
    # session -- every visit after the first writes it back instead.
    "g_fItems_loaded": "g_fGarth_stock_read",
    "g_wrap_widths": "g_wrap_line",
}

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
    (0x2a950, "digi.s",     "the digitised-sound output loop"),
    (LIB_START, "library.s", "the toolchain's library: AES and VDI bindings, the trap"
                             " stubs, the long math"),
]


# Modules that keep their tables beside their code instead of in data.s, so
# their whole address range is one file and verify_region.py can check it
# against the program in one piece.
OWNS_ITS_DATA = {"start.s", "isr.s", "digi.s", "library.s"}


def text_end():
    """Where the text segment stops, and so where the last module does."""
    return TEXT_BASE + struct.unpack_from(">I", PRG.read_bytes(), 2)[0]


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


# Addresses the code works on that the database has no symbol for.  Without a
# name the decompiler writes the address as a constant -- *(char *)0x0002BDFEL
# -- and the relinked program never relocates it, so the store lands wherever
# that address happens to be now.
EXTRA_GLOBALS = [
    # clr.w at 000139EA and 00016478, and read nowhere in the program: a word
    # the game clears and never looks at.  Harmless in the original; in the
    # recreation the same store was going through an absolute address.
    (0x2BDFE, "g_unread_word", "short", 2, ""),
    # review_board reads this on a level-up: 1 + the constitution bonus + the
    # mask ANDed with Random(), which is the class's hit die.  Ten entries, one
    # per BT_CLASS.  Ghidra has it as BYTE_ARRAY_0002e12a, and with no name the
    # C reached it by running off the end of its neighbour.
    (0x2E12A, "g_class_hp_die", "byte[10]", 10, "const"),
    # The seven cast-list lines the panel draws, and the one character
    # print_char pushes through.  Ghidra has them as strings named after
    # whatever was left in them -- s_Michael_Quarles_LO_9876_1234_123_0002ce59
    # -- but they are buffers the game writes, not text: 37 bytes a row, seven
    # rows, ending exactly where the cursor's own buffer starts.  Without names
    # the TEXT_ELEMENT that points at them cannot be written in C at all.
    # The picture caption's own buffer, nineteen bytes ending exactly where
    # g_panel_text starts.  Ghidra sees eighteen spaces and a NUL and calls it
    # a string, so C got a literal -- and draw_picture_by_name writes the
    # caption into it on every picture, seventeen bytes at a time.
    (0x2CDFE, "g_title_text", "char[19]", 19, ""),
    # The status panel's text buffers.  Ghidra sees eight strings and the
    # digits left in them from whenever the disk was imaged; they are the
    # message line and one five-byte slot per party row, each element of
    # g_text_elements writing into its own.  Declared as one block the
    # elements would point into it by offset, which says the wrong thing --
    # and as eight literals two of them read "  96", which the compiler
    # folds onto one address so two rows share a buffer.
    (0x2CE11, "g_msg_text", "char[37]", 37, ""),
    (0x2CE36, "g_hp_text", "char[7][5]", 35, ""),
    (0x2CE59, "g_cast_row_text", "char[7][37]", 259, ""),
    (0x2CF5C, "g_cursor_char", "char[2]", 2, ""),
]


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
    have = {a for a, _, _, _, _ in out}
    out += [g for g in EXTRA_GLOBALS if g[0] not in have]
    return sorted(out)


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
    fix = lambda a: struct.pack_into(">I", d, a,
                                     (struct.unpack_from(">I", d, a)[0] + TEXT_BASE)
                                     & 0xFFFFFFFF)
    fix(at)
    while pos < len(d):
        b = d[pos]
        pos += 1
        if b == 0:
            break
        if b == 1:                       # skip 254 bytes and fix nothing
            at += 254
            continue
        at += b
        fix(at)
    return bytes(d)


def reloc_addrs():
    """Which longwords the loader fixes up, as program addresses."""
    d = PRG.read_bytes()
    tlen, dlen, blen, slen = struct.unpack_from(">IIII", d, 2)
    pos = FILE_HDR + tlen + dlen + slen
    if pos + 4 > len(d):
        return set()
    off = struct.unpack_from(">I", d, pos)[0]
    pos += 4
    if off == 0:
        return set()
    at, out = off, {off + TEXT_BASE}
    while pos < len(d):
        b = d[pos]
        pos += 1
        if b == 0:
            break
        if b == 1:
            at += 254
            continue
        at += b
        out.add(at + TEXT_BASE)
    return out


def data_tail(image, lo, hi, names, sites):
    """The module's own data, emitted where the module is.

    A routine written in assembly keeps its tables beside it rather than in
    data.s, so the whole address range belongs to one file and can be checked
    against the program in one piece.
    """
    out, addr, pend = [], lo, []

    def flush():
        while pend:
            chunk, rest = pend[:16], pend[16:]
            out.append("\t.byte\t%s\t| %s"
                       % (",".join("0x%02x" % b for b in chunk),
                          "".join(chr(c) if 0x20 <= c < 0x7F else "." for c in chunk)))
            pend[:] = rest

    while addr < hi:
        if addr in names:
            flush()
            out.append("")
            out.append("\t.globl\t%s" % names[addr])
            out.append("%s:\t\t\t| %08X" % (names[addr], addr))
        if addr in sites and addr + 4 <= hi:
            flush()
            t = struct.unpack_from(">I", image, addr - TEXT_BASE + FILE_HDR)[0]
            base = max((a for a in names if a <= t), default=None)
            if base is None:
                out.append("\t.long\t0x%08x" % t)
            else:
                out.append("\t.long\t%s%s" % (names[base],
                                              " + %d" % (t - base) if t != base else ""))
            addr += 4
            continue
        pend.append(image[addr - TEXT_BASE + FILE_HDR])
        addr += 1
    flush()
    return out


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
    "int32_t": "long", "uint32_t": "uint", "int": "long",
    "bool": "BOOL8",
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


MAZE_STRUCT = """/* 2048 bytes -- one dungeon level, read in one piece by load_dungeon_level.
   Each plane is 22 rows of 22, and the 28 bytes after it are never touched:
   the program puts the second plane at +0x200, not at the end of the first.

   The two dimensions are deliberate and cost seventy-six bytes.  The program
   computes the offset as one muls.w #22 on shorts, which is what
   wall[col + row * 0x16] compiles to; wall[row][col] makes gcc build the same
   product from shifts and adds in 32-bit pointer arithmetic, taking
   get_maze_cell from twelve instructions to twenty.  The grid is what the data
   is, so the grid is what it says, and the arithmetic is allowed to differ. */
struct BT_MAZE {
    /* +0x000 */ byte                 wall[22][22];     /* four 2-bit BT_WALL_TYPE fields per cell */
    /* +0x1e4 */ byte                 pad_wall[28];
    /* +0x200 */ byte                 cell[22][22];     /* BT_MAZE_CELL: stairs, traps, specials */
    /* +0x3e4 */ byte                 pad_cell[28];
    /* +0x400 */ byte                 level[1024];      /* the level's own data:
                                                           +0x00  (row, col) pairs, in the lists that
                                                                  find_maze_trigger's callers name by offset
                                                           +0x10  the dungeon level number, and each list's
                                                                  payload 0x10 on from the list itself
                                                           +0x16  the level picture name, high bit set on
                                                                  every byte and backslash-terminated */
};"""


ENUM_SIZE = {1: "byte", 2: "short", 4: "long"}
# Enums the program indexes an array with, and widens without a sign: the
# lookup comes out as swap / clr / swap where a signed one is ext.l.
# get_race_name and print_class_name are one instruction each from the program
# and this is the instruction.
UNSIGNED_ENUM = {"BT_RACE", "BT_CLASS", "BT_INPUT"}
# And the other way for the byte-wide ones: BT_CURSOR is read move.b / ext.w
# everywhere it is touched -- the local in d4, the g_cursor store, and the two
# g_mouse_shapes subscripts -- so it is a signed char, not a byte.  Declaring it
# unsigned is what made Ghidra write (short)(char) back over every use.
SIGNED_ENUM = {"BT_CURSOR"}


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
        base = ENUM_SIZE.get(int(size), "int")
        if name in UNSIGNED_ENUM and base == "short":
            base = "unsigned short"
        if name in SIGNED_ENUM and base == "byte":
            base = "char"
        enums.append("typedef %s %s;" % (base, name))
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

    fwd.append("typedef struct BT_MAZE BT_MAZE;")
    defs.append(MAZE_STRUCT)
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

/* The original toolchain had a 16-bit int, and the program is built that way
   here too -- the trap stubs take a word for the call number, and a variadic
   call has to promote to sixteen bits for that to work.  So the decompiler's
   32-bit `int` and `uint` become long and unsigned long, and nothing in the
   sources relies on the width of a bare int. */
typedef unsigned char  byte;
typedef unsigned char  undefined;
typedef unsigned short ushort;
typedef unsigned long  uint;
typedef unsigned long  ulong;
typedef byte           BOOL8;
typedef short          BOOL16;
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
typedef uint int3;    /* the decompiler's name for the top three bytes of a long */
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
        # A jt_ table is how the original dispatched a switch: the code loaded
        # the value, searched the table and jumped.  Those switches are written
        # as switch statements here, so nothing indexes a table any more --
        # declaring one would name a symbol data.s no longer defines.
        if name.startswith("jt_"):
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
    # clr.w D0 before the rts: the song stopper answers with a zero.
    "stop_bard_song": "short stop_bard_song(void)",
    # move.w -2(a6),-(sp) with no mask: the picture argument is a word.
    "load_bpics_wrapper": "void load_bpics_wrapper(short pic)",
    "maybe_break_item": "short maybe_break_item(ushort item_index)",
    "next_animation_frame": "short next_animation_frame(void)",
    "find_party_member_by_name": "short find_party_member_by_name(char *name)",
    "identify_item": "short identify_item(short party_slot)",
    "save_member_to_disk": "short save_member_to_disk(char *name,BT_CHARACTER *ch)",
    "garths_shoppe": "short garths_shoppe(void)",
    "linea_text_blt": "void linea_text_blt(void)",
    "blit_glyph": "void blit_glyph(short x,short y,byte *text,long spacing)",
    "huffman_decompress": "short huffman_decompress(char *dest,long count)",
    "bard_play_tune_combat": "short bard_play_tune_combat(void)",
    "disarm_traps_ahead": "short disarm_traps_ahead(void)",
    "print_obfuscated_message": "void print_obfuscated_message(char *msg)",
    # Twelve bytes of arguments in four, not twelve in five.  The callee reads
    # 0x8 as a word, 0xa as a long pointer, 0xe as a long and 0x12 as a word,
    # and hands the last two straight to the printer -- which show_item_line
    # spells out as (short, long, short).  The decompiler halved the long at
    # 0xe into two shorts, which is why one caller passes an address as
    # (short)(x >> 0x10) and (short)x.
    #
    # Two of the three callers push fourteen, not twelve: they pass a long
    # where a1 is a short, and the callee reads the high half of it.  K&R lets
    # them, so the call sites below say 0L and mean it.
    "prompt_cancel_only": "short prompt_cancel_only(short count, void *printer, long a, short a1)",
    # clr.w D0 / move.b (A0),D0 is an unsigned char read.  Declared char *,
    # (byte)*s costs an ext.w and two andi.w instead, because the char is
    # widened signed before the mask can narrow it again.
    "draw_text_at_cursor": "void draw_text_at_cursor(byte *s)",
    # It returns moveq #1 or clr.w D0 -- a word, not the long the decompiler
    # typed it.  Its one caller reads (short)item_slot, which agrees.
    "find_item_slot": "short find_item_slot(short party_slot, BT_ITEM item)",
    # Its callers test the answer tst.w; the long was the decompiler's.
    "check_hit_with_retry": "ushort check_hit_with_retry(void)",
    # Seven call sites and not one of them pushes anything, nor moves the stack
    # after: the line-A fill reads the variables it was just given and takes no
    # argument at all.  Which makes the LINEA * local at every site Ghidra's,
    # not the program's -- there is no store to match it.
    "linea_fill_rect": "void linea_fill_rect(void)",
    # tst.w -0x30(A6) / bne into the body, and the fall-through is clr.w D0 /
    # bra to the unlk.  A void function has no reason to clear D0 on the way
    # out: the source returns 0 when nothing was under 18, and lets the other
    # arm fall off the end with whatever the last call left behind.  Nobody
    # reads it -- the one caller throws it away -- which is how the return type
    # went missing in the first place.
    "advance_level": "short advance_level(ushort party_slot)",
    # Each of these is passed a second argument by every caller and reads only
    # the first.  K&R has no prototype to complain, so the original could do it
    # and the decompiler, seeing an unread parameter, dropped it.
    "play_song_tune": "void play_song_tune(BT_TUNE2 tune, short slot)",
    "get_temple_name": "void get_temple_name(short city_row, short a2)",
    # temple_healing does read both: it forwards the second to get_temple_name
    # and touches it nowhere else, and city_building_dispatch pushes both.
    "temple_healing": "short temple_healing(short a1, short a2)",
    "wind_set": "short wind_set(short handle, WIND_FIELD what, ...)",
    "wind_get": "short wind_get(short handle, WIND_FIELD what, ...)",
    # These four move whole directory records about, not names: each copies or
    # fills all seventeen bytes, which is pName[15] plus bSlot and type.
    "add_dir_entry": "void add_dir_entry(char *name)",
    "choose_dir_entry": "short choose_dir_entry(char *out)",
    "read_name_list": "short read_name_list(BT_DIRENT *entry)",
    "delete_dir_entry": "void delete_dir_entry(short index)",
    # It measures the line it just read and leaves the length in D0.  The
    # decompiler saw the strlen and dropped the result, so its callers test an
    # `extraout_D0w` that nothing ever assigns -- casting a spell by its four
    # letter code compares an uninitialised local against 4.
    "prompt_name_input": "short prompt_name_input(void)",
    # Each of these ends in a jsr and an rts, so what the last call left in D0 is
    # what the routine returns -- and their callers read it.  The chain is
    # redraw_status_area2 -> refresh_after_message -> restore_scroll_speed ->
    # adjust_scroll_speed, which is the one that computes the value.
    "restore_scroll_speed": "short restore_scroll_speed(void)",
    "scroll_delay": "short scroll_delay(short units)",
    "refresh_after_message": "short refresh_after_message(void)",
    "redraw_status_area2": "short redraw_status_area2(void)",
    # It accumulates into a long and returns it with move.l d0 -- a gold amount,
    # which is why the callers rebuild one out of CONCAT22(extraout_D0u, ...):
    # the database had it returning a short, so the top half came from a register
    # half nothing assigns.  Trading or tipping gold used a garbage amount.
    "input_number": "long input_number(void)",
    # It ends `moveq #1,d0` or `clr.w d0` -- only the low word is ever set, and
    # every caller tests it with tst.w.  Typed long, the decompiler had to invent
    # a high half out of whatever the last call left in the top of D0.
    "resolve_hit_check": "short resolve_hit_check(void)",
    # Its two callers test the result for 0xFF, the party-wiped code, so it has a
    # return -- but the original falls out of clear_requester and leaves whatever
    # that put in D0, which cannot carry a wipe.  Returning 0 says "not wiped",
    # which is what the undefined value almost always amounted to, and stops the
    # callers reading a local nothing assigns.
    "bard_prompt_who_plays": "short bard_prompt_who_plays(void)",
    # It falls straight through to rts with no value ever set -- no moveq, no
    # move to D0 -- so the short the decompiler gave it, and the sVar3 it
    # returned, were both invented out of register tracking.
    "regen_spell_points_tick": "void regen_spell_points_tick(void)",
    # a party slot, 0 to 6, and shifted left three for a row -- signed, like the
    # slot parameter every other routine takes
    "refresh_cast_row": "void refresh_cast_row(short party_slot)",
    # the four that answer what a city square does, and they all take the square
    "city_building_dispatch": "BT_CITY_ACTION city_building_dispatch(short row, short col)",
    "tavern": "BT_CITY_ACTION tavern(short row, short col)",
    "guardian_statue": "BT_CITY_ACTION guardian_statue(short row, short col)",
    "guarded_gate": "short guarded_gate(short mirror_row, short col)",
    "iron_gate": "BOOL16 iron_gate(short row, short col)",
    # yes/no handlers: city_building_dispatch turns their answer into CITY_DUNGEON
    "roscoes_energy_emporium": "BOOL16 roscoes_energy_emporium(void)",
    "mangars_tower_entry": "BOOL16 mangars_tower_entry(void)",
    # It answers in the low word only -- moveq #1 for equal, clr.w for a
    # difference -- so the long return was the decompiler carrying D0's top half
    # around in an `in_D0` it never initialised.  The count really is 32 bits:
    # the original reads it with move.l and compares with cmp.l.
    "memcmp": "short memcmp(char *a, char *b, long n)",
    # both are text rows, and both arrive as words used as shift counts
    "set_valid_choices": "void set_valid_choices(short first, short last)",
    "clear_choice_bit": "void clear_choice_bit(short bit)",
    "wind_create": "short wind_create(WIND_ATTR kind, short wx, short wy, short ww, short wh)",
    # a party slot, 0 to 6, read as a word
    "sell_item": "short sell_item(short party_slot)",
    # Every exit sets D0 with clr.w or leaves a word there, so the result is a
    # short.  The uint the decompiler gave it forced an `in_D0` it never
    # assigns, and three CONCATs to carry D0's top half between the branches.
    "roll_spell_damage": "short roll_spell_damage(void)",
}

# The same four, as they appear in their own definitions: the last call becomes
# the return, which is exactly what the 68000 code does.
TAIL_RETURN = {
    "restore_scroll_speed": "adjust_scroll_speed",
    "scroll_delay": "adjust_scroll_speed",
    "refresh_after_message": "restore_scroll_speed",
    "redraw_status_area2": "refresh_after_message",
}


def clean_sig(sig, name):
    """A functions.txt signature, made into a prototype."""
    sig = sig.strip().rstrip(";")
    for k, v in UNDEF.items():
        sig = re.sub(r"\b%s\b" % k, v, sig)
    sig = re.sub(r"\bcode\b", "void", sig)
    sig = re.sub(r"\bunsigned int\b", "unsigned long", sig)
    sig = re.sub(r"\bint\b", "long", sig)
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


TRAP_CALL = re.compile(
    r"/\* [\w ]*?\*?\s*\w+\((?P<params>[^)]*)\)\s+\[(?:GEMDOS|BIOS|XBIOS) \$[0-9A-F]+\] \*/"
    r"(?P<between>(?:\s*\n)*\s*(?:\w+ = )?)"
    r"(?P<call>(?:gemdos|bios|xbios)\()", re.S)


def split_args(text, start):
    """The argument list of a call whose opening paren is at `start`."""
    depth, cur, args = 0, "", []
    i = start
    while i < len(text):
        c = text[i]
        if c in "([":
            depth += 1
            if depth == 1:
                i += 1
                continue
        elif c in ")]":
            depth -= 1
            if depth == 0:
                args.append(cur)
                return args, i
        if c == "," and depth == 1:
            args.append(cur)
            cur = ""
        else:
            cur += c
        i += 1
    return None, start


def widen_trap_calls(text):
    """Give the trap calls their argument widths back.

    gemdos, bios and xbios are variadic, so the compiler has only the argument
    it is given to go on: with a 16-bit int, `gemdos(Fread, h, 0x58, buf)`
    pushes two bytes where the OS reads four, and every argument after it lands
    in the wrong place.  Fread then reads 5,767,173 bytes into nowhere.

    The database already knows the shape of each call -- it is in the comment
    the decompiler puts above it -- so each argument is cast to what the OS
    declares.  Nothing else can be inferred from the decompiled source: the
    literal 0x58 does not say whether it is a word or a long.
    """
    out, at = [], 0
    for m in TRAP_CALL.finditer(text):
        params = [p.strip() for p in m.group("params").split(",") if p.strip()]
        if params == ["void"]:
            params = []
        types = [re.sub(r"\s*\b\w+$", "", p).strip() for p in params]
        args, end = split_args(text, m.end("call") - 1)
        if args is None:
            continue
        fixed = [args[0]]
        for i, a in enumerate(args[1:]):
            fixed.append("(%s)%s" % (types[i], a.strip())
                         if i < len(types) and types[i] else a)
        out.append(text[at:m.end("call")])
        out.append(",".join(fixed) + ")")
        at = end + 1
    out.append(text[at:])
    return "".join(out)


def address_literals(text, names, slots):
    """An address written as a number is a place this build does not have.

    The decompiler prints `(void *)0x2015a` for a pointer to
    critical_error_handler, and `pvRam00020170` for the word inside it that
    install_critical_handler stores the old vector into.  Both have to become
    the symbol, or the program installs a handler at whatever the original
    address happens to hold here.
    """
    def one(mo):
        v = int(mo.group(1), 16)
        if v in slots:
            return "p_%08X" % v
        return names.get(v, mo.group(0))

    text = re.sub(r"\bpvRam([0-9a-fA-F]{8})\b",
                  lambda m: "p_%08X" % int(m.group(1), 16)
                  if int(m.group(1), 16) in slots else m.group(0), text)
    text = re.sub(r"\(void \*\)0x([0-9a-fA-F]{4,8})\b", one, text)
    return text


FAKE_PUSH = re.compile(
    r"^\s*\*\((?:uint|unsigned long) \*\)\(\(?(?:long\))?\w+ \+ -\d+\)"
    r" = 0x[0-9a-fA-F]{5,8};\s*$")


def fix_code_addresses(text, names):
    """Addresses that appear as numbers in the middle of the code.

    Two kinds.  Where the compiler's switch defeated the decompiler it renders
    each `jsr` as a store of the return address into a made-up stack frame --
    `*(uint *)(puVar7 + -8) = 0x23a64;` -- and then calls the function anyway.
    The store is not in the original, it writes outside the local it aims at,
    and nothing ever reads it back, so it goes.

    The rest are real: advance_level builds pointers into g_characters by
    arithmetic on its address, and that address has to be the symbol's.
    """
    out, in_comment, dropped, fixed = [], False, 0, 0
    for line in text.split("\n"):
        stripped = line.strip()
        if not in_comment and FAKE_PUSH.match(line):
            dropped += 1
            continue
        body = line
        if not in_comment and stripped.endswith(";"):
            def one(mo):
                v = int(mo.group(1), 16)
                if not (PROGRAM_LO <= v < PROGRAM_HI):
                    return mo.group(0)
                i = bisect.bisect_right(SYMBOL_STARTS, v) - 1
                if i < 0:
                    return mo.group(0)
                base = SYMBOL_STARTS[i]
                off = v - base
                return ("((long)&%s + %d)" % (names[base], off) if off
                        else "(long)&%s" % names[base])
            body, n = re.subn(r"\b0x([0-9a-fA-F]{5,8})\b", one, line)
            fixed += n
        # track comment state after the substitution
        if "/*" in stripped and "*/" not in stripped:
            in_comment = True
        elif "*/" in stripped:
            in_comment = False
        out.append(body)
    return "\n".join(out)


def transform(raw, jts, data):
    text = WARN.sub("", raw).strip("\n")
    text, _ = rewrite_switch(text, jts, data)
    for k, v in UNDEF.items():
        text = re.sub(r"\b%s\b" % k, v, text)
    # the decompiler's int is 32 bits; here int is 16, so say long
    text = re.sub(r"\bunsigned int\b", "unsigned long", text)
    text = re.sub(r"\bint\b(?!\s*\d)", "long", text)
    text = re.sub(r"\blong3\b", "int3", text)
    text = re.sub(r"\bcode \*", "void *", text)
    text = put_strings_back(text, data)
    text = widen_trap_calls(text)
    text = address_literals(text, SYMBOL_NAMES, PATCHED_SLOTS)
    text = fix_code_addresses(text, SYMBOL_NAMES)
    # Two different globals are called g_anim_frame in the database: a short at
    # 0002F17E that next_animation_frame counts up, and a short[20] at 00035AF8
    # that step_icon_anim keeps one entry of per animated icon.  Telling them
    # apart by what follows the name is not safe -- "g_anim_frame + 1" is the
    # counter and "g_anim_frame + i" is the array -- and reading the plus as an
    # array turned the increment into an assignment of the array's own address,
    # which left the city animation indexing its frames from a truncated
    # pointer.  Only a subscript is the array; the one place that takes its
    # address says so itself.
    text = re.sub(r"\bg_anim_frame(?=\s*\[)", "g_anim_frames", text)
    text = text.replace("= g_anim_frame + i;", "= g_anim_frames + i;")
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

    # Drop the decompiler's out-of-frame stack arrays.  A name like
    # acStackY_8806c is Ghidra saying "this is a stack address I could not fit
    # in the frame", not a local the routine has: load_party_roster's is
    # 557024 bytes against a real frame of 124, and declaring it makes gcc open
    # the frame with add.l #-557176,sp, which drops the stack straight through
    # the program.  They are never referenced, so they only ever cost space.
    head, sep, body = text.partition("\n{\n")
    if sep:
        decl, _, rest = body.partition("\n  \n")
        if rest:
            keep, dropped = [], []
            for l in decl.split("\n"):
                m = re.match(r"^  [\w ]+ \*?(\w*StackY_[0-9a-f]+) *\[\d+\];$", l)
                if m and not re.search(r"\b%s\b" % m.group(1), rest):
                    dropped.append(m.group(1))
                else:
                    keep.append(l)
            if dropped:
                keep.insert(0, "  /* %s: not a local, a stack address the decompiler\n"
                               "     could not place.  See gen_c.py. */"
                               % ", ".join(dropped))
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
            # The routine walks its own frame by address, writing a few bytes
            # either side of the slot the decompiler named.  A single byte would
            # be written past, so each one gets room around it and the address
            # taken points into the middle.
            body = ("  /* Stack slots the routine reaches by address rather than by\n"
                    "     name; the switch above left the frame open.  Each is given\n"
                    "     room either side, because the code writes around it. */\n"
                    + "".join("  byte %s[64];\n" % v for v in slots) + "\n" + body)
            for v in slots:
                body = body.replace("&" + v, "(%s + 32)" % v)
        text = head + sep + body

    # the pointers the decompiler took apart, put back together
    text = rejoin_values(rejoin(text, lambda a: c_string(data, a)))

    # the stack slots the switch analysis lost, folded back into the calls
    head, sep, body = text.partition("\n{\n")
    if sep:
        text = head + sep + fold(body)
    return fixups(text) + "\n"


# A GEMDOS call whose number came back through a folded stack slot has lost the
# enum Ghidra gave it, so put the name back.
TRAP_FN = {}


def trap_names():
    if TRAP_FN:
        return TRAP_FN
    text = (INC / "bt.h").read_text() if (INC / "bt.h").exists() else ""
    for tag, call in (("GEMDOS_FN", "gemdos"), ("BIOS_FN", "bios"), ("XBIOS_FN", "xbios")):
        m = re.search(r"/\* %s \*/\nenum \{(.*?)\n\};" % tag, text, re.S)
        if not m:
            continue
        for nm, val in re.findall(r"(\w+)\s*=\s*(-?\w+),", m.group(1)):
            try:
                TRAP_FN[(call, int(val, 0))] = nm
            except ValueError:
                pass
    return TRAP_FN


# Per-routine corrections the decompiler's output needs and the generator cannot
# work out for itself.  Each says what the original does and why the recreation
# is wrong without it.
DISK_NAMES = {0: "DISK_PROGRAM", 1: "DISK_PICTURE", 2: "DISK_CHARACTER"}

# A word-sized flag, set to 1 and cleared to 0 and only ever tested against 0.
# The pair that says which GEM window is up.  They sit next to each other, are
# set and cleared together, and are tested on the same line.
GLOBAL_BOOL16 = ("g_fList_window", "g_fSlider_dialog")

# Globals the database types by width rather than by meaning.  Both of these are
# set to 1 and cleared to 0 and never read as a number; the original touches them
# with move.b and clr.b, which is what BOOL8 is here.
#
# g_fPlural is deliberately not in this list.  It is tested for zero, but several
# callers set it with "count - 1" rather than a plain 1, so it holds a number and
# not a flag value.  It stays a char.
GLOBAL_BOOL = ("g_fGuild_menu", "g_fMember_prompt")

# Globals the database types as raw storage where the program uses a record.
# g_input_buffer is where input_string collects a typed line, and the guild then
# fills in the slot and type bytes that follow it and saves the lot as a
# directory entry -- eighteen bytes of bss holding a BT_DIRENT and one of pad.
# name -> (declaration as recovered, declaration as meant, field the uses go
# through -- None when only the declaration changes)
#
# All 26 were checked against the export in extracted/symbols and all 26 still
# do something: the export gives every one of them a type that differs from the
# one wanted here, usually the length -- g_gate_facing is byte[128] there and
# ten gates in fact, g_city_map is byte[900] where a BT_CITY_MAP is meant.  So
# a fresh export does not make this table redundant, which was worth knowing
# before anyone deleted it.  The only entry that looks absent is g_wrap_line,
# and only because the export still calls it g_wrap_widths; the rename above
# maps it, and byte[80] against char[80] is a real difference.
#
# BT_CHARACTER was checked at the same time and has not moved: 37 fields, the
# same offsets, types, names and comments in extracted/symbols/bardstale.h as
# in include/bt.h.  The only difference is that Ghidra writes an array as
# "ushort[8] pItems" where C writes "ushort pItems[8]".
GLOBAL_TYPE = {
    # move.b #255 to set it and clr.w + move.b to read it: the initiative
    # step counts down from 255 as an unsigned byte.
    "g_init_step": ("char g_init_step", "byte g_init_step", None),

    # clr.w + move.b at every read: the five spell timers are unsigned,
    # which is also why they are tested against 0xff rather than -1.
    "g_cCompass_turns": ("char g_cCompass_turns", "byte g_cCompass_turns", None),
    "g_cLevitation_turns": ("char g_cLevitation_turns", "byte g_cLevitation_turns", None),
    "g_cLight_turns": ("char g_cLight_turns", "byte g_cLight_turns", None),
    "g_cDetect_turns": ("char g_cDetect_turns", "byte g_cDetect_turns", None),
    "g_cArmor_turns": ("char g_cArmor_turns", "byte g_cArmor_turns", None),

    # move.b / ext.w with no clr: the level offsets are read signed.
    "g_apport_offset": ("byte g_apport_offset[8]",
                        "char g_apport_offset[8]", None),

    # read move.b / ext.w straight into the unpack call: signed, no mask
    # muls.w #3: the rows are three bytes apart, which no padded struct is.
    "g_city_view": ("CITY_VIEW_ROW g_city_view[5]",
                    "byte g_city_view[5][3]", None),
    "g_item_price_packed": ("const byte g_item_price_packed[128]",
                            "const char g_item_price_packed[128]", None),
    # addi.l #0x1d00,(0x3aa20).l -- the heap pointer is advanced in place, which
    # is what += on a byte pointer gives.  Typed void * it cannot be added to at
    # all, so the decompiler cast it to long and back and the compiler needed a
    # register in between.
    "g_pHeap_next": ("void *g_pHeap_next", "byte *g_pHeap_next", None),
    # addq.l #2,(0x...).l twice per animation -- the position steps in place,
    # which is what ++ on a short pointer gives.
    "g_anim_pos": ("void *g_anim_pos[20]", "short *g_anim_pos[20]", None),
    "g_anim_base": ("void *g_anim_base[20]", "short *g_anim_base[20]", None),
    # Four rows of five, not twenty.  All three wall drawers index them with
    # col * 10 + depth * 2 -- a row of five shorts -- and the decompiler, which
    # only ever saw the flat arithmetic, wrote [20].
    "g_side_wall_sprite": ("const short g_side_wall_sprite[20]",
                           "const short g_side_wall_sprite[4][5]", None),
    "g_ahead_wall_sprite": ("const short g_ahead_wall_sprite[20]",
                            "const short g_ahead_wall_sprite[4][5]", None),
    "g_feature_sprite": ("const short g_feature_sprite[20]",
                         "const short g_feature_sprite[4][5]", None),
    # The original zero-extends it before the test -- clr.w D0; move.b; cmpi.w
    # #0xff -- so it is unsigned.  Declared signed, "g_eff_disbelieve == 0xff"
    # can never be true, and gcc deletes the arm that reveals the doppelganger
    # along with the "DOPPLEGANGER   " it writes over the character's row.
    "g_eff_disbelieve": ("signed char g_eff_disbelieve", "byte g_eff_disbelieve", None),
    # The same again, and the same evidence: calc_initiative reaches both with
    # clr.l D0 / move.b, which is a byte widened without a sign.  Declared
    # signed, the recreation had to cast them back -- (byte)g_eff_party_ac --
    # and that cast compiles to ext.w, andi.w #255 and andi.l #255 where the
    # program has nothing at all.
    "g_eff_party_ac": ("signed char g_eff_party_ac", "byte g_eff_party_ac", None),
    "g_eff_freeze": ("signed char g_eff_freeze", "byte g_eff_freeze", None),
    # The rest of them, found by sweeping every routine for the two idioms
    # rather than one function at a time.  clr then move.b is a byte widened
    # without a sign; move.b then ext.w is one widened with it, and the program
    # never does both to the same global.
    "g_eff_fear": ("signed char g_eff_fear", "byte g_eff_fear", None),
    "g_eff_song_misc": ("signed char g_eff_song_misc", "byte g_eff_song_misc", None),
    "g_eff_song_spell": ("signed char g_eff_song_spell", "byte g_eff_song_spell", None),
    "g_eff_hit_bonus": ("signed char g_eff_hit_bonus", "byte g_eff_hit_bonus", None),
    # And two the other way: declared unsigned here, sign-extended there, so
    # the original spelled them char and MWC's plain char is signed.
    "g_fExploring": ("byte g_fExploring", "char g_fExploring", None),
    "g_bSquare_msg_shown": ("byte g_bSquare_msg_shown", "char g_bSquare_msg_shown", None),
    # Ghidra says byte[10] now -- ten gates -- and the export predates that.
    # Declared [128] it swallowed the four globals that follow it, and the C
    # reached the one at +10 by indexing past the end.
    "g_gate_facing": ("byte g_gate_facing[128]", "byte g_gate_facing[10]", None),
    # Runs of NUL-separated names, declared as a single char.  g_race_name_ptrs
    # has seven entries and the last is "Gnome" at +41, so the run is 47 bytes;
    # g_item_type_name_ptrs has ten and gives 73.  Declared as one char, a
    # pointer into the run has nothing to be an offset from.
    "g_race_name_strings": ("const char g_race_name_strings",
                            "const char g_race_name_strings[47]", None),
    "g_item_type_name_strings": ("const char g_item_type_name_strings",
                                 "const char g_item_type_name_strings[73]", None),
    # The export says sixteen bytes, but the next symbol is 0x80 further on and
    # calc_initiative indexes it with an item id -- g_level_bonus[item & 0xff].
    # The first sixteen are the level table; the rest is the per-item armour
    # bonus, and declared short the C read whatever globals.c happened to put
    # next, so every character's AC came out wrong.
    "g_level_bonus": ("const byte g_level_bonus[16]",
                      "const byte g_level_bonus[128]", None),
    # Four more the export cut short, all of them indexed by an eight-bit id.
    # resolve_melee_attack reads g_race_attack_spell[pick + type * 4] with a
    # monster type of up to 127, so the table is 128 sets of four and not
    # sixteen bytes; g_level_bonus2 and g_race_attack_msg are indexed by an
    # item id and a race the same way; and g_class_item_mask is followed by a
    # 128-byte tail that slot 0's summon reaches through its class.
    "g_race_attack_spell": ("byte g_race_attack_spell[64]",
                            "byte g_race_attack_spell[512]", None),
    "g_level_bonus2": ("const byte g_level_bonus2[16]",
                       "const byte g_level_bonus2[128]", None),
    "g_race_attack_msg": ("byte g_race_attack_msg[16]",
                          "byte g_race_attack_msg[128]", None),
    "g_class_item_mask": ("const byte g_class_item_mask[10]",
                          "const byte g_class_item_mask[138]", None),
    # The experience table: ten classes of thirteen levels, indexed as
    # g_class_row[cls * 13 + level + 10], so the highest a level-12 Wizard
    # reaches is 139.  The export says sixteen bytes.
    "g_class_row": ("byte g_class_row[16]", "byte g_class_row[140]", None),
    # Two sets of eleven, not fifteen bytes: spell_damage_undead_demon starts
    # at 0 for the undead spells and at 0xB for the demon ones, then walks
    # eleven entries, so the highest index is 21.  The second set is four
    # demon types and seven 0xFF pads.
    "g_undead_types": ("const byte g_undead_types[15]",
                       "const byte g_undead_types[22]", None),
    # Four traps for each of the eight dungeon levels, indexed as
    # g_level_trap[level * 4 + (Random() & 3)], so the highest index is 31.
    # The export says twenty.
    "g_level_trap": ("const byte g_level_trap[20]",
                     "const byte g_level_trap[32]", None),
    # A pointer to 2048 bytes of maze: walls at +0, cell contents at +0x200,
    # trigger lists at +0x400.  Typed void * every access had to spell out
    # *(byte *)((long)g_maze_data + off), and the same byte came out char in
    # one routine and byte in the next.  It addresses bytes, so it is byte *.
    "g_maze_data": ("void *g_maze_data", "BT_MAZE *g_maze_data", None),
    # The other two source tables are the same shape as g_city_thru_src and
    # get indexed the same way -- slot * 4 + shape - 1 -- so they say so too:
    # thirteen slots of four shapes for the tiles, nine for the ahead set.
    "g_city_tile_src": ("VDI_RECT g_city_tile_src[52]",
                        "VDI_RECT g_city_tile_src[13][4]", None),
    "g_city_ahead_src": ("VDI_RECT g_city_ahead_src[36]",
                         "VDI_RECT g_city_ahead_src[9][4]", None),
    # nine sets of four, which is how every use indexes it
    "g_city_thru_src": ("VDI_RECT g_city_thru_src[36]",
                        "VDI_RECT g_city_thru_src[9][4]", None),
    # cmp.l and move.l, and four bytes of storage: the database says short[2]
    # and the header dropped the array, so the recreation kept the low half of
    # the last damage roll and compared the reroll against that.
    "g_damage_seen": ("short g_damage_seen", "long g_damage_seen", None),
    "g_input_buffer": ("char g_input_buffer[18]", "BT_DIRENT g_input_buffer", "pName"),
    "g_summon_npc_ptrs": ("const void *g_summon_npc_ptrs[3]",
                          "const BT_SUMMON_NPC *g_summon_npc_ptrs[3]", None),
    # twelve entries each, not four: the data runs to the next label twelve bytes
    # on, and start_light indexes all of them through the spell's parameter.
    "g_light_turns": ("const byte g_light_turns[4]", "const byte g_light_turns[12]", None),
    "g_light_detect": ("const byte g_light_detect[4]", "const byte g_light_detect[12]", None),
    # thirty by thirty, which is how every routine indexes it: column plus row
    # times 0x1e.  Said that way the row and the column are visible.
    "g_city_map": ("byte g_city_map[900]", "byte g_city_map[30][30]", None),
    # the second plane of CITY.PAT: the street-name index for each square, and a
    # negative value where the square has no name
    "g_city_map2": ("byte g_city_map2[900]", "byte g_city_map2[30][30]", None),
    "g_text_elements": ("TEXT_ELEMENT g_text_elements[16]",
                        "TEXT_ELEMENT g_text_elements[8]", None),
    # not one char: the pooled storage the ten g_class_name_ptrs point into,
    # "Warrior\0Paladin\0Rogue\0...Wizard\0", seventy-three bytes of it
    "g_class_name_strings": ("const char g_class_name_strings",
                             "const char g_class_name_strings[73]", None),
    "g_wrap_line": ("byte g_wrap_line[80]", "char g_wrap_line[80]", None),
}

FIXUPS_SEEN = set()


def check_fixups_used():
    """A fixup whose anchor has drifted stops firing without a word, and the
    only sign is uglier output.  Renaming a local is enough to do it, so every
    entry has to be accounted for once the whole tree is generated."""
    dead = [old for old, _ in FIXUPS if old not in FIXUPS_SEEN]
    assert not dead, "%d fixups never matched:\n%s" % (
        len(dead), "\n".join("  " + repr(d[:90]) for d in dead))


FIXUPS = [
    # iabs and wrap_maze_coord return the value rather than writing it back
    # over the parameter: the program branches to the exit where we store to
    # 8(a6) and load it again.
    ("""short iabs(short v)

{
  if (v < 0) {
    v = -v;
  }
  return v;
}""", """short iabs(short v)

{
  if (v < 0) {
    return -v;
  }
  return v;
}"""),
    ("""  if (coord < 0) {
    coord = coord + 0x16;
  }
  else if (0x15 < coord) {
    coord = coord + -0x16;
  }
  return coord;""", """  if (coord < 0) {
    return coord + 0x16;
  }
  if (0x15 < coord) {
    return coord + -0x16;
  }
  return coord;"""),
    # tst.w / blt is `0 <= a1`, not `-1 < a1` -- which is cmpi.w #-1 / ble
    ("  if (-1 < a1) {\n    print_char(0x2b);", "  if (0 <= a1) {\n    print_char(0x2b);"),
    # the program loads g_number_acc first and compares the pointer against it
    ("return (ushort)(*exp <= g_number_acc);", "return (ushort)(g_number_acc >= *exp);"),
    # No mask -- the program shifts by the argument as it stands -- and the
    # and goes straight into the global: and.w d1,G is a compound assignment,
    # where reading it out and writing it back is load, and, store.
    ("g_valid_choice_mask = ~(1 << (bit & 0x3f)) & g_valid_choice_mask;",
     "g_valid_choice_mask &= ~(1 << bit);"),
    ("long find_item_slot(short party_slot,BT_ITEM item)",
     "short find_item_slot(short party_slot,BT_ITEM item)"),
    # An index the program computes in 32 bits and we in 16.  muls.w leaves a
    # long in D0; the program takes all of it with movea.l, we narrow with
    # movea.w, and the difference is that the original cast the subscript.  The
    # value is small either way -- group is 0..3 -- so this is the shape of the
    # source showing through, not arithmetic that would ever differ.
    ("g_monster_hp[group * 100]", "g_monster_hp[(long)group * 100]"),
    ("g_monster_init[group * 100]", "g_monster_init[(long)group * 100]"),
    ("acStack_7c + local_80 * 0x11", "acStack_7c + (long)local_80 * 0x11"),
    ("acStack_7c[local_80 * 0x11]", "acStack_7c[(long)local_80 * 0x11]"),
    ("short prompt_cancel_only(short count,void *printer,short a,short b,short a1)",
     "short prompt_cancel_only(short count,void *printer,long a,short a1)"),
    ("((long (*)())printer)(local_6 + g_list_sel,a,b,a1);",
     "((long (*)())printer)(local_6 + g_list_sel,a,a1);"),
    ("prompt_cancel_only(local_6,print_spell_name_padded,0,(ushort)g_magic_class,0)",
     "prompt_cancel_only(local_6,print_spell_name_padded,(long)g_magic_class,0L)"),
    ("prompt_cancel_only(g_dir_count,print_dir_entry,0,0,0)",
     "prompt_cancel_only(g_dir_count,print_dir_entry,0L,0L)"),
    ("prompt_cancel_only(local_86,show_item_line,(short)((uint)acStack_84 >> 0x10),\n"
     "                                   (short)acStack_84,party_slot)",
     "prompt_cancel_only(local_86,show_item_line,acStack_84,party_slot)"),
    # The definitions as well: SIG_OVERRIDE reaches the prototype in bt.h, and
    # the definition comes from the decompiler's own text.
    ("void play_song_tune(BT_TUNE2 tune)", "void play_song_tune(BT_TUNE2 tune,short slot)"),
    ("void stop_bard_song(void)", "short stop_bard_song(void)"),
    ("void load_bpics_wrapper(BT_BPIC2 pic)", "void load_bpics_wrapper(short pic)"),
    ("void maybe_break_item(ushort item_index)", "short maybe_break_item(ushort item_index)"),
    ("void next_animation_frame(void)", "short next_animation_frame(void)"),
    ("uint find_party_member_by_name(char *name)", "short find_party_member_by_name(char *name)"),
    ("void identify_item(short party_slot)", "short identify_item(short party_slot)"),
    ("void save_member_to_disk(char *name,BT_CHARACTER *ch)", "short save_member_to_disk(char *name,BT_CHARACTER *ch)"),
    ("void garths_shoppe(void)", "short garths_shoppe(void)"),
    ("void blit_glyph(short x,short y,char *text,long spacing)", "void blit_glyph(short x,short y,byte *text,long spacing)"),
    ("short huffman_decompress(void *dest,long count)", "short huffman_decompress(char *dest,long count)"),
    ("void bard_play_tune_combat(void)", "short bard_play_tune_combat(void)"),
    ("void disarm_traps_ahead(void)", "short disarm_traps_ahead(void)"),
    ("void print_obfuscated_message(byte *msg)", "void print_obfuscated_message(char *msg)"),
    ("void get_temple_name(short city_row)", "void get_temple_name(short city_row,short a2)"),
    ("short temple_healing(short a1)", "short temple_healing(short a1,short a2)"),
    # The call sites the signatures above belong to.  Each argument here is one
    # the program pushes and the decompiler did not write down.
    ("  g_fTune_oneshot = true;\n  play_song_tune(tune);",
     "  g_fTune_oneshot = true;\n  play_song_tune(tune,slot);"),
    ("  g_song_tune_copy = g_song_tune;\n  play_song_tune(tune);",
     "  g_song_tune_copy = g_song_tune;\n  play_song_tune(tune,bard_slot);"),
    # the other two callers push g_song_arg as the second, which the program
    # reads from 0x2CD88 immediately before the tune itself
    ("play_song_tune((ushort)g_song_tune);", "play_song_tune((ushort)g_song_tune,g_song_arg);"),
    ("    temple_healing(row);", "    temple_healing(row,col);"),
    ("  get_temple_name(a1);", "  get_temple_name(a1,a2);"),
    ("long memcmp(char *a,char *b,long n)", "short memcmp(char *a,char *b,long n)"),
    # the three tables inside g_gate_facing, read by name instead of by offset
    ("g_spell_names_by_class[magic_class].apszName[spell_idx]",
     "g_spell_names_by_class[magic_class][spell_idx]"),
    # print_spell_name_padded reaches the name through a row stride worked out
    # by hand: uVar1 is magic_class * 0x58, the 22 pointers of a class's row.
    # Matched before the long-arithmetic pass turns the _ulmul into a `*`, and
    # the declaration goes with the assignment or it is read uninitialised.

    ("print_string(*(char **)(g_gate_facing + (short)attr * 4 + 0x2a));",
     "print_string(g_attribute_name_ptrs[(short)attr]);"),
    ("void set_valid_choices(ushort first,ushort last)",
     "void set_valid_choices(short first,short last)"),
    ("void clear_choice_bit(ushort bit)", "void clear_choice_bit(short bit)"),
    # set_cast_row_color: g_text_elements is TEXT_ELEMENT[16], twenty bytes each,
    # and the party's rows start at [8].  The decompiler lost the struct and
    # walked it as bytes, multiplying the character index by 0x14 five times over;
    # the field test is the same trick, reaching offset 0 of g_characters[a]
    # through pItems minus its own offset.
    ("""void set_cast_row_color(short slot1)

{
  uint a;
  ulong uVar1;
  uint uVar2;
  
  a = (uint)g_party_slot_to_char[(short)(slot1 + -1)];
  uVar1 = _ulmul(a,100);
  if ((*(ushort *)((long)g_characters[0].pItems + (uVar1 - 0x24)) & 1) == 0) {
    uVar1 = _ulmul(a,0x14);
    (&g_text_elements[8].bFg)[uVar1] = 0xf;
    uVar1 = _ulmul(a,0x14);
    (&g_text_elements[8].bBg)[uVar1] = 2;
    uVar2 = (uint)(ushort)((slot1 + -1) * 8);
    uVar1 = _ulmul(a,0x14);
    draw_element_list((TEXT_ELEMENT *)(&g_text_elements[8].bFg + uVar1),(short)(uVar2 >> 0x10),
                      (short)uVar2);
    uVar1 = _ulmul(a,0x14);
    (&g_text_elements[8].bFg)[uVar1] = 0;
    uVar1 = _ulmul(a,0x14);
    (&g_text_elements[8].bBg)[uVar1] = 2;
  }""",
     """void set_cast_row_color(short slot1)

{
  short ch;
  TEXT_ELEMENT *row;
  
  ch = g_party_slot_to_char[(short)(slot1 + -1)];
  if ((g_characters[ch].status & ST_EMPTY) == 0) {
    row = &g_cast_rows[ch];
    row->bFg = 0xf;
    row->bBg = 2;
    draw_element_list(row,0,(slot1 + -1) * 8);
    row->bFg = 0;
    row->bBg = 2;
  }"""),
    # the yes/no handlers answer TRUE or FALSE, not an action code
    ("short roscoes_energy_emporium(void)", "BOOL16 roscoes_energy_emporium(void)"),
    ("short mangars_tower_entry(void)\n\n{\n  short sVar1;",
     "BOOL16 mangars_tower_entry(void)\n\n{\n  BOOL16 entered;"),
    # guarded_gate: find the square in the pair table, then halve the index
    ("short guarded_gate(short a1,short a2)\n\n{\n  short local_6;\n",
     "/* Which of the guarded gates stands on this square, and the challenge if it\n"
     "   is barring the way.\n\n"
     "   g_gate_id is (row, column) pairs, so the search steps two at a time and the\n"
     "   answer is halved into a gate number -- one variable does both jobs, exactly\n"
     "   as the original does with a single stack slot and an asr in place.  Running\n"
     "   off the end gives gate 0.\n\n"
     "   The row is mirrored: guardian_statue passes 29 - row, and the table is\n"
     "   written that way round.  The message only goes up when the party is facing\n"
     "   the side the gate refuses; approached from the direction g_gate_facing\n"
     "   names, it simply answers and the caller walks through. */\n\n"
     "short guarded_gate(short mirror_row,short col)\n\n{\n"
     "  short gate;                     /* pairs while searching, gates after the shift */\n"),
    ("  local_6 = 0;\n  while ((local_6 < 0x15 &&\n"
     "         ((a1 != (char)g_gate_id[local_6] || (a2 != (char)g_gate_id[(short)(local_6 + 1)]))))) {\n"
     "    local_6 = local_6 + 2;\n  }\n  if (0x14 < local_6) {\n    local_6 = 0;\n  }\n"
     "  local_6 = local_6 >> 1;",
     "  gate = 0;\n  while ((gate < 0x15 &&\n"
     "         ((mirror_row != (char)g_gate_id[gate] ||\n"
     "          (col != (char)g_gate_id[(short)(gate + 1)]))))) {\n"
     "    gate = gate + 2;\n  }\n  if (0x14 < gate) {\n    gate = 0;\n  }\n"
     "  gate = gate >> 1;"),
    # the dispatcher's answer, at the one place that reads it
    ("    sVar4 = city_building_dispatch(sStack_6,sStack_8);\n    if (2 < sVar4) {",
     "    sVar4 = city_building_dispatch(sStack_6,sStack_8);\n"
     "                    /* 3 and 0xFF are the two that leave the city view. */\n"
     "    if (CITY_ENTER < sVar4) {"),
    ("      if (sVar4 == 0xff) {\n        return 0;\n      }\n      return 1;",
     "      if (sVar4 == CITY_PARTY_LOST) {\n        return 0;\n      }\n      return 1;"),
    ("    if (sVar4 == 1) {\n      g_city_row = ", "    if (sVar4 == CITY_ENTER) {\n      g_city_row = "),
    # g_city_map2 by row and column.  The comma expression only existed to work
    # the index out a second time, so it goes with the index.
    ("  uVar3 = _ulmul(g_city_row,0x1e);\n"
     "  if (((char)g_city_map2[g_city_col + uVar3] < '\\0') ||\n"
     "     (uVar3 = _ulmul(g_city_row,0x1e), '\\x13' < (char)g_city_map2[g_city_col + uVar3])) {",
     "  if (((char)g_city_map2[g_city_row][g_city_col] < '\\0') ||\n"
     "     ('\\x13' < (char)g_city_map2[g_city_row][g_city_col])) {"),
    ("    uVar3 = _ulmul(g_city_row,0x1e);\n"
     "    print_string(g_apszStreet_names[(short)(char)g_city_map2[g_city_col + uVar3]]);",
     "    print_string(g_apszStreet_names[(short)(char)g_city_map2[g_city_row][g_city_col]]);"),
    # g_city_map by row and column
    ("    iVar1 = g_city_col + (long)side_dx + (long)local_a;\n"
     "    uVar2 = _ulmul((long)local_8 + side_dy + g_city_row,0x1e);\n"
     "    g_city_view[i].bLeft = g_city_map[iVar1 + uVar2] & 7;",
     "    g_city_view[i].bLeft =\n"
     "         g_city_map[local_8 + side_dy + g_city_row][g_city_col + side_dx + local_a] & 7;"),
    ("    iVar1 = g_city_col + local_a;\n"
     "    uVar2 = _ulmul(local_8 + g_city_row,0x1e);\n"
     "    g_city_view[i].bCentre = g_city_map[iVar1 + uVar2];",
     "    g_city_view[i].bCentre = g_city_map[local_8 + g_city_row][g_city_col + local_a];"),
    ("    iVar1 = g_city_col - side_dx;\n"
     "    uVar2 = _ulmul((long)local_8 + (g_city_row - side_dy),0x1e);\n"
     "    g_city_view[i].bRight = g_city_map[local_a + iVar1 + uVar2] & 7;",
     "    g_city_view[i].bRight =\n"
     "         g_city_map[local_8 + (g_city_row - side_dy)][local_a + g_city_col - side_dx] & 7;"),
    # start_light: three parallel tables, all indexed by the spell's parameter,
    # and the radius one was being reached as g_gate_facing plus 0x14.
    ("  ushort uVar3;\n  long lVar2;\n", "  short param;\n  long lVar2;\n"),
    ("  uVar3 = (ushort)g_spell_param[(short)(ushort)g_spell_index];\n"
     "  g_light_radius = g_gate_facing[(short)uVar3 + 0x14];",
     "  param = g_spell_param[(short)(ushort)g_spell_index];\n"
     "  g_light_radius = g_light_radius_by_spell[param];"),
    ("g_light_turns[(short)uVar3]", "g_light_turns[param]"),
    ("g_light_turns[(short)uVar3]", "g_light_turns[param]"),   # it appears twice
    ("g_light_detect[(short)uVar3]", "g_light_detect[param]"),
    # restore_scroll_speed: one table lookup and a tail call.  g_scroll_speed is a
    # byte the slider keeps between 0 and 9, so the decompiler's (short)(ushort)
    # pair says nothing -- the original is `clr.w d0 / move.b`, a plain
    # zero-extension.  The result is adjust_scroll_speed's: the jsr is followed
    # straight by unlk and rts, so whatever it leaves in D0 is what comes back.
    ("short restore_scroll_speed(void)\n\n{\n"
     "  return adjust_scroll_speed((ushort)g_gate_facing[(short)(ushort)g_scroll_speed + 0x20]);\n}",
     "/* Put the scroll delay back to what the speed slider was left on.\n\n"
     "   g_scroll_speed is the setting, 0 to 9; g_scroll_units_by_speed turns it into\n"
     "   the delay units adjust_scroll_speed wants -- 1, 3, 6, 9 and so on up to 27.\n"
     "   scroll_delay is the other way in, taking units directly and shifting them\n"
     "   left three.\n\n"
     "   The original ends jsr, unlk, rts, so the value adjust_scroll_speed leaves in\n"
     "   D0 is this routine's, which is why refresh_after_message and the two above it\n"
     "   all return a short they never compute themselves. */\n\n"
     "short restore_scroll_speed(void)\n\n{\n"
     "  return adjust_scroll_speed(g_scroll_units_by_speed[g_scroll_speed]);\n}"),
    # speed_slider_dialog: these two are real locals, not incoming arguments --
    # the column and row of the letter grid the click landed on.
    # roll_spell_damage: the dice count is a nibble of the spell parameter, the
    # damage is the low word of a long, and the rest is register bookkeeping.
    ("uint roll_spell_damage(void)", "short roll_spell_damage(void)"),
    ("  uVar3 = CONCAT22((short)((uint)in_D0 >> 0x10),(ushort)g_spell_param[(short)(ushort)g_spell_index])\n"
     "          & 0xffff000f;\n  sides = (short)uVar3;",
     "  sides = g_spell_param[(short)(ushort)g_spell_index] & 0xf;"),
    ("  uVar2 = (ushort)(uVar3 >> 0x10);\n", ""),
    ("(*(ushort *)((char *)&g_damage_total + 2))", "(ushort)g_damage_total"),
    ("    uVar4 = 0;\n    uVar2 = 0;\n", ""),
    ("  uVar4 = CONCAT22(uVar2,g_characters\n"
     "                         [(short)(ushort)g_party_slot_to_char[(short)(ushort)g_current_actor]].\n"
     "                         nHp_max);\n", ""),
    ("      uVar3 = CONCAT31((int3)((uint)uVar4 >> 8),g_spell_flags[(short)(ushort)g_spell_index]) &\n"
     "              0xffff00e0;\n      if ((short)uVar3 == 0x80) {",
     "      if (g_spell_variant == 0x80) {"),
    ("      return uVar3;", "      return g_spell_variant;"),
    ("  ushort uVar1;\n  uint in_D0;\n  long iVar2;\n", "  long iVar2;\n"),
    ("    uVar1 = (ushort)((uint)in_D0 >> 0x10);\n    in_D0 = CONCAT22(uVar1,(short)*a);\n", ""),
    ("  return (uint)uVar1 << 0x10;", "  return 0;"),
    # regen_spell_points_tick returns nothing at all
    ("short regen_spell_points_tick(void)", "void regen_spell_points_tick(void)"),
    ("  do {\n    sVar3 = (short)uVar2;\n    if (6 < (short)local_6) {", "  do {\n    if (6 < (short)local_6) {"),
    ("      return sVar3;\n    }", "      return;\n    }"),
    # the value it was picking out of D0 is never used either: its one caller
    # discards the result, so the read was dead as well as undefined
    ("        redraw_status_area();\n        sVar3 = extraout_D0w;\n",
     "        redraw_status_area();\n"),
    # huffman_read_byte clears the low word before moving the byte in, so the
    # high half is zero rather than leftover
    ("node->nValue = (short)CONCAT31(extraout_var,bVar3);", "node->nValue = bVar3;"),
    # bard_prompt_who_plays answers its callers
    ("void bard_prompt_who_plays(void)", "short bard_prompt_who_plays(void)"),
    (r'      print_line_delay("\n\nHe can\'t sing.");' "\n    }",
     r'      print_line_delay("\n\nHe can\'t sing.");' "\n      return 0;\n    }"),
    ("    bard_prompt_who_plays();\n    sVar10 = extraout_D0w;",
     "    sVar10 = bard_prompt_who_plays();"),
    ("    bard_prompt_who_plays();\n    if (extraout_D0w == 0xff) {",
     "    if (bard_prompt_who_plays() == 0xff) {"),
    # resolve_hit_check answers in the low word only
    ("long resolve_hit_check(void)", "short resolve_hit_check(void)"),
    ("  ushort extraout_D0u;\n  ushort extraout_D0u_00;\n  ushort uVar1;\n"
     "  short sVar3;\n  long iVar2;\n",
     "  short sVar3;\n  short iVar2;\n"),
    ("    sVar3 = roll_monster_initiative((ushort)g_current_actor);\n    uVar1 = extraout_D0u;\n",
     "    sVar3 = roll_monster_initiative((ushort)g_current_actor);\n"),
    ("    sVar3 = sVar3 + 2;\n    uVar1 = extraout_D0u_00;\n", "    sVar3 = sVar3 + 2;\n"),
    ("    iVar2 = (uint)uVar1 << 0x10;", "    iVar2 = 0;"),
    # write_char_record / read_char_record: the checksum is a 32-bit sum, and the
    # decompiler took it apart by addressing the local's own bytes -- correct only
    # because the 68000 is big-endian, and unreadable either way.  The seek is the
    # same story: the handle goes into the top half of a long and comes straight
    # back out.
    ("  *local_e = (*(byte *)((char *)&local_14 + 0));\n"
     "  local_e[1] = (*(byte *)((char *)&local_14 + 1));\n"
     "  local_e[2] = (*(byte *)((char *)&local_14 + 2));\n"
     "  local_e[3] = (byte)local_14;",
     "  local_e[0] = (byte)(local_14 >> 24);\n"
     "  local_e[1] = (byte)(local_14 >> 16);\n"
     "  local_e[2] = (byte)(local_14 >> 8);\n"
     "  local_e[3] = (byte)local_14;"),
    ("    *local_a = (char)local_6 * '\\x03' ^\n"
     "               (byte)index ^ (byte)local_14 ^ (*(byte *)((char *)&local_14 + 2)) ^ "
     "(*(byte *)((char *)&local_14 + 1)) ^ (*(byte *)((char *)&local_14 + 0)) ^\n"
     "               *local_a;",
     "    *local_a = (char)local_6 * 3 ^ (byte)index ^\n"
     "               (byte)local_14 ^ (byte)(local_14 >> 8) ^ (byte)(local_14 >> 16) ^\n"
     "               (byte)(local_14 >> 24) ^ *local_a;"),
    ("    iVar3 = (uint)handle << 0x10;\n    lVar1 = _lmul((long)index,100);",
     "    lVar1 = _lmul((long)index,100);"),
    ("(short)((uint)iVar3 >> 0x10),(short)(short)iVar3", "handle,0"),
    ("  long iVar3;\n  uint local_14;", "  uint local_14;"),
    ("  bVar1 = *local_e;\n  (*(byte *)((char *)&local_14 + 0)) = *local_e;\n"
     "  bVar2 = local_e[1];\n  (*(byte *)((char *)&local_14 + 1)) = local_e[1];\n"
     "  bVar3 = local_e[2];\n  (*(byte *)((char *)&local_14 + 2)) = local_e[2];\n"
     "  bVar4 = local_e[3];\n  (*(byte *)((char *)&local_14 + 3)) = local_e[3];",
     "  bVar1 = local_e[0];\n  bVar2 = local_e[1];\n  bVar3 = local_e[2];\n"
     "  bVar4 = local_e[3];\n"
     "  local_14 = ((uint)bVar1 << 24) | ((uint)bVar2 << 16) |\n"
     "             ((uint)bVar3 << 8) | (uint)bVar4;"),
    ("  mode = 0;\n  handle_00 = handle;\n  lVar5 = _lmul((long)index,100);\n",
     "  lVar5 = _lmul((long)index,100);\n"),

    ("    *local_a = (char)local_6 * '\\x03' ^ (byte)index ^ bVar4 ^ bVar3 ^ bVar2 ^ bVar1 ^ *local_a;",
     "    *local_a = (char)local_6 * 3 ^ (byte)index ^ bVar4 ^ bVar3 ^ bVar2 ^ bVar1 ^ *local_a;"),
    # the summon table points at records, so read them as records
    ("  void *pvVar1;", "  const BT_SUMMON_NPC *pNpc;"),
    ("pvVar1 = g_summon_npc_ptrs[bVar2 >> 1];", "pNpc = g_summon_npc_ptrs[bVar2 >> 1];"),
    ("*local_e = *(char *)((long)pvVar1 + (long)(short)local_12);",
     "*local_e = pNpc->pName[(short)local_12];"),
    ("*(char *)((long)pvVar1 + 0x10) == '\\0'", "pNpc->fHostile == 0"),
    ("(ushort)*(byte *)((long)pvVar1 + (long)(short)(local_12 + 0x11))",
     "(ushort)pNpc->pItems[(short)local_12]"),
    ("(ushort)*(byte *)((long)pvVar1 + 0x15)", "(ushort)pNpc->bSt"),
    ("(ushort)*(byte *)((long)pvVar1 + 0x16)", "(ushort)pNpc->race"),
    ("(ushort)*(byte *)((long)pvVar1 + 0x17)", "(ushort)pNpc->bAc_bonus"),
    ("bVar2 = *(byte *)((long)pvVar1 + 0x19);", "bVar2 = pNpc->bHp_base;"),
    ("bVar3 = *(byte *)((long)pvVar1 + 0x18);", "bVar3 = pNpc->bHp_random;"),
    # prompt_name_input returns the length it measured
    ("void prompt_name_input(void)", "short prompt_name_input(void)"),
    ("  print_char(10);\n  strlen(g_pInput_text);\n  return;",
     "  print_char(10);\n  return strlen(g_pInput_text);"),
    # add_dir_entry copies seventeen bytes -- the whole record, not the name.
    # choose_dir_entry fills one out, the same seventeen bytes
    # read_name_list writes the slot it found into the record it was given
    ("short read_name_list(char *a1)", "short read_name_list(BT_DIRENT *entry)"),
    ("    a1[0xf] = (char)local_8;", "    entry->bSlot = (byte)local_8;"),
    ("    add_dir_entry(a1);", "    add_dir_entry(entry);"),
    ("read_name_list(a1->pName)", "read_name_list(a1)"),
    ("    name[0x10] = '\\x01';\n    sVar2 = read_name_list(name);",
     "    ((BT_DIRENT *)name)->type = DIRENT_CHARACTER;\n"
     "    sVar2 = read_name_list((BT_DIRENT *)name);"),
    # delete_dir_entry takes an index.  The original compares it with bls, so the
    # comparison stays unsigned even though the index itself is signed -- it is
    # multiplied by muls two instructions later.
    ("void delete_dir_entry(ushort index)", "void delete_dir_entry(short index)"),
    ("  for (index = index - 1; index < (ushort)(g_dir_count - 1); index = index + 1) {",
     "  for (index = index - 1; (ushort)index < (ushort)(g_dir_count - 1); index = index + 1) {"),
    ("      g_dir_entries[(short)index].pName[local_8] = g_dir_entries[(short)(index + 1)].pName[local_8];",
     "      g_dir_entries[index].pName[local_8] = g_dir_entries[index + 1].pName[local_8];"),
    # open_file_with_disk_prompt's second argument is a disk, not a flag word
    ("short open_file_with_disk_prompt(char *filename,short flags)",
     "short open_file_with_disk_prompt(char *filename,BT_DISK flags)"),
    # load_party_roster: the decompiler split one 120-byte buffer into two arrays
    # and then indexes the first past its end into the second.  The original has
    # them at fp-$7C and fp-$6C, 16 apart; gcc ordered its locals differently and
    # put the small one 32 bytes below fp, where six 17-byte slots ran off the top
    # of the frame and over the return address.
    ("  char acStack_7c [16];\n  byte auStack_6c [104];\n",
     "  /* One 120-byte buffer the decompiler split in two.  The reads below index\n"
     "     acStack_7c past its own end and on into auStack_6c, so they have to stay\n"
     "     contiguous and in this order -- fp-$7C and fp-$6C in the original. */\n"
     "  char acStack_7c [120];\n  byte *auStack_6c = (byte *)acStack_7c + 16;\n"),
    # calc_initiative: the armour-class clamp is cmpi.l #10 / ble and cmpi.l #-10 /
    # bge -- signed.  Typed uint, `local_8 < -10` compares against 0xFFFFFFF6, so
    # every armour class under 11 clamps to -10 and the roster prints LO.
    ("  uint local_14;\n  long i;\n  uint local_8;\n  \n  local_8 = 10;",
     "  uint local_14;\n  long i;\n"
     "  /* signed: the clamp is `cmpi.l #10` / ble and `cmpi.l #-10` / bge. */\n"
     "  long local_8;\n  \n  local_8 = 10;"),
]


TRAPS = {}


def trap_signatures():
    """The trap calls and their argument types, taken from the decompiler's own
    comments -- it already writes `long Fread(short handle, long count, void *buf)
    [GEMDOS $3F]` above every one, so the table does not need to be kept by hand."""
    if TRAPS:
        return TRAPS
    pat = re.compile(r"/\*\s*(\w[\w \*]*?)\s+(\w+)\(([^)]*)\)\s*\[(GEMDOS|BIOS|XBIOS) \$([0-9A-F]+)\]")
    for f in sorted(CACHE.glob("*.c")):
        for ret, name, args, kind, code in pat.findall(f.read_text()):
            if name in TRAPS:
                continue
            types = []
            for a in (x.strip() for x in args.split(",")):
                if not a or a == "void":
                    continue
                m = re.match(r"^(.*?)([A-Za-z_]\w*)$", a)
                types.append((m.group(1).strip() if m else a) or "long")
            TRAPS[name] = (kind.lower(), int(code, 16), ret.strip(), types)
    return TRAPS


def trap_macros():
    """OSBIND.H by another name: one macro per trap call, casting each argument to
    the width the trap wants.

    This is not decoration.  gemdos() is variadic, so every argument has to arrive
    at exactly its declared width -- with -mshort an `int` literal goes on the
    stack as two bytes where the trap reads four, and the whole argument frame
    shifts.  Writing the calls as Fread(h, n, buf) puts the casts somewhere they
    cannot be dropped."""
    out = []
    for name in sorted(trap_signatures()):
        kind, code, ret, types = trap_signatures()[name]
        if types:
            params = ["a%d" % i for i in range(len(types))]
            cast = ", ".join("(%s)(%s)" % (t, p) for t, p in zip(types, params))
            out.append("#define %s(%s) %s(%s, %s)"
                       % (name, ", ".join(params), kind, name, cast))
        else:
            out.append("#define %s() %s(%s)" % (name, kind, name))
    return out


def split_call_args(text):
    """Split a call's arguments on commas that are not inside brackets."""
    out, buf, depth = [], "", 0
    for ch in text:
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(buf); buf = ""
        else:
            buf += ch
    out.append(buf)
    return [a.strip() for a in out]


def use_trap_macros(text):
    """Rewrite gemdos(Fread, h, n, buf) as Fread(h, n, buf)."""
    sigs = trap_signatures()
    out, i = "", 0
    while True:
        m = re.compile(r"\b(gemdos|bios|xbios)\(\s*(\w+)\s*(,|\))").search(text, i)
        if not m:
            return out + text[i:]
        name = m.group(2)
        if name not in sigs or sigs[name][0] != m.group(1):
            out += text[i:m.end()]; i = m.end(); continue
        open_at = m.end(1)                       # the '(' of the call
        depth, j = 0, open_at
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth or j >= len(text):               # unbalanced: leave it alone
            out += text[i:m.end()]; i = m.end(); continue
        args = split_call_args(text[open_at + 1:j])[1:]
        out += text[i:m.start()] + "%s(%s)" % (name, ", ".join(args))
        i = j + 1


def strip_casts(text):
    """The macro casts every argument, so the decompiler's own casts on a trap
    call are noise: Fread((short)fhandle, (long)0x80, (void *)buf) reads worse
    than Fread(fhandle, 0x80, buf) and means the same."""
    def one(m):
        args = split_call_args(m.group(2))
        args = [re.sub(r"^\((?:short|ushort|long|uint|byte|char \*|void \*|void \* \*)\)\s*", "", a)
                for a in args]
        return "%s(%s)" % (m.group(1), ", ".join(args))
    names = "|".join(sorted(trap_signatures()))
    return re.sub(r"\b(%s)\(([^;]*?)\)(?=[;,)\s])" % names, one, text)


ENUM_VALUES = {}


def enum_values(tag):
    """value -> name for one of the recovered enums, read back out of bt.h."""
    if tag not in ENUM_VALUES:
        out = {}
        text = (INC / "bt.h").read_text() if (INC / "bt.h").exists() else ""
        m = re.search(r"/\* %s \*/\nenum \{(.*?)\n\};" % tag, text, re.S)
        if m:
            for nm, val in re.findall(r"(\w+)\s*=\s*(-?\w+),", m.group(1)):
                try:
                    out.setdefault(int(val, 0), nm)
                except ValueError:
                    pass
        ENUM_VALUES[tag] = out
    return ENUM_VALUES[tag]


# A switch whose selector is an expression rather than a typed variable, so the
# enum cannot be read off a declaration.  city_building_dispatch switches on
# `bVar1 >> 3`, the top five bits of a city cell, which is a BT_BUILDING.
SWITCH_ENUM = {"city_building_dispatch": "BT_BUILDING"}


def switch_enums(text):
    for fn, tag in SWITCH_ENUM.items():
        if ("%s(" % fn) not in text:
            continue
        vals = enum_values(tag)
        if not vals:
            continue
        m = re.search(r"switch\s*\([^)]*\)\s*\{", text)
        if not m:
            continue
        body, rest = text[m.end():], ""
        end = body.find("\n  }")
        if end > 0:
            body, rest = body[:end], body[end:]
        body = re.sub(r"(\bcase )(-?(?:0x[0-9a-fA-F]+|\d+))(:)",
                      lambda c: c.group(1) + vals.get(int(c.group(2), 0), c.group(2)) + c.group(3),
                      body)
        text = text[:m.end()] + body + rest
    return _switch_enums_by_decl(text)


def _switch_enums_by_decl(text):
    """Give a switch on an enum variable its enum names.

    `case 65:` and `case 274:` say nothing; INPUT_A and INPUT_MENU_5 say which
    key and which menu line the arm is for."""
    for m in re.finditer(r"switch\s*\(\s*(\w+)\s*\)", text):
        var = m.group(1)
        d = re.search(r"^\s*(BT_\w+)\s+%s;\s*$" % re.escape(var), text, re.M)
        if not d:
            continue
        vals = enum_values(d.group(1))
        if not vals:
            continue
        body = text[m.end():]
        end = body.find("\n  }")
        body, rest = (body[:end], body[end:]) if end > 0 else (body, "")
        def label(c):
            v = int(c.group(2), 0)
            if v in vals:
                return c.group(1) + vals[v] + c.group(3)
            if 0x20 <= v < 0x7f:                 # the key itself, as the game reads it
                ch = chr(v)
                ch = "\\'" if ch == "'" else "\\\\" if ch == "\\" else ch
                return "%s'%s'%s" % (c.group(1), ch, c.group(3))
            return c.group(0)
        body = re.sub(r"(\bcase )(-?(?:0x[0-9a-fA-F]+|\d+))(:)", label, body)
        text = text[:m.end()] + body + rest
    return text


def split_drive_and_path(text):
    """open_file_with_disk_prompt's `path[20]` is two variables, not one.

    The first two bytes are the drive letter as a string -- "A" or "B" -- and
    they are only ever printed, in "put the Picture Disk in drive 'B'".  The
    filename is built from byte 2 on, and that is what Fopen is handed, which is
    why every use of it in the decompiler's output is `path + 2` or `path[i + 2]`.
    Two arrays say what one array and a bias were hiding."""
    if "char path [20];" not in text or "open_file_with_disk_prompt" not in text:
        return text
    text = text.replace("print_string(path);", "print_string(drive);")
    for a, b in (("path[0] = 'A';", "drive[0] = 'A';"),
                 ("path[1] = 0;",   "drive[1] = 0;"),
                 ("path[0] = 'B';", "drive[0] = 'B';")):
        text = text.replace(a, b, 1)
    text = text.replace("path + 2", "path")
    text = re.sub(r"path\[(\w+) \+ 2\]", r"path[\1]", text)
    for a, b in (("path[2] = 'A';",  "path[0] = 'A';"),
                 ("path[3] = ':';",  "path[1] = ':';"),
                 ("path[2] = 0x42;", "path[0] = 'B';"),
                 ("path[3] = 0x3a;", "path[1] = ':';")):
        text = text.replace(a, b, 1)
    # local_8 records whether a disk prompt went up, so the requester can be
    # cleared afterwards: a flag, not a count.
    for a, b in (("  short local_8;", "  BOOL16 fPrompted;"),
                 ("local_8 = 0;", "fPrompted = FALSE;"),
                 ("local_8 = 1;", "fPrompted = TRUE;"),
                 ("if (local_8 != 0)", "if (fPrompted != FALSE)")):
        text = text.replace(a, b)
    # the flag is a BT_DISK inside the routine too, not just at its callers
    for a, b in (("flags == 2", "flags == DISK_CHARACTER"),
                 ("flags == 1", "flags == DISK_PICTURE")):
        text = text.replace(a, b)
    return text.replace("  char path [20];",
                        "  char drive [2];                 /* the letter, for the prompt */\n"
                        "  char path [18];                 /* \"B:\" and the file name */", 1)


def drop_narrowing_temps(text):
    """Collapse the decompiler's one-use temporaries.

        lVar1 = Fopen(filename, 2);
        fhandle = (short)lVar1;

    is one statement written as two: the temporary is there only because the trap
    returns a long and the routine keeps a short.  A temporary is collapsed only
    when *every* mention of it is such a pair -- one routine reuses lVar1 for four
    different Fopens, and that is still safe -- so a name that is genuinely read
    somewhere else is left alone, declaration and all."""
    pair = re.compile(r"^([ \t]*)(\w+) = ([^;\n]+);\n[ \t]*([\w\[\]\.\->]+) = "
                      r"(\([\w \*]+\))?\2;$", re.M)
    decl = re.compile(r"^[ \t]*[\w ]+\*?\s*(\w+);\n", re.M)

    for tmp in {m.group(2) for m in pair.finditer(text)}:
        uses = len(re.findall(r"\b%s\b" % re.escape(tmp), text))
        pairs = [m for m in pair.finditer(text) if m.group(2) == tmp]
        # not `return tmp;` -- see drop_dead_extraout for the same trap
        declared = len([l for l in text.split("\n")
                        if re.match(r"^[ \t]*[\w ]+\*?\s*%s;$" % re.escape(tmp), l)
                        and not re.match(r"^[ \t]*(?:return|goto|case|break|continue)\b", l)])
        if uses != 2 * len(pairs) + declared:
            continue                              # read somewhere else as well
        text = pair.sub(lambda m: ("%s%s = %s%s;" % (m.group(1), m.group(4),
                                                     m.group(5) or "", m.group(3)))
                        if m.group(2) == tmp else m.group(0), text)
        text = re.sub(r"^[ \t]*[\w ]+\*?\s*%s;\n" % re.escape(tmp), "", text, flags=re.M)
    return text


def retyped_globals(text):
    """Give a global its real type, and spell its uses through the field."""
    for name, (was, now, field) in GLOBAL_TYPE.items():
        if name not in text:
            continue
        if was in text:
            text = text.replace(was, now)
        elif field and "extern" not in text:       # a use, not the declaration
            text = text.replace("%s[" % name, "%s.%s[" % (name, field))
            text = re.sub(r"\b%s\b(?!\.)" % re.escape(name), "%s.%s" % (name, field), text)
    return text


def tail_returns(text):
    """Turn `f(); return;` into `return f();` for the routines whose value is D0.

    The original leaves the last call's result in D0 and falls straight into rts,
    so the caller sees it.  Saying so in C reproduces that exactly, and lets the
    call sites stop reading an `extraout_D0w` nothing assigns."""
    for name, tail in TAIL_RETURN.items():
        if ("void %s(" % name) not in text:
            continue
        text = re.sub(r"^void (%s\()" % re.escape(name), r"short \1", text, flags=re.M)
        text = re.sub(r"^([ \t]*)(%s\(.*\);)\n[ \t]*return;$" % re.escape(tail),
                      r"\1return \2", text, flags=re.M)
    return text


def long_return_halves(text):
    """Undo CONCAT22(extraout_D0u, x) where the callee simply returns a long.

        sVar4 = input_number();
        uVar1 = CONCAT22(extraout_D0u, sVar4);

    is one call.  The high half came from a register half the decompiler could
    not account for, because it had the routine returning a short."""
    for callee in ("input_number",):
        m = re.search(r"^([ \t]*)(\w+) = %s\(\);\n[ \t]*(\w+) = CONCAT22\(extraout_\w+,\s*\2\);$"
                      % re.escape(callee), text, re.M)
        while m:
            indent, tmp, dst = m.group(1), m.group(2), m.group(3)
            text = text[:m.start()] + "%s%s = %s();" % (indent, dst, callee) + text[m.end():]
            text = re.sub(r"CONCAT22\(extraout_\w+,\s*%s\)" % re.escape(tmp), dst, text)
            m = re.search(r"^([ \t]*)(\w+) = %s\(\);\n[ \t]*(\w+) = CONCAT22\(extraout_\w+,\s*\2\);$"
                          % re.escape(callee), text, re.M)
    return text


def drop_dead_extraout(text):
    """Remove the register locals nothing reads any more.

    Only the decompiler's own register names -- extraout_D0w, in_D0, uVar7 and
    the rest -- and only when every mention is the declaration or a store, so a
    variable the routine really uses is never touched.

    Done line by line rather than with an anchored regex: `^[ \t]*(?!return\b)`
    does not do what it looks like, because the whitespace can give a character
    back and let the lookahead pass on " return".  That mistake deleted
    unpack_number's `return lVar1;` along with the multiply above it.
    """
    names = set(re.findall(r"\bextraout_\w+\b", text))
    names |= set(re.findall(r"\bin_[A-Z]\d\w*\b", text))
    names |= set(re.findall(r"\b[a-z]{1,3}Var\d+\b", text))
    names |= set(re.findall(r"\bin_stack_\w+\b", text))
    for var in names:
        decl = re.compile(r"^[ \t]*[\w ]+ \*?%s;$" % re.escape(var))
        store = re.compile(r"^[ \t]*%s = [^;]*;$" % re.escape(var))
        keyword = re.compile(r"^[ \t]*(?:return|goto|case|break|continue)\b")
        lines = text.split("\n")
        is_decl = [bool(decl.match(l)) and not keyword.match(l) for l in lines]
        is_store = [bool(store.match(l)) for l in lines]
        uses = len(re.findall(r"\b%s\b" % re.escape(var), text))
        if uses != sum(is_decl) + sum(is_store):
            continue                              # read somewhere: leave it alone
        text = "\n".join(l for i, l in enumerate(lines)
                          if not (is_decl[i] or is_store[i]))
    return text


def catch_return_value(text):
    """Give the decompiler's `extraout_D0w` the value it is missing.

    Where a routine's return value was dropped, the decompiler invents a local
    for the register and reads it without ever writing it.  Now that the
    signature says what comes back, the call can be assigned to it."""
    if "extraout_D0w" not in text:
        return text
    text = re.sub(r"^([ \t]*)prompt_name_input\(\);$",
                  r"\1extraout_D0w = prompt_name_input();", text, flags=re.M)
    # a call whose value the next line reads out of the register
    names = "|".join(re.escape(n) for n in TAIL_RETURN)
    text = re.sub(r"^([ \t]*)((?:%s)\(.*\));\n[ \t]*(\w+) = extraout_D0w;$" % names,
                  r"\1\3 = \2;", text, flags=re.M)
    text = re.sub(r"^[ \t]*(?:%s)\(.*\);\n([ \t]*)return extraout_D0w;$" % names,
                  lambda m: m.group(0).split("\n")[1].replace("return extraout_D0w;",
                            "return %s;" % m.group(0).strip().split("\n")[0].rstrip(";")),
                  text, flags=re.M)
    return text


SLOT_PARAM = re.compile(r"(?<=[(,])(\s*)ushort (party_slot|slot)(?=[,)])")
SIGNED_SLOT = re.compile(r"(?<=[(,])(\s*)short (party_slot|slot)(?=[,)])")


# Which routines widen a parameter without a sign.  The program says so itself:
#
#     move.w (0x8,A6),-(SP)
#     clr.w -(SP)
#     movea.l (SP)+,A0
#
# is a word taken to a long the long way round, with a zero pushed above it, and
# it is what an unsigned parameter compiles to.  A signed one is one movea.w.
# Ten routines do it, refresh_cast_row among them -- which is the one this used
# to cite as evidence that they were all signed.
ZERO_EXTENDED = re.compile(r"move\.w \(0x[0-9a-f]+,A6\),-\(SP\)\s*\n"
                           r"clr\.w -\(SP\)\s*\nmovea\.l \(SP\)\+,A")
UNSIGNED_SLOT = set()
NAMED = re.compile(r"^[A-Za-z_][\w *]*?(\w+)\(", re.M)


def unsigned_slots(funcs):
    """The routines whose word parameter the program widens without a sign."""
    out = set()
    for addr, name, _ in funcs:
        f = ACACHE / ("%08x.s" % addr)
        if not f.exists():
            continue
        body = "\n".join(l.split(":", 1)[1].strip()
                         for l in f.read_text().splitlines() if ":" in l)
        if ZERO_EXTENDED.search(body):
            out.add(name)
    return out


def slot_params(text):
    """A party slot is an index from 0 to 6, and every routine reads it as a word.

    The database types some of them ushort and some short.  Most are the signed
    sort the rest of the code uses, and calc_initiative spells it that way, but
    ten are not: UNSIGNED_SLOT holds the ones the program itself widens without
    a sign, and those keep the ushort the database gave them."""
    m = NAMED.search(text)
    if m and m.group(1) in UNSIGNED_SLOT:
        # and where the database already said short, say unsigned: the
        # definition comes from the decompiler and the prototype from
        # functions.txt, and the two have to agree with each other and with
        # the program, which widens this one without a sign.
        return SIGNED_SLOT.sub(lambda x: "%sushort %s" % (x.group(1), x.group(2)), text)
    text = SLOT_PARAM.sub(lambda m: "%sshort %s" % (m.group(1), m.group(2)), text)
    # use_item and garths_shoppe keep theirs in a local instead of a parameter
    text = re.sub(r"^(\s*)ushort (party_slot);$", r"\1short \2;", text, flags=re.M)
    # and garths_shoppe then casts it back to short at every use
    return text.replace("(short)party_slot", "party_slot")


# The loop in monsters_attack_party shares one print_string call: every pass
# ends by pushing "...\n\n" and branching back to that call's jsr rather than to
# its push, so the argument is carried round the loop.  Ghidra cannot say that.
# It made the pushed slot a variable (pcStack_c) and the stack pointer a pointer
# into it (ppcVar5), so the recreation wrote the message *below* its own frame
# on the arm that enters without pushing -- corruption, in the routine every
# area-effect spell goes through.
#
# link.w A6,-0x4 settles what the frame really holds: two bytes of locals and
# nothing else.  There is no pointer to recover; the message is a local.
MONSTERS_ATTACK_PARTY = r"""short monsters_attack_party(void)

{
  BT_CHARACTER *pTarget;
  char *pMsg;
  BOOL8 fSingle;
  byte nAnnounced;
  byte nStopAt;
  
  nAnnounced = 0;
  nStopAt = 0;
  if (0x7f < g_caster_slot) {
    /* a monster is casting, so the countdown runs on to 0xff and slot 0 is hit */
    g_eff_all_foes = 0;
    nStopAt = 0xff;
  }
  if ((g_caster_slot < 0x80) && ((g_caster_slot != 0 || (0x7f < g_current_actor)))) {
    goto announce_group;
  }
  g_targets_left = 6;
  pMsg = " at the party...\n\n";
  do {
    print_string(pMsg);
    do {
      g_damage_total = 0;
      g_monster_special = MATK_NONE;
      do {
        g_damage_total = roll_dice(4,g_spell_param[(short)g_spell_index],0);
      } while (g_damage_total == g_damage_seen);
      g_damage_seen = g_damage_total;
      if ((g_caster_slot < 0x80) && ((g_caster_slot != 0 || (0x7f < g_current_actor)))) {
        print_string("One");
      }
      else {
        /* the target is a party member; skip the ones that cannot be hurt */
        pTarget = &g_characters[g_party_slot_to_char[g_targets_left]];
        if ((pTarget->status & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto next_target;
        pick_party_member(g_targets_left);
        g_current_actor = g_targets_left;
      }
      print_string(" ");
      if (resolve_hit_check() != 0) {
        if (g_close_call == 0) {
          pMsg = "repelled the spell!\n\n";
          goto report;
        }
        g_damage_total = (long)g_damage_total >> 1;   /* a close call halves it */
      }
      print_string(g_damage_msg_ptrs[(g_spell_flags[(short)g_spell_index] >> 5) + 0xe]);
      g_fPlural = (char)g_damage_total - 1;
      print_number(g_damage_total,0);
      print_string(" point^^s^ of damage");
      if (apply_status_effect(g_current_actor) == 0) {
        pMsg = ".\n\n";
      }
      else {
        if (g_spell_blocked != false) {
          return 0xff;
        }
        print_string(" killing ");
        if ((g_current_actor != 0) && (g_current_actor < 0x80)) {
          pMsg = "him!\n\n";
        }
        else if (g_pic_impersonal
                 [(short)g_portrait_by_type[g_monster_group_type[g_current_actor & 0x7f]]] == 0) {
          pMsg = "him!\n\n";
        }
        else {
          pMsg = "it!\n\n";
        }
      }
report:
      print_string(pMsg);
      restore_scroll_speed();
next_target:
      g_targets_left = g_targets_left - 1;
    } while (g_targets_left != nStopAt);
next_group:
    do {
      if (g_eff_all_foes == 0) {
        refresh_after_message();
        return 0;
      }
      g_current_actor = g_current_actor + 1;
      if (g_current_actor == 0x84) {
        if (nAnnounced == 0) {
          redraw_status_area2();
        }
        g_eff_all_foes = 0;
        refresh_after_message();
        return 0;
      }
    } while (g_monster_group_count[g_current_actor & 0x7f] == 0);
    if (nAnnounced != 0) {
      print_string("and");
    }
announce_group:
    g_targets_left = g_monster_group_count[g_current_actor & 0x7f];
    if (g_targets_left == 0) {
      if (g_eff_all_foes == 0) {
        redraw_status_area2();
        return 0;
      }
      goto next_group;
    }
    nAnnounced = nAnnounced + 1;
    print_string(" at ");
    fSingle = g_targets_left < 2;
    if (fSingle) {
      print_string("a ");
    }
    else {
      print_string("some ");
    }
    g_fPlural = !fSingle;
    print_string(g_monster_name_ptrs[(ushort)(g_monster_group_type[g_current_actor & 0x7f] - 1)]);
    pMsg = "...\n\n";
  } while( true );
}"""


# The three wall drawers, as the program has them.  Four things the decompiler
# could not say, all readable off 00027BA8, 00027D10 and 00027A18:
#
#   * two cursors.  Each frame holds a pair of longs that it walks with movea.l
#     and addq.l #2 -- one through pxy, one through a rectangle -- where the
#     decompiler wrote eight subscripts.  Those are the eight bytes the audit
#     said these functions were short of.
#   * the arms the other way round.  cmpi.w #3 / ble is `if (3 < col)` with the
#     56 in the first arm, not `if (col < 4)` with the 0 there.
#   * an early return.  blt.w straight to the unlk is `if (sprite < 0) return;`,
#     not a body wrapped in `if (-1 < sprite)`.
#   * the declarations in frame order: pxy at -0x10 first, then sprite, then
#     dst_dx, then src_dx, and the cursors last.
#
# The last pair of each half is copied without stepping the source, which is
# why the fourth and eighth lines differ from the ones above them.
#
# What is left is the subscript.  The program reads col * 10 + depth * 2, a row
# of five shorts, so g_side_wall_sprite is [4][5] and the decompiler flattened
# it to [20].  Saying so means nesting the initialiser in globals.c, so it is
# written flat and stays one difference in each of the three.

WALL_DRAWERS = {
    "draw_wall_side": ("g_side_wall_sprite", "g_side_wall_src_dx", "g_side_wall_src",
                       "g_side_wall_dst", "g_pic_mfdb", None),
    "draw_wall_ahead": ("g_ahead_wall_sprite", "g_ahead_wall_src_dx", "g_ahead_wall_src",
                        "g_ahead_wall_dst", "g_pic_mfdb3", None),
    "draw_wall_feature": ("g_feature_sprite", "g_feature_src_dx", "g_feature_src",
                          "g_feature_dst", "g_pic_mfdb2", "dst_dy"),
}


def wall_drawer(name, sig, tables):
    sprite_tab, dx_tab, src, dst, mfdb, dy = tables
    decls = ["  short pxy [8];", "  short sprite;", "  short dst_dx;", "  short src_dx;"]
    if dy:
        decls.append("  short %s;" % dy)
    decls += ["  short *pDst;", "  short *pSrc;"]
    if dy:
        pick = ("  if ((cell & 0x40) == 0) {\n    %s = 0;\n    src_dx = 0;\n  }\n"
                "  else {\n    src_dx = %s[sprite];\n    %s = g_feature_dst_dy[sprite];\n  }"
                % (dy, dx_tab, dy))
        ydn, ydx = " - %s" % dy, " - %s" % dy
    else:
        pick = ("  if (is_door) {\n    src_dx = 0;\n  }\n"
                "  else {\n    src_dx = %s[sprite];\n  }" % dx_tab)
        ydn = ydx = ""
    return """%s

{
%s
  
  if (3 < col) {
    dst_dx = 56;
    col = 6 - col;
  }
  else {
    dst_dx = 0;
  }
  sprite = %s[col][depth];
  if (sprite < 0) {
    return;
  }
%s
  pDst = pxy;
  pSrc = &%s[sprite].nX1;
  *pDst++ = src_dx + *pSrc++;
  *pDst++ = *pSrc++;
  *pDst++ = src_dx + *pSrc++;
  *pDst++ = *pSrc;
  pSrc = &%s[sprite].nX1;
  *pDst++ = dst_dx + *pSrc++;
  *pDst++ = *pSrc++%s;
  *pDst++ = dst_dx + *pSrc++;
  *pDst = *pSrc%s;
  vro_cpyfm(g_nVdi_handle,S_ONLY,pxy,%s + sprite,&g_view_mfdb);
}""" % (sig, "\n".join(decls), sprite_tab, pick, src, dst, ydn, ydx, mfdb)


# Whole functions, where the shape rather than a line of it is what differs.
# Anchored on the signature and replaced to the closing brace, because by the
# time this runs the body has been rewrapped and a fixup cannot find its text.
WHOLE = {
    # The decompiler kept the overflow test and lost both stores.  D7 carries
    # the slot, D6 the amount, A5 the field; the sum is tried in D0 first,
    # and the add lands in memory -- or the field saturates at 0xFFFFFFFF.
    "void add_gold(short party_slot,long amount)": """void add_gold(short party_slot,long amount)

{
  ulong *pField;
  
  pField = &g_characters[g_party_slot_to_char[(ushort)party_slot]].dwGold;
  if (amount + *pField < *pField) {
    *pField = 0xffffffff;
  }
  else {
    *pField += amount;
  }
}""",
    "void add_experience(short party_slot,long amount)": """void add_experience(short party_slot,long amount)

{
  ulong *pField;
  
  pField = &g_characters[g_party_slot_to_char[(ushort)party_slot]].dwExperience;
  if (amount + *pField < *pField) {
    *pField = 0xffffffff;
  }
  else {
    *pField += amount;
  }
}""",
    # bcs forward past the monster arm, and inside it the strangest line in
    # the module: tst.b on g_monster_group_count[1] with the result thrown
    # away -- a bare expression statement, which is what Ghidra's
    # hit & 0xffff0000 was trying to say.  The answer is a word; the long
    # was the decompiler's.
    "uint check_hit_with_retry(void)": """ushort check_hit_with_retry(void)

{
  if (0x80 <= g_caster_slot) {
    g_current_actor = 1;
    if (resolve_hit_check() != 0) {
      return 1;
    }
    g_monster_group_count[1] != 0;
    return 0;
  }
  return resolve_hit_check();
}""",
    # One local does the work of three.  wall at -0x8 holds the ahead-wall
    # ORed with the cell's feature bits -- or.w D0w,(-0x8,A6) is the |= --
    # and the left store is an assignment tested in place, move.b D0b,(A3)
    # then bne, with the zero arm recomputing the subscript into scratch A0.
    # The middle and right cells are one expression each: the compiler holds
    # the subscript in A3 across both calls and the masked cell in D3 across
    # the second, which is the whole of the movem -- neither is a register
    # variable the source named.  ahead and cell never existed.
    """void draw_dungeon_view(short dx,short dy,BT_WALL_DIR shift_left,BT_WALL_DIR shift_ahead,
                      BT_WALL_DIR shift_right)""": """void draw_dungeon_view(short dx,short dy,BT_WALL_DIR shift_left,BT_WALL_DIR shift_ahead,
                      BT_WALL_DIR shift_right)

{
  short depth;
  short row;
  short col;
  BT_WALL_TYPE wall;
  
  row = g_party_row;
  col = g_party_col;
  for (depth = 0; depth < 5; depth++) {
    row = wrap_maze_coord(row + dy * 3);
    col = wrap_maze_coord(col - dx * 3);
    wall = get_wall_type_flagged(row,col,shift_ahead);
    wall |= get_maze_cell(row,col) & 0x60;
    row = wrap_maze_coord(row - dy);
    col = wrap_maze_coord(col + dx);
    if ((((char (*)[7])&g_view_cells[0])[depth][0] = get_wall_type(row,col,shift_left)) == 0) {
      ((char (*)[7])&g_view_cells[0])[depth][0] = wall;
    }
    wall = get_wall_type_flagged(row,col,shift_ahead);
    wall |= get_maze_cell(row,col) & 0x60;
    row = wrap_maze_coord(row - dy);
    col = wrap_maze_coord(col + dx);
    if ((((char (*)[7])&g_view_cells[1])[depth][0] = get_wall_type(row,col,shift_left)) == 0) {
      ((char (*)[7])&g_view_cells[1])[depth][0] = wall;
    }
    wall = get_wall_type_flagged(row,col,shift_ahead);
    wall |= get_maze_cell(row,col) & 0x60;
    row = wrap_maze_coord(row - dy);
    col = wrap_maze_coord(col + dx);
    if ((((char (*)[7])&g_view_cells[2])[depth][0] = get_wall_type(row,col,shift_left)) == 0) {
      ((char (*)[7])&g_view_cells[2])[depth][0] = wall;
    }
    ((char (*)[7])&g_view_cells[3])[depth][0] = get_wall_type(row,col,shift_ahead) |
         get_maze_cell(row,col) & 0x60;
    wall = get_wall_type(row,col,shift_right);
    row = wrap_maze_coord(row - dy);
    col = wrap_maze_coord(col + dx);
    ((char (*)[7])&g_view_cells[4])[depth][0] = get_wall_type_flagged(row,col,shift_ahead) |
         get_maze_cell(row,col) & 0x60;
    if (wall != WALL_NONE) {
      ((char (*)[7])&g_view_cells[4])[depth][0] = wall;
    }
    wall = get_wall_type(row,col,shift_right);
    row = wrap_maze_coord(row - dy);
    col = wrap_maze_coord(col + dx);
    ((char (*)[7])&g_view_cells[5])[depth][0] = get_wall_type_flagged(row,col,shift_ahead) |
         get_maze_cell(row,col) & 0x60;
    if (wall != WALL_NONE) {
      ((char (*)[7])&g_view_cells[5])[depth][0] = wall;
    }
    wall = get_wall_type(row,col,shift_right);
    row = wrap_maze_coord(row - dy);
    col = wrap_maze_coord(col + dx);
    ((char (*)[7])&g_view_cells[6])[depth][0] = get_wall_type_flagged(row,col,shift_ahead) |
         get_maze_cell(row,col) & 0x60;
    if (wall != WALL_NONE) {
      ((char (*)[7])&g_view_cells[6])[depth][0] = wall;
    }
    row = wrap_maze_coord(row + dy * 3);
    col = wrap_maze_coord(col - dx * 3);
    row = wrap_maze_coord(row + dx);
    col = wrap_maze_coord(col + dy);
  }
}""",
    # The whole of it flat, each arm at its dispatch target's address:
    # examine at 0x1f994, disarm at 0x1fa92, open at 0x1fbc6 falling into the
    # trap-fire at 0x1fc26, trap-zap inline at 0x1f8ee, leave a stub at
    # 0x1f8e4; the shared prints at 0x1fa7a/0x1fa86 between examine and
    # disarm, and the common exit -- clear the trap, return 0 -- at
    # 0x1fd68/0x1fd6e past everything.  The decompilation had every arm
    # inline in the key loop with the trap-fire inside open's guard.
    "short chest_encounter(void)": """short chest_encounter(void)

{
  char *pcMsg2;
  char *pcMsg;
  long rand;
  BT_INPUT key;
  ushort slot;
  BOOL16 paid;
  short len;
  uint roll;
  long hit;
  short n;
  short damage;
  
  load_bpics(BPIC_CHEST);
  draw_picture_by_name("Chest");
                    /* long Random(void)   [XBIOS $11] */
  damage = (ushort)g_dungeon_level * 4 + (Random() & 3);
  g_trap_type = g_level_trap[damage];
  g_party_spell[0] = 0;
LAB_0001f854:
  clear_requester();
  print_string("There is a chest here. Will you:\\n\\nExamine it\\nOpen chest\\nDisarm it\\nTrap Zap\\nLeave it");
LAB_0001f868:
  set_valid_choices(3,7);
  key = wait_for_input();
  clear_valid_choices();
  if ((key == 0x45) || (key == INPUT_MENU_4)) goto LAB_0001f994;
  if ((key == 0x4f) || (key == INPUT_MENU_5)) goto LAB_0001fbc6;
  if ((key == 0x44) || (key == INPUT_MENU_6)) goto LAB_0001fa92;
  if ((key == INPUT_T) || (key == INPUT_MENU_7)) goto LAB_0001f8ee;
  if ((key != 0x4c) && (key != INPUT_MENU_8)) goto LAB_0001f868;
  g_trap_type += CHEST_POISON_NEEDLE;
  goto LAB_0001fd6e;
LAB_0001f8ee:
  clear_requester();
  print_string("\\n\\nWho will cast it?");
  slot = prompt_cancel();
  g_spell_caster_slot = (byte)slot;
  if ((g_spell_caster_slot == 0) ||
     (((g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].status &
       (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0 ||
      (g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].pSpell_level
       [1] == 0)))) goto LAB_0001f854;
  g_spell_index = SPELL_C_TRZP;
  g_caster_slot = g_spell_caster_slot;
  paid = deduct_spell_points();
  if (paid != FALSE) goto LAB_0001fbae;
  clear_requester();
  pcMsg2 = "\\n\\nNot enough spell points.";
  goto LAB_0001fa86;
LAB_0001f994:
  clear_requester();
  print_string("\\n\\nWho will examine it?");
  slot = prompt_cancel();
  g_spell_caster_slot = (byte)slot;
  if (g_spell_caster_slot == 0) goto LAB_0001f854;
  if ((ushort)(g_party_spell[0] & 1 << (g_spell_caster_slot & 0x3f)) != 0)
  goto LAB_0001fa7a;
  g_party_spell[0] = (byte)(1 << (g_spell_caster_slot & 0x3f)) | g_party_spell[0];
  if ((g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].status &
      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto LAB_0001f854;
                    /* long Random(void)   [XBIOS $11] */
  roll = Random();
  if (((roll & 3) == 0) && (g_trap_type != CHEST_TRAP_NONE)) {
    clear_requester();
    print_string("\\n\\nIt looks like a ");
    pcMsg = g_apszTrap_names[(short)g_trap_type];
  }
  else {
    clear_requester();
    pcMsg = "\\n\\nYou found nothing.";
  }
  print_string(pcMsg);
  scroll_delay(6);
  goto LAB_0001f854;
LAB_0001fa7a:
  clear_requester();
  pcMsg2 = "\\n\\nHe already checked.";
LAB_0001fa86:
  print_line_delay(pcMsg2);
  goto LAB_0001f854;
LAB_0001fa92:
  clear_requester();
  print_string("\\n\\nWho will disarm it?");
  slot = prompt_cancel();
  g_spell_caster_slot = (byte)slot;
  if ((g_spell_caster_slot == 0) ||
     ((g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].status &
      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0)) goto LAB_0001f854;
  clear_requester();
  print_string("\\n\\nEnter trap name:\\n\\n");
  len = prompt_name_input();
  if (len == 0) goto LAB_0001f854;
  print_string("\\n\\n");
  if ((g_trap_type != CHEST_TRAP_NONE) &&
     (rand = strcmp(g_pInput_text,g_apszTrap_names[(short)g_trap_type]),
     (short)rand != 0)) {
    g_current_actor = g_spell_caster_slot;
    slot = g_characters
            [g_party_slot_to_char[g_spell_caster_slot]].wLk;
                    /* long Random(void)   [XBIOS $11] */
    roll = Random();
    if ((uint)slot < (roll & 0xff)) {
                    /* long Random(void)   [XBIOS $11] */
      roll = Random();
      if ((roll & 3) == 0) goto LAB_0001fc26;
      clear_requester();
      pcMsg2 = "Disarm failed!";
      goto LAB_0001fa86;
    }
  }
LAB_0001fbae:
  clear_requester();
  print_line_delay("\\n\\nYou disarmed it!");
  goto LAB_0001fd68;
LAB_0001fbc6:
  print_string("\\n\\nWho will open it?");
  slot = prompt_cancel();
  g_spell_caster_slot = (byte)slot;
  if ((g_spell_caster_slot == 0) ||
     ((g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].status &
      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0)) goto LAB_0001f854;
  g_current_actor = g_spell_caster_slot;
  if (g_trap_type == CHEST_TRAP_NONE) goto LAB_0001fd6e;
LAB_0001fc26:
  clear_requester();
  print_string("\\n\\nYou set off a ");
  print_line_delay(g_apszTrap_names[(short)g_trap_type]);
  damage = 0;
  for (n = g_dungeon_level + 1; n != 0; n--) {
    damage += g_trap_damage[(short)g_trap_type];
  }
  g_damage_total = 0;
  for (; damage != 0; damage--) {
                    /* long Random(void)   [XBIOS $11] */
    roll = Random();
    g_damage_total += (roll & 3) + 1;
  }
  if (CHEST_BLADES < g_trap_type) {
    g_current_actor = 0;
  }
  do {
    g_monster_special = g_trap_effect[(short)g_trap_type];
    g_caster_slot = 0x80;
    g_monster_group_type[0] = g_dungeon_level * '\\x10' + 0x10;
    hit = resolve_hit_check();
    if ((short)hit == 0) {
      if (g_close_call == 0) {
        g_monster_special = MATK_NONE;
        g_damage_total = 0;
      }
      else {
        g_damage_total = (long)g_damage_total >> 1;
      }
    }
    apply_status_effect(g_current_actor);
  } while ((CHEST_BLADES < g_trap_type) &&
          (g_current_actor = g_current_actor + 1, g_current_actor < 7));
  redraw_status_area();
LAB_0001fd68:
  g_trap_type = CHEST_TRAP_NONE;
LAB_0001fd6e:
  return 0;
}""",
    # One word of frame, and it is the masked power: andi.w #0x7f / move.w
    # D0w,(-0x2,A6) / cmpi.w #0x30 -- the test reads the slot, not the
    # register.  The roll has no slot; Random's answer is tested where it
    # lands.  Ghidra named the roll and folded the power, the exact opposite
    # of what the program keeps.
    "short maybe_break_item(ushort item_index)": """short maybe_break_item(ushort item_index)

{
  short power;
  
  power = g_item_power_by_id
          [g_characters[g_party_slot_to_char[g_caster_slot]].
           pItems[item_index] & 0xff] & 0x7f;
                    /* The survival roll for everything else: one chance in 64, Random() & 0x3F ==
                       1.  Note it tests for exactly 1, not for zero, which makes no difference to
                       the odds but is the sort of thing worth reading twice. */
                    /* long Random(void)   [XBIOS $11] */
  if ((power < 0x30) && ((Random() & 0x3f) != 1)) {
    return 0;
  }
                    /* remove_item_at.  Reached either by the masked power being 48 or more --
                       always -- or by losing the one-in-64 roll. */
  remove_item_at(item_index);
}""",
    # Sixteen bytes: the counter at -0x2, two walking pointers at -0x6 and
    # -0xa, the checksum byte at -0xc and the running sum long at -0x10.  The
    # four sum bytes are not stored through pDst with subscripts: the program
    # walks pSrc over its own sum -- lea (-0x10,A6) into the source pointer,
    # then four copy-and-eor steps in a row, each move.b (A1),(A0) with both
    # pointers bumped and the byte eor'd into -0xc.  So sum's address is
    # taken, sum comes last so the four bytes sit at the frame's bottom, and
    # the middle section is a second use of the same two pointers rather than
    # pDst[0..3].
    "void write_char_record(ushort handle,short index,byte *buf)": """void write_char_record(ushort handle,short index,byte *buf)

{
  short at;
  byte *pSrc;
  byte *pDst;
  byte check;
  uint sum;
  
  pSrc = buf;
  pDst = g_record_buf;
  sum = 0;
  for (at = 0; at < 0x60; at++) {
    sum += (uint)*pSrc;
    *pDst++ = *pSrc++;
  }
  pSrc = (byte *)&sum;
  check = *pSrc;
  *pDst++ = *pSrc++;
  check ^= *pSrc;
  *pDst++ = *pSrc++;
  check ^= *pSrc;
  *pDst++ = *pSrc++;
  check ^= *pSrc;
  *pDst++ = *pSrc++;
  pSrc = g_record_buf;
  for (at = 0; at < 0x60; at++) {
    *pSrc++ ^= (char)at * 3 ^ (byte)index ^ check;
  }
  if (g_fTamper_detected == FALSE) {
                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */
    Fseek((long)index * 100, handle, 0);
    do {
                    /* long Fwrite(short handle, long count, char *buf)   [GEMDOS $40] */
      if (-1 < Fwrite(handle, 100, g_record_buf)) {
        return;
      }
    } while (disk_error_retry() == FALSE);
  }
}""",
    # Each arm has its own jsr and its own four constants pushed straight to
    # the stack -- clr.w / moveq -1 / moveq -1 / clr.w and then the call -- so
    # the four direction shorts are not held anywhere between being chosen and
    # being passed.  There was never one call at the end to hold them for.
    "void build_city_view(void)": """void build_city_view(void)

{
  if (g_city_facing == 0) {
    sample_city_view(0,-1,-1,0);
  }
  else {
    if (g_city_facing == 2) {
      sample_city_view(0,1,1,0);
      if (g_city_row != 26) {
        return;
      }
      if (g_city_col != 25) {
        return;
      }
      g_city_view[4].bLeft = 3;
      g_city_view[4].bCentre = 0;
      g_city_view[4].bRight = 4;
      return;
    }
    if (g_city_facing != 1) {
      sample_city_view(1,0,0,-1);
      if (g_city_row != 14) {
        return;
      }
      if (3 < g_city_col) {
        return;
      }
      clear_city_view_row(4);
      if (2 < g_city_col) {
        return;
      }
      clear_city_view_row(3);
      if (1 < g_city_col) {
        return;
      }
      clear_city_view_row(2);
      return;
    }
    sample_city_view(-1,0,0,1);
  }
}""",
    # check_hit_with_retry leaves its answer in D0 and the tst reads it there;
    # both of these named it, and named the value coming back as well, and the
    # program has a frame for neither.  The two test the caster slot with
    # different constants -- 0x7f and bls here, 0x80 and bcc in the other --
    # so the arms are the way round each program has them, not one shape twice.
    "short spell_fear_curse(void)": """short spell_fear_curse(void)

{
  if (check_hit_with_retry() != 0) {
    print_string(" but it had no effect!\\n\\n");
    restore_scroll_speed();
    return 0;
  }
  if (0x7f < g_caster_slot) {
    g_eff_fear += g_fear_amount[g_spell_param[(short)g_spell_index]];
  }
  else {
    g_monster_ac_mod[g_current_actor & 0x7f] +=
         g_fear_amount[g_spell_param[(short)g_spell_index]];
  }
  redraw_status_area2();
}""",
    "short spell_blind_group(void)": """short spell_blind_group(void)

{
  if (check_hit_with_retry() != 0) {
    print_string(" but it had no effect!\\n\\n");
    refresh_after_message();
    return 0;
  }
  if (g_caster_slot < 0x80) {
    g_group_blind[g_current_actor & 0x7f]++;
  }
  else {
    g_eff_blind += '\\x01';
    print_string(" and the party misses an attack");
  }
  redraw_status_area2();
}""",
    # The slot is read, bumped and passed in one breath -- move.b, addq.b #1 to
    # the global, then the push -- so neither the copy nor the answer is a local.
    "short damage_party_by_level(void)": """short damage_party_by_level(void)

{
  g_monster_special = MATK_NONE;
  g_current_actor = 0;
  g_damage_total = (uint)(ushort)(g_dungeon_level + 1);
  do {
    if (7 <= g_current_actor) {
      redraw_status_area();
      return 0;
    }
  } while (apply_status_effect(g_current_actor++) != 0xff);
  return 0xff;
}""",
    # tst.w on the slot and bne straight out: the flag was never a variable,
    # and each arm moves its own answer into D0.
    "BOOL16 add_item_to_inventory(short party_slot,BT_ITEM item)":
        """BOOL16 add_item_to_inventory(short party_slot,BT_ITEM item)

{
  if (g_characters[g_party_slot_to_char[party_slot]].pItems[7] != 0) {
    return 0;
  }
  g_characters[g_party_slot_to_char[party_slot]].pItems[7] = item;
  unequip_item(7,party_slot);
  compact_inventory(party_slot);
  return 1;
}""",
    # Both arms push all three arguments and only the call is shared, which is
    # two calls with a common tail rather than one call and a pointer held
    # somewhere.  The character index is worked out again in the arm that wants
    # it, so that is not a local either.
    "void get_cast_row_elements(short slot1)": """void get_cast_row_elements(short slot1)

{
  if (slot1 != 0) {
    if ((g_characters[g_party_slot_to_char[(short)(slot1 + -1)]].status & ST_EMPTY) != 0) {
      draw_element_list(g_text_elements,0,(slot1 + -1) * 8);
    }
    else {
      draw_element_list(&g_cast_rows[g_party_slot_to_char[(short)(slot1 + -1)]],0,
                        (slot1 + -1) * 8);
    }
  }
}""",
    # No frame: the call leaves its answer in D0, the store to the global is a
    # byte out of the same register, and the rts hands D0 straight back.  Both
    # of these had a local for a value that never needed one, and neither
    # writes a return statement -- the value simply survives.
    "short pick_random_party_target(void)": """short pick_random_party_target(void)

{
  g_random_target = pick_random_target(7);
}""",
    "byte pick_random_front_target(void)": """byte pick_random_front_target(void)

{
  g_random_target = pick_random_target(3);
}""",
    # and.b D0b,(A0) is a compound assignment straight to the cell; the pointer
    # local is the decompiler giving the address a name.
    "void set_maze_cell(short row,short col,byte value)": """void set_maze_cell(short row,short col,byte value)

{
  g_maze_data->cell[row][col] &= value;
}""",
    "void clear_current_cell_bits(byte mask)": """void clear_current_cell_bits(byte mask)

{
  g_maze_data->cell[g_party_row][g_party_col] &= mask;
}""",
    # move.b D0b,G sets the flags the bne reads, so the test is on the store,
    # and both arms hand back what they have in D0 without a name for it.
    "short prompt_spell_target(void)": """short prompt_spell_target(void)

{
  clear_requester();
  print_string("\\n\\nWho do you wish to cast the spell?");
  if ((g_spell_caster_slot = prompt_cancel()) == 0) {
    clear_requester();
    return 0;
  }
  return check_can_cast_spell();
}""",
    # Two subscripts, each worked out from the parameter -- ch - 0x20 and
    # ch - 0x1f -- not one index and its successor.  add.w D0w,G is the += .
    "void advance_text_x(short ch)": """void advance_text_x(short ch)

{
  g_text_x += (g_font_offsets[ch - 0x1f] - g_font_offsets[ch - 0x20]) + -5;
}""",
    # No frame at all, so col does not exist: clr.w / move.b on g_text_col and
    # then addq.b #1 straight to it, inside the argument.  Ghidra had to write
    # the post-increment down as a statement and a name.
    "void print_char(short c)": """void print_char(short c)

{
  if (c == 10) {
    newline();
  }
  else {
    *g_cursor_element.pText = (char)c;
    g_cursor_element.pText[1] = '\\0';
    draw_element_list(&g_cursor_element,g_text_x + g_text_col++ * 6,g_text_row << 3);
    advance_text_x(c);
  }
}""",
    # No frame either.  The wait is a spin on the global; the depth is bumped
    # in place and the branch reads the flags the bump set, subq.w #1 / bne one
    # way and move.w / addq.w #1 / tst.w the other.  And the show arm is the one
    # that falls through, so the test is written for it.
    "void mouse_visibility(BOOL16 show)": """void mouse_visibility(BOOL16 show)

{
  while (g_frame_tick == 5) {
  }
  if (show != FALSE) {
    if (--g_mouse_hide_depth == 0) {
      linea_show_mouse();
    }
    if (g_mouse_hide_depth < 0) {
      g_mouse_hide_depth = 0;
    }
  }
  else {
    if (g_mouse_hide_depth++ == 0) {
      linea_hide_mouse();
    }
  }
}""",
    # Sixteen bytes and only four written: the loop counter at -0x2 and the key
    # at -0x4.  The twelve left over are three longs, which is what the slider
    # arithmetic needs and never keeps -- both quotients are pushed straight to
    # the divide helper and read back out of D0.  So lVar1, divisor and uVar4
    # were declared and the code never touched them; uVar4 is a long, not the
    # ushort Ghidra gave it, or the three would only make ten bytes.
    "short prompt_cancel_only(short count,void *printer,long a,short a1)": """short prompt_cancel_only(short count,void *printer,long a,short a1)

{
  short local_6;
  BT_INPUT BVar2;
  long lVar1;
  long divisor;
  long uVar4;
  
  clear_requester();
  g_view_flag2 = TRUE;
  g_gem_window = wind_create(UPARROW | DNARROW | VSLIDE,173,15,132,97);
  wind_open(g_gem_window,173,15,132,97);
  g_fList_window = TRUE;
  do {
    mouse_visibility(FALSE);
    clear_requester_body();
    wind_set(g_gem_window, WF_VSLIDE,
             (short)((long)g_list_sel * 1000 / ((long)count - 0xb)));
    wind_set(g_gem_window, WF_VSLSIZE, (1000 / count) * 0xb);
    for (local_6 = 0; (local_6 < 0xb && ((short)(g_list_sel + local_6) < count));
        local_6++) {
      if (local_6 != 0) {
        print_char(10);
      }
      ((long (*)())printer)(g_list_sel + local_6,a,a1);
      set_valid_choices(g_text_row,g_text_row);
    }
    g_text_row = 10;
    print_string("~\\n    (CANCEL)");
    set_valid_choices(0xb,0xf);
    mouse_visibility(TRUE);
    do {
      BVar2 = wait_for_input();
      if ((BVar2 == INPUT_MENU_12) || (BVar2 == 0x43)) {
        wind_close(g_gem_window);
        wind_delete(g_gem_window);
        g_fList_window = FALSE;
        g_view_flag2 = FALSE;
        clear_requester();
        clear_valid_choices();
        return -1;
      }
      if ((0x10e <= (short)BVar2) && ((short)BVar2 <= (short)(local_6 + 0x10d))) {
        wind_close(g_gem_window);
        wind_delete(g_gem_window);
        g_fList_window = FALSE;
        g_view_flag2 = FALSE;
        clear_requester();
        clear_valid_choices();
        return BVar2 + g_list_sel - 0x10e;
      }
    } while (BVar2 != INPUT_WIND_MSG);
    clear_valid_choices();
    if (g_wind_msg_arg < 0) {
      switch(g_wind_msg_arg) {
      case -4:
        g_list_sel++;
        break;
      case -3:
        g_list_sel--;
        break;
      case -2:
        g_list_sel = g_list_sel + 9;
        break;
      case -1:
        g_list_sel = g_list_sel + -9;
      }
      if ((short)(count + -0xb) < g_list_sel) {
        g_list_sel = count + -0xb;
      }
      if (g_list_sel < 0) {
        g_list_sel = 0;
      }
    }
    else {
      g_list_sel = (short)((long)g_wind_msg_arg *
                           ((long)(short)(count + -0xb)) / 1000L);
    }
  } while( true );
}""",
    # Sixty-two bytes.  rec is seventeen at -0x20 -- the loop that clears it
    # counts to 0x11 and rec[0xf] is read at -0x11 -- and above it sit chosen,
    # done, at, handle and key, two words apart each, with a word between at
    # and handle and another between key and rec that nothing writes.  Those
    # two are mode and fhandle, both of which the program has as constants: it
    # passes 0 to Fseek and the open handle to Fwrite and Fclose.
    #
    # Below rec are thirty more bytes, none of them touched.  found, res and
    # retry account for ten of those -- each is read straight back, so no store
    # is made -- and the other twenty are gone: nothing in the program names
    # them and inventing a type for them would be making it up.
    "void delete_member_from_disk(void)": """void delete_member_from_disk(void)

{
  ushort chosen;
  short done;
  short at;
  short mode;
  short handle;
  BT_INPUT key;
  short fhandle;
  char rec [17];
  long found;
  long res;
  BOOL16 retry;
  byte unused [20];
  
  done = 0;
  chosen = choose_dir_entry(rec);
  if (chosen != 0) {
    if ((short)find_party_member_by_name(rec) != 0) {
      clear_requester();
      print_string("You can\\'t delete a member in your party from the disk.");
      prompt_continue();
    }
    else {
      clear_requester();
      print_string("This will permanently remove ");
      print_string(rec);
      print_string(" from the disk! Do you wish to do this?\\n\\nYes\\nNo");
      while (done == 0) {
        set_valid_choices(g_text_row - 1,g_text_row);
        key = wait_for_input();
        clear_valid_choices();
        if ((key == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key)) {
          done = 1;
        }
        if ((key == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key)) {
          handle = open_file_with_disk_prompt("nmlst",DISK_CHARACTER);
                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */
          Fseek(((long)(short)rec[0xf]) * 0x11, handle, 0);
          at = 0;
          while (at < 0x11) {
            rec[at++] = '\\0';
          }
          do {
                    /* long Fwrite(short handle, long count, void *buf)   [GEMDOS $40] */
            if (-1 < Fwrite(handle, 0x11, rec)) break;
          } while (disk_error_retry() == FALSE);
          delete_dir_entry(chosen);
                    /* long Fclose(short handle)   [GEMDOS $3E] */
          Fclose(handle);
          done = 1;
        }
      }
    }
  }
}""",
    # Twenty bytes of frame and twelve of them ever written.  The eight that
    # are not sit at -0x2 through -0x8, which is exactly a short, a long and a
    # short: drives, res and retry, none of which the program stores because
    # every one of them is read straight back.  They stay declared, because the
    # frame says the room was reserved, and the code is written the way the
    # program runs -- the Fread retry loop tests the call and the handler where
    # Ghidra tests two locals it had to invent to say so.
    #
    # The rest is what the missing eight bytes were hiding:
    #   fh is a short.  Fopen returns a long and only the low word is kept,
    #     move.w D0w,(-0xa,A6), which is what all the (short)fh casts were for.
    #   conterm is reached through a local pointer: move.l #0x484 into -0x14 is
    #     the first instruction of the function, and the store is movea.l from
    #     that slot.  -0x12 is not a slot at all, it is the middle of the long.
    #   g_pHeap_next is advanced twice in place, 0x1d00 then 0x36b0, not once
    #     by their sum with a second copy taken.
    #   bbyte is or'd in place, or.b D0b,(-0xe,A6).
    "void load_icons_and_cursor(void)": """void load_icons_and_cursor(void)

{
  short drives;
  long res;
  BOOL16 retry;
  short fh;
  byte i;
  byte bbyte;
  short bit;
  byte *pConterm;
  
  pConterm = (byte *)0x484L;
  g_pHz200 = &_hz_200;
                    /* long Super(void *stack)   [GEMDOS $20] */
  g_pSuper_ssp = (void *)Super(0x0);
  g_nMax_drive = _nflops + -1;
  *pConterm = 2;
                    /* long Super(void *stack)   [GEMDOS $20] */
  Super(g_pSuper_ssp);
  gem_init();
  install_critical_handler();
                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */
  fh = Fopen("icons", 0);
  open_compressed_file(fh);
  huffman_decompress(g_icons_data,0x1cfc);
                    /* long Fclose(short handle)   [GEMDOS $3E] */
  Fclose(fh);
  load_font();
                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */
  fh = Fopen("curs", 0);
  do {
                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */
    if (0 <= Fread(fh, 0x172, &g_mform_arrow_up)) break;
  } while (disk_error_retry() == FALSE);
                    /* long Fclose(short handle)   [GEMDOS $3E] */
  Fclose(fh);
  linea_init();
  g_pCur_font = &g_game_font;
  (linea_regs.pLa_vars)->pFbase = (short *)g_pCur_font->pDat_table;
  (linea_regs.pLa_vars)->nFwidth = g_pCur_font->wForm_width;
  (linea_regs.pLa_vars)->nSourcey = 0;
  (linea_regs.pLa_vars)->nDely = g_pCur_font->wForm_height;
  g_font_max_width = g_pCur_font->wMax_char_width;
  g_nFont_height_m1 = g_pCur_font->wForm_height + -1;
  (linea_regs.pLa_vars)->nColbit0 = 1;
  (linea_regs.pLa_vars)->nColbit1 = 0;
  (linea_regs.pLa_vars)->nColbit2 = 0;
  (linea_regs.pLa_vars)->nColbit3 = 0;
  (linea_regs.pLa_vars)->nLitemask = 0x5555;
  (linea_regs.pLa_vars)->nSkewmask = 0x1111;
  (linea_regs.pLa_vars)->pScrtchp = g_linea_scratch;
  (linea_regs.pLa_vars)->nWeight = 1;
  (linea_regs.pLa_vars)->nLstlin = -1;
  (linea_regs.pLa_vars)->nStyle = 0;
                    /* void * Physbase(void)   [XBIOS $02] */
  g_screen_base = Physbase();
  g_pControlp_data = g_pHeap_next;
  g_pHeap_next = (void *)((long)g_pHeap_next + 0x1d00);
  g_pPanel_icons = (byte *)g_pHeap_next;
  g_pHeap_next = (void *)((long)g_pHeap_next + 0x36b0);
  i = 0;
  do {
    bbyte = 0;
    for (bit = 0; bit < 8; bit++) {
      if ((g_abBit_mask[bit] & i) != 0) {
        bbyte |= g_abBit_mask[(short)(7 - bit)];
      }
    }
    g_abBit_reverse[(short)i] = bbyte;
    i++;
  } while (i != 0);
}""",
    # Three word locals, not one.  Both hit-dice figures are worked out once
    # into -0x2 and -0x4 and then read twice each, which is what the two
    # cmp.w against the same pair of slots are; the loop counter is at -0x6,
    # last of the three and so last declared.
    "void monsters_advance(void)": """void monsters_advance(void)

{
  short hd;
  short hdPrev;
  short group;
  
  for (group = 3; 0 < group; group = group + -1) {
    if (g_monster_group_count[group] != 0) {
      hd = g_monster_hd[g_monster_group_type[group]] & 0x1f;
      hdPrev = g_monster_hd[g_monster_group_type[(short)(group + -1)]] & 0x1f;
      if ((hdPrev <= hd) &&
         ((hdPrev != hd ||
          (g_monster_group_count[(short)(group + -1)] <= g_monster_group_count[group])))) {
        memswap(g_monster_hp + group * 100,g_monster_hp + (short)(group + -1) * 100,99);
        memswap(g_monster_group_count + group,g_monster_group_count + (short)(group + -1),1);
        memswap(g_monster_group_type + group,g_monster_group_type + (short)(group + -1),1);
        memswap(g_group_summoned + group,g_group_summoned + (short)(group + -1),1);
        print_string("The ");
        g_fPlural = g_monster_group_count[(short)(group + -1)] - 1;
        print_string(g_monster_name_ptrs[(ushort)(g_monster_group_type[(short)(group + -1)] - 1)]);
        print_string(" advance^s^^!");
        scroll_delay(5);
        print_string("\\n\\n");
      }
    }
  }
}""",
    # movea.l (0x8,A6),A5 before anything else, and A5 is then the whole of how
    # the string is walked: name is a register parameter.  The frame that is
    # left is 8 bytes -- i at -0x2, the unused byte at -0x4, the pattern long
    # at -0x8 -- so ch is not there either.
    #
    # move.b (A5)+,(A0) / bne is the store, the post-increment and the test at
    # once, so the plain arm reads if ((pText[i] = *name++) == 0) break; and
    # the tail name = name + 1 belongs to the other arm, ahead of its i--,
    # which is the order the program does them in.
    "void draw_picture_by_name(char *name)": """void draw_picture_by_name(char *name)

{
  short i;
  byte unused;
  long pattern;
  
  pattern = -1;
  unused = 0;
  mouse_visibility(FALSE);
  (linea_regs.pLa_vars)->nX1 = 0x12;
  (linea_regs.pLa_vars)->nY1 = 0x69;
  (linea_regs.pLa_vars)->nX2 = 0x7f;
  (linea_regs.pLa_vars)->nY2 = 0x71;
  (linea_regs.pLa_vars)->nColbit0 = 0;
  (linea_regs.pLa_vars)->nColbit1 = 0;
  (linea_regs.pLa_vars)->nColbit2 = 0;
  (linea_regs.pLa_vars)->nColbit3 = 0;
  (linea_regs.pLa_vars)->pPatptr = (short *)&pattern;
  (linea_regs.pLa_vars)->nPatmsk = 1;
  (linea_regs.pLa_vars)->nWmode = 0;
  (linea_regs.pLa_vars)->nClip = 0;
  linea_fill_rect();
  for (i = 0; i < 16; i = i + 1) {
    if (*name == '^') {
      if (g_fPlural == 0) {
        while ((name = name + 1, *name != '^' && (i < 0x10))) {
          g_title_element.pText[i] = *name;
          i = i + 1;
        }
        do {
          name = name + 1;
        } while (*name != '^');
      }
      else {
        do {
          name = name + 1;
        } while (*name != '^');
        while ((name = name + 1, *name != '^' && (i < 0x10))) {
          g_title_element.pText[i] = *name;
          i = i + 1;
        }
      }
      name = name + 1;
      i = i + -1;
    }
    else if ((g_title_element.pText[i] = *name++) == '\\0') break;
  }
  g_title_element.pText[i] = '\\0';
  draw_element_list(&g_title_element,(short)(i * -6 + 0x66) >> 1,0);
  mouse_visibility(TRUE);
}""",
    # Five registers, and only two of them are locals: d7, d6 and d5 are the
    # three parameters, copied in before anything else, which is what a
    # register parameter looks like.  So tick and fPlain are not locals that
    # went into registers -- the frame is 20 bytes, five saved registers and
    # nothing else, and neither of them exists.
    #
    # tick is a do/while around a local the program never writes: cmpi.w #5 on
    # g_frame_tick and beq to itself is a while with an empty body.  And the
    # store to g_cursor comes before that wait, not after it.
    #
    # fPlain is the compiler's doing rather than the decompiler's.  Two arms
    # end in a test and a branch to the same place -- tst.b g_fMember_prompt
    # and andi.w #0x8000 on the mask -- and both set Z, so 1.0.4 kept one beq
    # and jumped the second arm at it.  Ghidra could only write that down as a
    # variable holding the condition.
    #
    # hot is compared bcs and bhi, twice, so BT_INPUT is unsigned; and the
    # constants the program tests are 0x10e and 0x119, which is INPUT_MENU_1
    # and INPUT_MENU_12 rather than the two either side of them.
    #
    # g_cursor is read back for both subscripts after being written, and the
    # mask is built 1 << n first and anded second.
    #
    # The party rows are the arm that falls through, so the test is written the
    # way round that lets it: 0x31 <= hot && hot <= 0x36, whose two failures
    # branch away, rather than the negation Ghidra prints -- which comes out
    # bcs / bls with the arms the other way about.
    #
    # The same reading fixes the sense of the INPUT_S arm.  1.0.4 turns
    # `if (c) goto A; goto B;` into b!c B / bra A, so the program's bne efe0 /
    # bra ef42 is a source that tested for zero and jumped to ef42.
    "void update_mouse_shape(short x,short y,short exploring)": """void update_mouse_shape(short x,short y,short exploring)

{
  BT_CURSOR shape;
  BT_INPUT hot;
  
  shape = CURSOR_ARROW;
  hot = find_menu_hotspot(g_hotspots,x,y);
  if ((INPUT_PARTY_1 <= hot) && (hot <= INPUT_PARTY_6)) {
    if (g_fModal_dialog != FALSE) {
      shape = CURSOR_HAND;
    }
    if ((g_characters[g_party_slot_to_char[(ushort)(hot - 0x30)]].status & ST_EMPTY
        ) != 0) goto LAB_0001efe0;
    if (exploring != 0) goto LAB_0001ef4c;
LAB_0001ef42:
    if (g_fMember_prompt == 0) goto LAB_0001efe0;
  }
  else {
    if (hot == INPUT_S) {
      if (g_fModal_dialog != FALSE) {
        shape = CURSOR_HAND;
      }
      if ((g_characters[g_party_slot_to_char[0]].status & ST_EMPTY) == 0)
      goto LAB_0001ef42;
      goto LAB_0001efe0;
    }
    if ((INPUT_MENU_1 <= hot) && (hot <= INPUT_MENU_12)) {
      if ((1 << (hot - INPUT_MENU_1) & g_valid_choice_mask) != 0) goto LAB_0001ef4c;
      if ((ushort)x < 0x123) goto LAB_0001efe0;
      if ((g_valid_choice_mask & 0x8000) == 0) goto LAB_0001efe0;
      goto LAB_0001ef4c;
    }
    if (hot != INPUT_WIND_MSG) {
      if (exploring != 0) {
        if (hot == INPUT_KEY_UP) {
          shape = CURSOR_FORWARD;
        }
        else if (hot == INPUT_KEY_DOWN) {
          shape = CURSOR_TURN_BACK;
        }
        else if (hot == INPUT_KEY_LEFT) {
          shape = CURSOR_TURN_LEFT;
        }
        else if (hot == INPUT_KEY_RIGHT) {
          shape = CURSOR_TURN_RIGHT;
        }
      }
      goto LAB_0001efe0;
    }
  }
LAB_0001ef4c:
  shape = CURSOR_HAND;
LAB_0001efe0:
  if (shape != g_cursor) {
    g_cursor = shape;
    while (g_frame_tick == 5) {
    }
    graf_mouse(g_mouse_shapes[g_cursor].nMode,g_mouse_shapes[g_cursor].pForm);
  }
}""",
    # The frame is 48 bytes and every one is spoken for: pAttr at -0x28,
    # attribs at -0x2e, nCandidates at -0x30.  The compiler puts the first
    # declaration nearest a6, so that is the order they have to be written in,
    # and it is the reverse of the one Ghidra prints.
    #
    # pAttr is five pairs, not ten pointers: the program widens the subscript
    # and then scales it once, ext.l / lsl.l #3, where pAttr[n * 2] doubles it
    # first and comes out lsl.w #1 / ext.l / lsl.l #2.  The two stores land at
    # -0x28 and -0x24 off the same computed a1, which is [n][0] and [n][1].  There is no movem, so there are no
    # register variables either, and roll, pick and fStrength are three things
    # Ghidra needed to write down what the program keeps in flight.
    #
    # nCandidates is the pick: the modulo result goes back into -0x30, the slot
    # the count was counting in.  All five blocks are the same shape --
    # attribs[nCandidates++] = N, read the index, bump it, then store -- and the
    # first only looked different because Ghidra knew the count was 0 there.
    #
    # The subscript is a word: adda.w (-0x30,A6),A0 at the last call, and
    # muls.w #0x64 on the character index says that one is not a long either.
    # attribs is read move.b / ext.w, so it is signed, and the argument goes
    # out as a word.  Both casts in (long)(char)attribs[pick] were saying that
    # the array had been declared the other way round.
    "void advance_level(ushort party_slot)": """short advance_level(ushort party_slot)

{
  ushort *pAttr [5][2];
  char attribs [6];
  short nCandidates;
  
  nCandidates = 0;
  if (g_characters[g_party_slot_to_char[party_slot]].wSt_base < 18) {
    pAttr[nCandidates][0] = &g_characters[g_party_slot_to_char[party_slot]].wSt;
    pAttr[nCandidates][1] = &g_characters[g_party_slot_to_char[party_slot]].wSt_base;
    attribs[nCandidates++] = 0;
  }
  if (g_characters[g_party_slot_to_char[party_slot]].wIq_base < 18) {
    pAttr[nCandidates][0] = &g_characters[g_party_slot_to_char[party_slot]].wIq;
    pAttr[nCandidates][1] = &g_characters[g_party_slot_to_char[party_slot]].wIq_base;
    attribs[nCandidates++] = 1;
  }
  if (g_characters[g_party_slot_to_char[party_slot]].wDx_base < 18) {
    pAttr[nCandidates][0] = &g_characters[g_party_slot_to_char[party_slot]].wDx;
    pAttr[nCandidates][1] = &g_characters[g_party_slot_to_char[party_slot]].wDx_base;
    attribs[nCandidates++] = 2;
  }
  if (g_characters[g_party_slot_to_char[party_slot]].wCn_base < 18) {
    pAttr[nCandidates][0] = &g_characters[g_party_slot_to_char[party_slot]].wCn;
    pAttr[nCandidates][1] = &g_characters[g_party_slot_to_char[party_slot]].wCn_base;
    attribs[nCandidates++] = 3;
  }
  if (g_characters[g_party_slot_to_char[party_slot]].wLk_base < 18) {
    pAttr[nCandidates][0] = &g_characters[g_party_slot_to_char[party_slot]].wLk;
    pAttr[nCandidates][1] = &g_characters[g_party_slot_to_char[party_slot]].wLk_base;
    attribs[nCandidates++] = 4;
  }
  if (nCandidates == 0) {
    return 0;
  }
                    /* long Random(void)   [XBIOS $11] */
  nCandidates = (Random() & 7) % nCandidates;
  *pAttr[nCandidates][0] += 1;
  *pAttr[nCandidates][1] += 1;
  msg_attribute_increase(attribs[nCandidates]);
}""",
    # The spell parameter is read once into a byte local before the test, and
    # both arms index g_partydef_amount with it.  move.b (A0),(-0x2,A6) ahead
    # of the cmpi is the whole of the two bytes this frame was short.
    "void spell_party_defence(void)": """void spell_party_defence(void)

{
  byte param;
  
  param = g_spell_param[(short)g_spell_index];
  if (g_caster_slot < 0x80) {
    g_eff_party_ac = g_partydef_amount[param] + g_eff_party_ac;
    refresh_all_cast_rows();
  }
  else {
    g_actor_effect[g_caster_slot & 0x7f] =
         g_actor_effect[g_caster_slot & 0x7f] - g_partydef_amount[param];
  }
  redraw_status_area2();
}""",
    # Three longs, and the second does double duty: it holds the dexterity
    # before the loop and the loop counter inside it, which is why -0x8 is
    # written twice with nothing between the two lives.  init is -0x4 and the
    # item is -0xc, both longs, both zero-extended from a word.
    #
    # The rest is spelling the program back:
    #   tst.w (A0) / beq  puts the non-human arm first
    #   ext.l on nAc      reads that field signed
    #   five sub.l/add.l into the slot are five compound assignments, not one
    #   cmpi.l #10 / ble then cmpi.l #-10 / bge is two clamps in a row, and
    #     neither writes when the value is already inside the range
    "void calc_initiative(short party_slot)": """void calc_initiative(short party_slot)

{
  long init;
  long n;
  long item;
  
  init = 10;
  if (0xf < (n = g_characters[g_party_slot_to_char[party_slot]].wDx)) {
    init -= n - 0xf;
  }
  if (party_slot == 0) {
    if (g_characters[g_party_slot_to_char[0]].race != RACE_HUMAN) {
      init -= g_monster_stats[g_characters[g_party_slot_to_char[0]].race] & 0x1f;
    }
    else {
      init = g_characters[g_party_slot_to_char[0]].nAc;
    }
  }
  else {
    if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_MONK) {
      init -= g_characters[g_party_slot_to_char[party_slot]].wLevel;
    }
    for (n = 0; n < 8; n++) {
      if (((item = g_characters[g_party_slot_to_char[party_slot]].pItems[n]) != 0) &&
         ((item & 0x8000) != 0)) {
        init -= g_level_bonus[item & 0xff] & 0xf;
      }
    }
  }
  init -= g_nArmor_bonus;
  init -= g_eff_party_ac;
  init -= g_eff_song_ac;
  init += g_eff_freeze;
  init -= g_slot_protection[party_slot];
  if (10 < init) {
    init = 10;
  }
  else if (init < -10) {
    init = -10;
  }
  g_characters[g_party_slot_to_char[party_slot]].nAc = init;
}""",
    # Declaration order is allocation order, and the program's is the other way
    # round in both pairs: D7 counts the rows and D6 the longs, A5 walks the
    # screen and A4 the data.  Then move.l (A4)+,(A5)+ is one instruction for
    # *pDst++ = *pSrc++, addq.w #1,D6 is n++ rather than n = n + 1, and
    # adda.w #0x20,A5 is pDst += 8.  The frame is 18 for 16 bytes of saved
    # register, so there is a spare local as well.
    "void draw_status_strip(void)": """void draw_status_strip(void)

{
  short row;
  short n;
  uint *pDst;
  uint *pSrc;
  short unused;
  
  pDst = (uint *)((long)g_screen_base + 0x5330);
  pSrc = g_pControlp_data;
  mouse_visibility(FALSE);
  for (row = 0; row < 58; row++) {
    for (n = 0; n < 0x20; n++) {
      *pDst++ = *pSrc++;
    }
    pDst += 8;
  }
  mouse_visibility(TRUE);
}""",
    # Four bytes of frame and one short used, so another local was declared
    # and never read.  The rest of this one is 2.1.7 inlining the Fclose trap
    # where the program calls its library, which is not ours to close.
    "void load_and_show_picture(char *filename)": """void load_and_show_picture(char *filename)

{
  short fhandle;
  short unused;
  
  fhandle = open_file_with_disk_prompt(filename,DISK_PROGRAM);
  load_compressed_image(fhandle);
  Fclose(fhandle);
}""",
    # Four bytes of frame and not one slot touched: two locals declared and
    # neither read.  facing is one of them here -- the program keeps it in D0,
    # which is the same register 2.1.7 spills, so the two pushes below the
    # frame stay different however this is written.
    "void refresh_dungeon_view(void)": """void refresh_dungeon_view(void)

{
  BT_FACING facing;
  short unused;
  
  if (!g_fSpinner) {
    if (g_facing == FACE_NORTH) {
      facing = FACE_NORTH;
    }
    else if (g_facing == FACE_SOUTH) {
      facing = FACE_SOUTH;
    }
    else if (g_facing == FACE_EAST) {
      facing = FACE_EAST;
    }
    else {
      if (g_facing != FACE_WEST) goto LAB_00026626;
      facing = FACE_WEST;
    }
    update_compass_panel(facing);
  }
LAB_00026626:
  build_view_cells();
  prepare_dungeon_view();
  if (g_cDetect_turns != '\\0') {
    detect_nearby_features(g_party_row,g_party_col);
  }
}""",
    # Four bytes of frame and only -0x2 ever touched: the original declared a
    # second local and read it nowhere.  That is the same habit the decompiler
    # preserved in check_xp_threshold and adventurers_guild_menu, where an
    # `unused` survived because it had a slot of its own; here it dropped one.
    # With it back this function is the program instruction for instruction.
    "BOOL16 prompt_yes_no(void)": """BOOL16 prompt_yes_no(void)

{
  BT_INPUT key;
  BOOL16 unused;
  
  print_string("\\nYes\\nNo");
  do {
    set_valid_choices(g_text_row - 1,g_text_row);
    key = wait_for_input();
    clear_valid_choices();
    if ((key == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key)) {
      clear_requester();
      return TRUE;
    }
  } while ((key != INPUT_N) && ((BT_INPUT)(g_text_row + INPUT_MENU_1) != key));
  clear_requester();
  return FALSE;
}""",
    # addq.l #1,(0x8,A6) increments the parameter where it lies, which is s++;
    # s = s + 1 loads, adds and stores.  Same for addq.b #1,G and g_text_col++.
    # The loop reads through the pointer it has just stepped -- movea.l s,A0 /
    # addq.l #1,s / move.b (A0) -- so the argument is *s++, and clr.w / move.b
    # is one cast to byte rather than the ext.w and two andi.w that (ushort)
    # (byte) of a signed char compiles to.
    #
    # Sixteen bytes of frame and four used.  Twelve are declared and never
    # read; what shape they had cannot be recovered from a frame that never
    # touches them, so they are one array rather than a guess at three names.
    "void draw_text_at_cursor(char *s)": """void draw_text_at_cursor(byte *s)

{
  char *saved;
  long unused[3];
  
  if (*s == '\\n') {
    s++;
    newline();
  }
  saved = g_cursor_element.pText;
  g_cursor_element.pText = s;
  draw_element_list(&g_cursor_element,g_text_x + g_text_col * 6,g_text_row << 3);
  g_cursor_element.pText = saved;
  while (*s != '\\0') {
    advance_text_x(*s++);
    g_text_col++;
  }
}""",
    # Five locals, not six, and every arm returns rather than parking an event
    # to return at the end -- clr.w D0 / bra straight to the unlk is the first
    # of them.  The three vq_mouse outputs come first, at -2, -4 and -6, which
    # is what the pea order says, and the two masks after them.
    #
    # The two masks are also the other way round from ours.  -0xa holds
    # wanted & buttons and -0x8 is wanted itself, narrowed by g_mouse_buttons
    # with an and.w straight into the slot; we had computed the first into a
    # variable called pressed and left the second as an expression in the if.
    "BT_MOUSE_EVENT poll_mouse_buttons(void)": """BT_MOUSE_EVENT poll_mouse_buttons(void)

{
  short mx;
  short my;
  short buttons;
  ushort wanted;
  ushort pressed;
  
  vq_mouse(g_nVdi_handle,&buttons,&mx,&my);
  if (g_mouse_buttons == buttons) {
    return MOUSE_NONE;
  }
  if (((buttons ^ g_mouse_buttons) & 1U) != 0) {
    wanted = 1;
  }
  else {
    wanted = 2;
  }
  pressed = buttons & wanted;
  wanted &= g_mouse_buttons;
  g_mouse_buttons = buttons;
  if (pressed != 0) {
    if (pressed & 1) {
      return MOUSE_LEFT_DOWN;
    }
    return MOUSE_RIGHT_DOWN;
  }
  if (wanted & 1) {
    return MOUSE_LEFT_UP;
  }
  return MOUSE_RIGHT_UP;
}""",
    # Each arm returns.  The program has moveq -1 / bra and clr.w D0 at the
    # exit with no slot between them, so there is no result to hold.
    "short mouse_in_area(void)": """short mouse_in_area(void)

{
  short buttons;
  short my;
  short mx;
  
  vq_mouse(g_nVdi_handle,&buttons,&mx,&my);
  if ((mx == g_nMouse_x) && (my == g_nMouse_y)) {
    return 0;
  }
  g_nMouse_x = mx;
  g_nMouse_y = my;
  return -1;
}""",
}


LATE_SEEN = set()

LATE = [
    ("""void print_item_entry(ushort item,short party_slot,short width)

{
  short c;
  
  if ((item & 0xff) != 0) {""",
     """void print_item_entry(ushort item,short party_slot,short width)

{
  if ((item & 0xff) != 0) {"""),
    ("""  if ((item & 0xff) != 0) {
    if ((item & 0x8000) == 0) {
                    /* Not equipped, so ask whether this class could equip it:
                       g_class_item_mask[cls] & g_item_class_mask[id], the same test equip_item uses
                       to decide whether to allow it at all. */
      if ((g_class_item_mask[g_characters[g_party_slot_to_char[party_slot]].cls] &
          g_item_class_mask[(short)(item & 0xff)]) == 0) {
                    /* '@' -- the class may never equip this.  The only warning the player gets, and
                       it is one character wide. */
        c = L'@';
      }
      else {
                    /* ' ' -- the class may use it but has not equipped it. */
        c = L' ';
      }
    }
    else {
                    /* '*' -- bit 15 is set. */
      c = L'*';
    }
                    /* Print the marker, then format_item_name, which handles the unidentified case.
                        */
    print_char(c);
    format_item_name(item,width);""",
     """  if ((item & 0xff) != 0) {
                    /* Not equipped, so ask whether this class could equip it:
                       g_class_item_mask[cls] & g_item_class_mask[id], the same test equip_item uses
                       to decide whether to allow it at all. */
                    /* '@' -- the class may never equip this.  The only warning the player gets, and
                       it is one character wide. */
                    /* ' ' -- the class may use it but has not equipped it. */
                    /* '*' -- bit 15 is set. */
                    /* Print the marker, then format_item_name, which handles the unidentified case.
                        */
    print_char((item & 0x8000) != 0 ? L'*' :
              (g_class_item_mask[g_characters[g_party_slot_to_char[party_slot]].cls] &
              g_item_class_mask[(short)(item & 0xff)]) != 0 ? L' ' : L'@');
    format_item_name(item,width);"""),
    # The 4-8 band, first wave.
    ("""  g_song_tune = (BT_TUNE)tune;
  g_fTune_oneshot = true;""",
     """  g_song_tune = tune;
  g_fTune_oneshot = true;"""),
    ("""  if (g_scroll_speed < 2) {
    g_scroll_delay = 3;
  }
  else if (g_scroll_speed < 4) {
    g_scroll_delay = 2;
  }
  else if (g_scroll_speed < 6) {""",
     """  if (g_scroll_speed <= 1) {
    g_scroll_delay = 3;
  }
  else if (g_scroll_speed <= 3) {
    g_scroll_delay = 2;
  }
  else if (g_scroll_speed <= 5) {"""),
    ("""  from = prompt_cancel();
  if (from != 0) {""",
     """  if ((from = prompt_cancel()) != 0) {"""),
    ("""    if ((0x30 < key) && (key < 0x37)) {
      move_party_member(from,key - 0x30);""",
     """    if ((0x31 <= key) && (key <= 0x36)) {
      move_party_member(from,key - 0x30);"""),

    ("""  g_dungeon_number = 4;
  g_city_col = 27;
  g_city_row = 24;
  g_picture_set = PICSET_SEWERS;""",
     """  g_dungeon_number = 4;
  g_picture_set = PICSET_SEWERS;
  g_city_row = 24;
  g_city_col = 27;"""),
    ("""  if (group < 4) {
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    print_string(g_apszEncounter_intros[rand & 3]);
    list_hostile_party_members();
  }
  else {
    print_string("\\nThere is dissention in your ranks...\\n\\n");
  }""",
     """  if (4 <= group) {
    print_string("\\nThere is dissention in your ranks...\\n\\n");
  }
  else {
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    print_string(g_apszEncounter_intros[rand & 3]);
    list_hostile_party_members();
  }"""),
    ("""  print_item_entry((short)*(char *)(a2 + a1),a3,9);""",
     """  print_item_entry((short)*((char *)a1 + a2),a3,9);"""),
    ("""  num = get_item_price((short)*(char *)(a2 + a1));""",
     """  num = get_item_price((short)*((char *)a1 + a2));"""),
    ("""  byte t;
  short at;
  
  for (at = 0; at < n; at = at + 1) {
    t = *a;
    *a = *b;
    *b = t;
    b = b + 1;
    a = a + 1;
  }""",
     """  short at;
  char t;
  
  for (at = 0; at < n; at = at + 1) {
    t = *a;
    *a++ = *b;
    *b++ = t;
  }"""),
    ("""  if (((buttons ^ g_mouse_buttons) & 1U) != 0) {""",
     """  if (((g_mouse_buttons ^ buttons) & 1U) != 0) {"""),
    ("  g_nFont_height_m1 = g_pCur_font->wForm_height + -1;",
     "  g_nFont_height_m1 = (short)g_pCur_font->wForm_height - 1;"),
    ("""  item_index = prompt_which_item(party_slot);
  if ((item_index == -1) ||
     (item_id = g_characters[g_party_slot_to_char[party_slot]].pItems
              [item_index], item_id == ITEMID_NONE)) {
                    /* -1, for a cancelled prompt or an empty slot.  Shown as ~ITEMID_NONE in the
                       decompiler, which is a rendering of moveq #$FF sign-extended, not a value
                       from the enum. */
    item_id = ~ITEMID_NONE;
  }
  else {
                    /* get_item_price returns the price and the very next instruction is asr.l #1,
                       so Garth pays exactly half, rounded down.  There is no confirmation step: the
                       item is gone the moment it is chosen. */
    price = get_item_price(item_id);
    add_gold(party_slot,price >> 1);
    unequip_item(item_index,party_slot);
    g_characters[g_party_slot_to_char[party_slot]].pItems[item_index] = 0;
    compact_inventory(party_slot);
    redraw_status_area();
                    /* Returns the id with the flags masked off.  garth_cmd_sell uses it to raise
                       g_saved_items for that id, which is how a sold item joins the shop's stock.
                        */
    item_id = item_id & 0xff;
  }
  return item_id;
}""",
     """  item_index = prompt_which_item(party_slot);
  if ((item_index == -1) ||
     ((item_id = g_characters[g_party_slot_to_char[party_slot]].pItems
               [item_index]) == ITEMID_NONE)) goto sell_none;                  /* get_item_price returns the price and the very next instruction is asr.l #1,
                     so Garth pays exactly half, rounded down.  There is no confirmation step: the
                     item is gone the moment it is chosen. */
  price = get_item_price(item_id);
  add_gold(party_slot,price >> 1);
  unequip_item(item_index,party_slot);
  g_characters[g_party_slot_to_char[party_slot]].pItems[item_index] = 0;
  compact_inventory(party_slot);
  redraw_status_area();
                  /* Returns the id with the flags masked off.  garth_cmd_sell uses it to raise
                     g_saved_items for that id, which is how a sold item joins the shop's stock.
                      */
  return item_id & 0xff;

                  /* -1, for a cancelled prompt or an empty slot.  Shown as ~ITEMID_NONE in the
                     decompiler, which is a rendering of moveq #$FF sign-extended, not a value
                     from the enum. */
sell_none:
  return ~ITEMID_NONE;
}"""),
    # The second pass over the near-exact band.
    ("""  if (10 < g_text_row++) {""",
     """  if (11 <= g_text_row++) {"""),
    ("""  for (i = 0; i < n; i = i + 1) {
    *dst = *src;
    src = src + 1;
    dst = dst + 1;
  }""",
     """  for (i = 0; i < n; i = i + 1) {
    *dst++ = *src++;
  }"""),
    ("""  do {
    if (6 < g_current_actor) {
      return FALSE;
    }""",
     """  do {
    if (7 <= g_current_actor) break;"""),
    ("""    g_current_actor = g_current_actor + 1;
  } while( true );
}""",
     """    g_current_actor = g_current_actor + 1;
  } while( true );
  return FALSE;
}"""),
    ("""  if (g_characters[g_party_slot_to_char[party_slot]].pItems[7] != 0) {
    return 0;
  }
  g_characters[g_party_slot_to_char[party_slot]].pItems[7] = item;
  unequip_item(7,party_slot);
  compact_inventory(party_slot);
  return 1;""",
     """  if (g_characters[g_party_slot_to_char[party_slot]].pItems[7] == 0) {
    g_characters[g_party_slot_to_char[party_slot]].pItems[7] = item;
    unequip_item(7,party_slot);
    compact_inventory(party_slot);
    return 1;
  }
  return 0;"""),
    ("""  if (c == 10) {
    newline();
  }
  else {
    *g_cursor_element.pText = (char)c;
    g_cursor_element.pText[1] = '\\0';""",
     """  if (c != 10) {
    *g_cursor_element.pText = c;
    g_cursor_element.pText[1] = '\\0';"""),
    ("""    advance_text_x(c);
  }
}""",
     """    advance_text_x(c);
  }
  else {
    newline();
  }
}"""),
    ("""  BT_BPIC pic;
  
  pic = g_city_bg_pic[cell >> 3];
  if (pic != BPIC_WARRIOR) {
    load_bpics((short)(char)pic);
    apply_time_of_day_color();
  }
  return (ushort)(pic != BPIC_WARRIOR);""",
     """  char pic;
  
  if ((pic = g_city_bg_pic[cell >> 3]) == BPIC_WARRIOR) {
    return FALSE;
  }
  load_bpics(pic);
  apply_time_of_day_color();
  return TRUE;"""),
    ("""  BT_FACING facing;
  
  if (g_city_facing == 0) {
    facing = FACE_NORTH;
  }
  else if (g_city_facing == 2) {
    facing = FACE_SOUTH;
  }
  else if (g_city_facing == 1) {
    facing = FACE_EAST;
  }
  else {
    if (g_city_facing != 3) goto LAB_00025394;
    facing = FACE_WEST;
  }
  update_compass_panel(facing);
LAB_00025394:""",
     """  if (g_city_facing == 0) {
    update_compass_panel(FACE_NORTH);
  }
  else if (g_city_facing == 2) {
    update_compass_panel(FACE_SOUTH);
  }
  else if (g_city_facing == 1) {
    update_compass_panel(FACE_EAST);
  }
  else if (g_city_facing == 3) {
    update_compass_panel(FACE_WEST);
  }"""),
    ("""  g_song_tune = (BT_TUNE)tune;
  g_song_arg = (byte)bard_slot;
  g_song_active = true;
  g_fTune_oneshot = false;
  g_song_tune_copy = g_song_tune;
  play_song_tune(tune,bard_slot);""",
     """  g_song_tune_copy = g_song_tune = tune;
  g_song_arg = bard_slot;
  g_song_active = true;
  g_fTune_oneshot = false;
  play_song_tune(tune,bard_slot);"""),
    ("""    g_eff_song_ac = 0;
    refresh_all_cast_rows();
  }
}""",
     """    g_eff_song_ac = 0;
    refresh_all_cast_rows();
  }
  return 0;
}"""),
    ("""      ok = choose_dir_entry(entry.pName);
      if (ok == 0) break;""",
     """      if (choose_dir_entry(entry.pName) == 0) break;"""),
    ("""  BT_BPIC2 pic;
  
  if (g_monster_group_count[0] == 0) {""",
     """  short pic;
  
  if (g_monster_group_count[0] == 0) {"""),
    ("""    pic = (BT_BPIC2)g_portrait_by_type[g_monster_group_type[0]];""",
     """    pic = g_portrait_by_type[g_monster_group_type[0]];"""),
    ("""      load_bpics_wrapper(pic);""",
     """      load_bpics_wrapper(pic & 0xff);"""),
    ("""  for (index = index - 1; (ushort)index < (ushort)(g_dir_count - 1); index = index + 1) {
    for (at = 0; at < 0x11; at = at + 1) {
      g_dir_entries[index].pName[at] = g_dir_entries[index + 1].pName[at];
    }
  }""",
     """  for (index--; (ushort)index < (ushort)(g_dir_count - 1); index = index + 1) {
    for (at = 0; at < 0x11; at = at + 1) {
      ((char (*)[17])g_dir_entries)[index][at] = ((char (*)[17])g_dir_entries)[index + 1][at];
    }
  }"""),
    ("""  g_nMax_drive = _nflops + -1;""",
     """  g_nMax_drive = (short)(_nflops - 1);"""),
    ("""  for (group = 3; 0 < group; group = group + -1) {
    if (g_monster_group_count[group] != 0) {
      hd = g_monster_hd[g_monster_group_type[group]] & 0x1f;
      hdPrev = g_monster_hd[g_monster_group_type[(short)(group + -1)]] & 0x1f;
      if ((hdPrev <= hd) &&
         ((hdPrev != hd ||
          (g_monster_group_count[(short)(group + -1)] <= g_monster_group_count[group])))) {
        memswap(g_monster_hp + group * 100,g_monster_hp + (short)(group + -1) * 100,99);""",
     """  group = 3;
  while (0 < group) {
    if (g_monster_group_count[group] == 0) goto next_group;
    hd = g_monster_hd[g_monster_group_type[group]] & 0x1f;
    hdPrev = g_monster_hd[g_monster_group_type[(short)(group + -1)]] & 0x1f;
    if (hdPrev <= hd) goto keep_group;
next_group:
    group--;
    continue;
keep_group:
    if ((hdPrev != hd ||
        (g_monster_group_count[(short)(group + -1)] <= g_monster_group_count[group]))) {
      memswap(((byte (*)[100])g_monster_hp)[group],((byte (*)[100])g_monster_hp)[(short)(group + -1)],99);"""),
    ("""        print_string("\\n\\n");
      }
    }
  }
}""",
     """      print_string("\\n\\n");
    }
    goto next_group;
  }
}"""),
    # gem_init walks work_in with a post-increment in the subscript: the old
    # value indexes, the addq lands before the store's address is formed.
    ("""  while (i < 10) {
    g_anVdi_work_in[i] = 1;
    i = i + 1;
  }""",
     """  while (i < 10) {
    g_anVdi_work_in[i++] = 1;
  }"""),
    # The buffer end is start plus read size -- load, add, store.  The
    # decompiler folded the sum into the member that happens to sit there.
    ("""  g_res.pBuf_end = &g_res.bBit_mask;
  g_res.nFhandle = fhandle;""",
     """  g_res.pBuf_end = g_res.pBuf_start + g_res.nRead_size;
  g_res.nFhandle = fhandle;"""),
    ("""    g_res.pBuf_end = &g_res.bBit_mask;
    g_res.nFhandle = open_file_with_disk_prompt""",
     """    g_res.pBuf_end = g_res.pBuf_start + g_res.nRead_size;
    g_res.nFhandle = open_file_with_disk_prompt"""),
    # refresh_dungeon_view calls the compass once per arm; the compiler
    # cross-jumps the identical push-and-call tails back together.  The
    # decompiler had hoisted the argument into a local the frame has room
    # for but the code never uses.
    ("""    if (g_facing == FACE_NORTH) {
      facing = FACE_NORTH;
    }
    else if (g_facing == FACE_SOUTH) {
      facing = FACE_SOUTH;
    }
    else if (g_facing == FACE_EAST) {
      facing = FACE_EAST;
    }
    else {
      if (g_facing != FACE_WEST) goto LAB_00026626;
      facing = FACE_WEST;
    }
    update_compass_panel(facing);
  }
LAB_00026626:""",
     """    if (g_facing == FACE_NORTH) {
      update_compass_panel(FACE_NORTH);
    }
    else if (g_facing == FACE_SOUTH) {
      update_compass_panel(FACE_SOUTH);
    }
    else if (g_facing == FACE_EAST) {
      update_compass_panel(FACE_EAST);
    }
    else if (g_facing == FACE_WEST) {
      update_compass_panel(FACE_WEST);
    }
  }"""),
    # The 2-3-missing band: each entry is one or two instructions from the
    # program, and each names its own spelling.
    #
    # The program adds the parameter into the member, not the member into the
    # parameter -- the left operand is loaded first.
    ("    blit_glyph(list->nX + dx,list->nY + dy + -1,list->pText,list->nSpacing);",
     "    blit_glyph(list->nX + dx,dy + list->nY + -1,list->pText,list->nSpacing);"),
    # The loop guard compares against 1 with blt, not against 0 with ble:
    # the source said 1 <= slot.
    ("""  while ((0 < i && ((g_characters[g_party_slot_to_char[i]].status &""",
     """  while ((1 <= i && ((g_characters[g_party_slot_to_char[i]].status &"""),
    ("""  while ((0 < member &&""",
     """  while ((1 <= member &&"""),
    # The local is loaded first, the global compared against it.

    # The copy lives in the loop condition; the decompiler lost the store.
    ("""  while (*src != '\\0') {
    *dst = *src;
    dst = dst + 1;
    src = src + 1;
  }""",
     """  while (*src != '\\0') {
    *dst++ = *src++;
  }"""),
    # The test post-increments the pointer itself: tst.b (a5)+.
    ("""  n = 0;
  while (*s != '\\0') {
    n = n + 1;
    s = s + 1;
  }
  return n;""",
     """  n = 0;
  while (*s++ != '\\0') {
    n++;
  }
  return n;"""),
    # The pointer steps between the two stores: addq.l on the slot, then (a1).
    ("""  pRow[0x22] = *pName;
  pRow[0x23] = pName[1];""",
     """  pRow[0x22] = *pName++;
  pRow[0x23] = *pName;"""),
    # The panel index widens unsigned: swap/clr/swap, not ext.l.
    ("  *g_apPanel_turns[panel] = '\\0';",
     "  *g_apPanel_turns[(ushort)panel] = '\\0';"),
    # Both bit twiddles are read-modify-writes on the one lvalue:
    # andi.w/ori.w straight into memory.
    ("""  g_characters[g_party_slot_to_char[party_slot]].pItems[item_index] =
       g_characters[g_party_slot_to_char[party_slot]].pItems[item_index] &
       0x7fff;""",
     """  g_characters[g_party_slot_to_char[party_slot]].pItems[item_index] &= 0x7fff;"""),
    ("""    g_characters[g_party_slot_to_char[party_slot]].pItems[item_index] =
         g_characters[g_party_slot_to_char[party_slot]].pItems[item_index] |
         0x8000;""",
     """    g_characters[g_party_slot_to_char[party_slot]].pItems[item_index] |= 0x8000;"""),
    # The slot number widens before the add, so the increment is addq.l.
    ("  print_number(item_index + 1,1);",
     "  print_number((long)item_index + 1,1);"),
    # group * 100 is a word multiply -- muls.w #100 -- not a library lmul.
    ("""  g_monster_hp[(long)group * 100] = (byte)hp;
  g_monster_init[(long)group * 100] = 0;""",
     """  ((byte (*)[100])g_monster_hp)[group][0] = hp;
  ((byte (*)[100])g_monster_init)[group][0] = 0;"""),
    # spell_heal_restore's actor store, same cast.
    ("""      g_current_actor = (byte)slot;""",
     """      g_current_actor = slot;"""),
    # The near-exact tier: each of these is one or two instructions from the
    # program, and each difference names its own correction.
    #
    # An assignment tested through the variable re-tests what the store's
    # flags already say; tested in the condition, the tst goes.
    ("""  g_pInput_text = input_string();
  if (g_pInput_text == (char *)0x0) {""",
     """  if ((g_pInput_text = input_string()) == (char *)0x0) {"""),
    ("""    value = value / 10;
    if (value == 0) break;""",
     """    if ((value = value / 10) == 0) break;"""),
    ("""  chosen = choose_dir_entry(rec);
  if (chosen != 0) {""",
     """  if ((chosen = choose_dir_entry(rec)) != 0) {"""),
    # A (byte) cast on a word local reads the low byte and masks; the plain
    # assignment is move.w then move.b, which is what the program has.
    ("""  g_random_target = (byte)slot;
  return slot;""",
     """  g_random_target = slot;
  return slot;"""),
    # and the double conversion in the price lookup: (short)(char) is an ext
    # after a clr, where (char) alone is the program's one ext.w.
    ("  return unpack_number((short)(char)g_item_price_packed[(short)(item_id & 0xff)]);",
     "  return unpack_number(g_item_price_packed[item_id & 0xff]);"),
    ("""void print_item_list(short party_slot)

{
  ushort i;""",
     """void print_item_list(short party_slot)

{
  short i;"""),
    # get_wall_type reads the wall block through the base like the rest, and
    # shifts by the parameter raw -- the & 0x3f is the decompiler describing
    # the hardware's own masking.
    ("""  wall = g_maze_data->wall[row][col] >> (shift & 0x3f) &
            WALL_SECRET;""",
     """  wall = ((byte *)g_maze_data)[row * 0x16 + col] >> shift & WALL_SECRET;"""),
    # flagged tests its assignment and returns each arm's own value.
    ("""  wall = get_wall_type(row,col,shift);
  if (wall == WALL_NONE) {
    wall = WALL_NONE;
  }
  else {
    wall = wall | 0x80;
  }
  return wall;""",
     """  if ((wall = get_wall_type(row,col,shift)) != WALL_NONE) {
    return wall |= 0x80;
  }
  return WALL_NONE;"""),
    # The five maze accessors index the raw base too -- muls.w #0x16, add
    # the column, the block offset folded into the index, movea.w and one
    # adda.l of the stored pointer.  Field syntax puts the offset in the
    # displacement instead and costs the shape.
    ("  return (BT_MAZE_CELL)g_maze_data->cell[row][col];",
     "  return (BT_MAZE_CELL)((byte *)g_maze_data)[row * 0x16 + col + 0x200];"),
    ("  g_maze_data->wall[row][col] = value;",
     "  ((byte *)g_maze_data)[row * 0x16 + col] = value;"),
    ("  g_maze_data->cell[row][col] = value;",
     "  ((byte *)g_maze_data)[row * 0x16 + col + 0x200] = value;"),
    ("  g_maze_data->cell[row][col] &= value;",
     "  ((byte *)g_maze_data)[row * 0x16 + col + 0x200] &= value;"),
    ("  g_maze_data->cell[g_party_row][g_party_col] &= mask;",
     "  ((byte *)g_maze_data)[g_party_row * 0x16 + g_party_col + 0x200] &= mask;"),
    # dungeon_move reaches the level block through the maze base, not the
    # field: addi.w #0x410 into the index, zero-extended unsigned -- the
    # swap/clr/swap -- and the raw pointer added last.  The same spelling
    # Ghidra itself used two lines down for the +0x430 pair.
    ("""      a1 = (ushort)g_maze_data->level[(ushort)(res + 0x10)];""",
     """      a1 = (ushort)*((byte *)g_maze_data + (uint)(ushort)(res + 0x410));"""),
    ("""      g_party_row = (ushort)g_maze_data->level[(ushort)(res + 0x10)];
      g_party_col = (ushort)g_maze_data->level[(ushort)(res + 0x11)];""",
     """      g_party_row = (ushort)*((byte *)g_maze_data + (uint)(ushort)(res + 0x410));
      g_party_col = (ushort)*((byte *)g_maze_data + (uint)(ushort)(res + 0x411));"""),
    # step_icon_anim: one data register and three address registers, and the
    # busiest names -- the frame counter, the position pointer, the screen
    # cursor -- were not the ones declared first.
    ("""  short due;
  byte *pDst;
  void *pScreen;
  short i;
  short *pFrame;
  void **pSlot;
  short *pStep;""",
     """  short i;
  short *pStep;
  byte *pDst;
  short *pFrame;
  short due;
  void *pScreen;
  void **pSlot;"""),
    # reset_dungeon_view: seven registers and one slot.  The three address
    # registers hold the three busiest pointers -- the source, the row and
    # the even-line cursor -- and the decompiler's declaration order gave
    # them to pEven, pTmp and pRow instead.
    ("""  byte *pEven;
  byte *pTmp;
  byte *pRow;
  byte *pSrc7;
  byte *pSrc;
  byte *pClip;
  byte *pOdd;""",
     """  byte *pSrc;
  byte *pRow;
  byte *pEven;
  byte *pOdd;
  byte *pTmp;
  byte *pSrc7;
  byte *pClip;"""),
    # move_status_to_back: three registers carry the slot walk; who is the
    # swap temp and takes the frame's only word.
    ("""  byte who;
  uint prev;
  uint next;
  uint slot;""",
     """  uint slot;
  uint next;
  uint prev;
  byte who;"""),
    # choose_spell_class opens clr.w on both counters and then treats class 0
    # exactly like the other three -- read the level, test, set the bit, count.
    # The decompilation had specialised the first class into the counters'
    # initialisers through a bool the program has no slot for.
    ("""  fSorcerer = nSorcerer != '\\0';
  if (fSorcerer) {
    g_magic_class = 0;
    nLevel = nSorcerer;
  }
  nCount = fSorcerer;
  nMask = fSorcerer;""",
     """  nCount = 0;
  nMask = 0;
  if (nSorcerer != '\\0') {
    nMask = nMask | 1;
    g_magic_class = 0;
    nCount = nCount + 1;
    nLevel = nSorcerer;
  }"""),
    # speed_slider_dialog: the program's constants are 0x31 and 0x36, 0 and 5 --
    # the ranges the source tested with >= and <=, not the pair either side of
    # them that Ghidra prints.  And the arrow step divides a word by a word,
    # ext.l / divs.w, where the (long) cast sends it to the helper.
    ("    if ((0x30 < (short)key) && ((short)key < 0x37)) {",
     "    if ((0x31 <= (short)key) && ((short)key <= 0x36)) {"),
    ("""      if ((-1 < col) &&
         ((col < 6 &&""",
     """      if ((0 <= col) &&
         ((col <= 5 &&"""),
    ("        g_scroll_speed = 9 - (char)((long)g_wind_msg_arg / 0x6f);",
     "        g_scroll_speed = 9 - (char)(g_wind_msg_arg / 0x6f);"),
    ("""                      "CPBAD?NUT***LO"[(long)col + (short)row * 6],""",
     """                      "CPBAD?NUT***LO"[(short)row * 6 + (long)col],"""),
    # speed_slider_dialog frames 24 bytes: the pattern long at -0x4, then
    # twelve nothing writes, then key, row, col and the window handle, which is
    # declared last of all.  The twelve are unrecoverable -- no instruction
    # names them -- so they are declared as the room they take up.
    ("""  long pattern;
  short handle;
  short col;
  ushort row;
  BT_INPUT key;
""", """  long pattern;
  byte unused [12];
  BT_INPUT key;
  ushort row;
  short col;
  short handle;
"""),
    # restore_level_xp: subi.b #0xb,(-0x2,A6) is the first instruction of the
    # else branch, so the level is decremented in place and the byte local
    # carries the result.  The multiply then widens it with clr.l / move.b,
    # which is unsigned.  Ghidra folded the statement back into the expression
    # and needed (uint)(byte) to say what the slot already was.
    ("""    check_xp_threshold(g_class_row
                               [(ushort)(g_characters
                                         [g_party_slot_to_char[party_slot]].cls * 0xd
                                        + 0xc) + 10],""",
     """    bVar2 = bVar2 - 0xb;
    check_xp_threshold(g_class_row
                               [(ushort)(g_characters
                                         [g_party_slot_to_char[party_slot]].cls * 0xd
                                        + 0xc) + 10],"""),
    ("""    g_number_acc = ((ulong)((uint)(byte)(bVar2 - 0xb))) * ((ulong)(g_number_acc));""",
     """    g_number_acc = ((ulong)bVar2) * ((ulong)(g_number_acc));"""),
]


def city_view_rows(text):
    """g_city_view is five rows of three bytes: left, centre, right."""
    if "g_city_view" not in text:
        return text
    for member, col in (("bLeft", 0), ("bCentre", 1), ("bRight", 2)):
        text = re.sub(r"g_city_view\[((?:[^\[\]]|\[[^\]]*\])*?)\]\.%s" % member,
                      r"g_city_view[\1][%d]" % col, text)
    return text


FINAL_SEEN = set()

FINAL = [
    # review_board: eight slots and one saved register. The message
    # pointer, the hit-die byte and the random roll were never locals --
    # every arm prints where it chooses its line, and each level roll
    # masks Random where it is produced. The input key is signed, which
    # is what turns its menu subtractions into subq and subi.
    ('{\n  /* The frame slots this routine keeps a value in across branches:\n     a message half a dozen arms of the switch pick before jumping to\n     the one line that prints it. */\n  char *pcMsg;\n\n  /* nClasses, conBonus, at and ch are the original\'s scratch\n     slots, each reused for more than one thing along the way: the\n     magic class and then the number of classes offered, an attribute\n     bonus, an index into classKeys, and a roll mask. */\n  byte ch;\n  long roll;\n  short spellcaster;\n  ushort *pLevel;\n  byte classKeys [4];\n  uint xp;\n  short conBonus;\n  ushort nClasses;\n  ushort menu_row;\n  ushort cost;\n  ushort classMask;\n  short slot;\n  BT_INPUT key;\n  \nLAB_00023a44:\n  if (g_fNight != false) goto LAB_00023a66;\n  load_bpics(0x38);\n  draw_picture_by_name("Review board");\nLAB_00023a64:\nLAB_00023a66:\n  clear_requester();\n  if (g_fNight != false) {\n    print_string("The review Board is closed for the evening. The guild ");\n    print_string("leaders will meet with you in the morning.\\n\\n");\n    prompt_exit();\nreview_cmd_exit:\n                    /* case \'E\', INPUT_MENU_12   -- review_cmd_exit\n                       \'E\' or menu line 12, the (EXIT) line -- leave, returning 0.  The same code is\n                       the tail of the closed-for-the-evening path. */\n    return 0;\n  }\n  print_string("Wouldst thou like to be reviewed for:\\n\\nAdvancement\\n");\n  print_string("Spell Acquiring\\nClass Change");\n  menu_row = g_text_row;\n  g_text_row = 10;\n  print_string("~\\n     (EXIT)   ");\n  do {\n    while( true ) {\n      set_valid_choices(menu_row - 2,menu_row);\n      set_valid_choices(0xb,0xb);\n      g_fMember_prompt = TRUE;\n      key = wait_for_input();\n      g_fMember_prompt = FALSE;\n      clear_valid_choices();\n      if (((short)key < 0x31) || (0x36 < (short)key)) break;\n      if ((g_characters[g_party_slot_to_char[(short)(key - 0x30)]].status &\n          ST_EMPTY) == 0) {\n        view_character(key - 0x30);\n        goto LAB_00023a44;\n      }\n    }\n    if (((short)(menu_row + 0x10c) <= (short)key) && ((short)key <= (short)(menu_row + 0x10e))\n       ) {\n      key = (key - (menu_row - 2)) - INPUT_ENCOUNTER_ALT;\n    }\n    switch (key) {\n  case \'E\':\n  case INPUT_MENU_12:\n      goto review_cmd_exit;\n  case 2:\n  case INPUT_S:\n                    /* case 0x2, \'S\'   -- review_cmd_learn_spells\n                       menu line 2 or \'S\' -- Spell Acquiring.  "Who seeks knowledge of the mystic\n                       arts?"  Quotes the next spell level\'s price from g_spell_level_cost and takes\n                       the gold if the player agrees. */\n  clear_requester();\n  print_string("Who seeks knowledge of the mystic arts?\\n\\n");\n  slot = prompt_cancel();\n  if (slot == 0) goto LAB_00023a66;\n  clear_requester();\n  nClasses = msg_not_a_spellcaster(slot,1);\n  if (nClasses == 0xffff) goto LAB_00023a66;\n  if ((short)nClasses < 7) {\n    if ((ushort)(g_characters[g_party_slot_to_char[slot]].wLevel + 1) >> 1 <=\n        nClasses) {\n      pcMsg = "\\n\\nThou cannot acquire new spells yet.";\n      goto LAB_00023c0e;\n    }\n    print_class_name(g_characters[g_party_slot_to_char[slot]].cls);\n    print_string(" spell level ");\n    print_number((short)nClasses + 1,0);\n    print_string(" will cost thee ");\n    cost = g_spell_level_cost[(short)(nClasses + 1)];\n    print_number((long)g_spell_level_cost[(short)(nClasses + 1)],0);\n    print_string(" in gold. ");\n    if (g_characters[g_party_slot_to_char[slot]].dwGold < (uint)cost) {\n      pcMsg = "\\n\\nThe spell Sages refuse to teach you until you can pay!";\n      goto LAB_00023c0e;\n    }\n    print_string("Will you pay?\\n\\nYes\\nNo");\n    while( true ) {\n      set_valid_choices(g_text_row - 1,g_text_row);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key)) break;\n      if ((key == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key)) {\n        clear_requester();\n        g_characters[g_party_slot_to_char[slot]].dwGold =\n             g_characters[g_party_slot_to_char[slot]].dwGold - (uint)cost;\n        learn_next_spell_level(slot);\n        pcMsg = "\\n\\nThe Spell Sages have taught you the lore.\\n";\n        goto LAB_00023c0e;\n      }\n    }\n    goto LAB_00023a66;\n  }\n  pcMsg = "\\n\\nThou art at highest level of spell ability!";\nLAB_00023c0e:\n  print_line_delay(pcMsg);\n  goto LAB_00023a64;\n  case 3:\n  case \'C\':\n                    /* case 0x3, \'C\'   -- review_cmd_change_class\n                       menu line 3 or \'C\' -- Class Change.  "Which mage seeks to change his class?"\n                        */\n      clear_requester();\n      print_string("Which mage seeks to change his class?");\n      slot = prompt_cancel();\n      if (slot == 0) goto LAB_00023a66;\n      nClasses = msg_not_a_spellcaster(slot,1);\n      if (nClasses == 0xffff) goto LAB_00023a66;\n      if ((short)nClasses < 3) {\n        pcMsg =\n             "\\nThou must know at least 3 spell levels in your present art first.";\n        goto LAB_00023c0e;\n      }\n      clear_requester();\n      pick_party_member(slot);\n      print_char(10);\n      nClasses = 0;\n      classMask = 0;\n      menu_row = g_text_row + 1;\n      if (g_characters[g_party_slot_to_char[slot]].pSpell_level[1] == 0) {\n        nClasses = 1;\n        classKeys[0] = \'C\';\n        classMask = 1;\n        print_string("\\nConjurer");\n      }\n      conBonus = nClasses;\n      if (g_characters[g_party_slot_to_char[slot]].pSpell_level[2] == 0) {\n        nClasses++;\n        classKeys[(short)conBonus] = \'M\';\n        classMask = classMask | 2;\n        print_string("\\nMagician");\n      }\n      conBonus = nClasses;\n      if (g_characters[g_party_slot_to_char[slot]].pSpell_level[0] == 0) {\n        nClasses++;\n        classKeys[(short)conBonus] = \'S\';\n        classMask = classMask | 4;\n        print_string("\\nSorcerer");\n      }\n      conBonus = nClasses;\n      if ((g_characters[g_party_slot_to_char[slot]].pSpell_level[3] == 0) &&\n         ((short)nClasses < 2)) {\n        nClasses++;\n        classKeys[(short)conBonus] = \'W\';\n        classMask = classMask | 8;\n        print_string("\\nWizard");\n      }\n      if (nClasses != 0) goto LAB_00023f5c;\n      pcMsg = "\\n\\nThou cannot change to an old class!\\n";\n      goto LAB_00023c0e;\nLAB_00023f5c:\n\n  set_valid_choices(menu_row,menu_row + nClasses + -1);\n  g_text_row = 10;\n  print_string("~\\n     (EXIT)   ");\n  set_valid_choices(0xb,0xb);\n  key = wait_for_input();\n  clear_valid_choices();\n  if ((key == 0x45) || (key == INPUT_MENU_12)) goto LAB_00023a66;\n  if (((short)(menu_row + 0x10e) <= (short)key) &&\n     ((short)key <= (short)(nClasses + menu_row + 0x10d))) {\n    key = (ushort)classKeys[(short)((key - INPUT_MENU_1) - menu_row)];\n  }\n  nClasses = 0;\n  if ((key == \'C\') && ((classMask & 1) != 0)) {\n    g_characters[g_party_slot_to_char[slot]].cls = CLASS_CONJURER;\n    pLevel = g_characters[g_party_slot_to_char[slot]].pSpell_level + 1;\n    goto LAB_00024046;\n  }\n  if ((key == \'M\') && ((classMask & 2) != 0)) {\n    g_characters[g_party_slot_to_char[slot]].cls = CLASS_MAGICIAN;\n    pLevel = g_characters[g_party_slot_to_char[slot]].pSpell_level + 2;\n    goto LAB_00024046;\n  }\n  if ((key == \'S\') && ((classMask & 4) != 0)) {\n    g_characters[g_party_slot_to_char[slot]].cls = CLASS_SORCERER;\n    pLevel = g_characters[g_party_slot_to_char[slot]].pSpell_level;\n    goto LAB_00024046;\n  }\n  if ((key == \'W\') && ((classMask & 8) != 0)) {\n    g_characters[g_party_slot_to_char[slot]].cls = CLASS_WIZARD;\n    pLevel = g_characters[g_party_slot_to_char[slot]].pSpell_level + 3;\nLAB_00024046:\n    *pLevel = 1;\n    g_characters[g_party_slot_to_char[slot]].wLevel = 1;\n    g_characters[g_party_slot_to_char[slot]].wLevel_base = 1;\n    g_characters[g_party_slot_to_char[slot]].dwExperience = 0;\n    update_cast_class_label(slot);\n    redraw_status_area();\n    clear_requester();\n    g_text_row = 5;\n    print_string("\\n        Done!");\n    goto LAB_00023a64;\n  }\n  goto LAB_00023f5c;\n  case 1:\n  case \'A\':\n                    /* case 0x1, \'A\'   -- review_cmd_advance\n                       menu line 1 or \'A\' -- Advancement.  "The Guild leaders prepare to weigh thy\n                       merits."  Picks a member, then restore_level_xp. */\n      clear_requester();\n      print_string("The Guild leaders prepare to weigh thy merits.\\n\\nWho shall be reviewed?");\n      slot = prompt_cancel();\n      if (slot == 0) goto LAB_00023a66;\n      clear_requester();\n      print_string("The guild leaders deem that ");\n      pick_party_member(slot);\n      restore_level_xp(slot);\n      xp = g_characters[g_party_slot_to_char[slot]].dwExperience;\n      if (g_characters[g_party_slot_to_char[slot]].dwExperience < g_number_acc) {\n        print_string(" still needth ");\n        print_number(g_number_acc - xp,0);\n        pcMsg = " experience points prior to advancement...\\n";\n        goto LAB_00023c0e;\n      }\n      print_string(" hath earned a level of advancement...");\n      ch = g_party_slot_to_char[slot];\n      pLevel = &g_characters[g_party_slot_to_char[slot]].wLevel;\n      *pLevel = *pLevel + 1;\n      g_characters[(short)ch].wLevel_base = *pLevel;\n      ch = g_class_hp_die[g_class_row[0]];\n                    /* long Random(void)   [XBIOS $11] */\n      roll = Random();\n      conBonus = g_characters[g_party_slot_to_char[slot]].wCn - 0xe;\n      if (conBonus < 0) {\n        conBonus = 0;\n      }\n      nClasses = conBonus + 1 + ((short)(char)ch & (ushort)roll);\n      g_characters[g_party_slot_to_char[slot]].nHp_max =\n           nClasses + g_characters[g_party_slot_to_char[slot]].nHp_max;\n      g_characters[g_party_slot_to_char[slot]].nHp =\n           nClasses + g_characters[g_party_slot_to_char[slot]].nHp;\n      spellcaster = msg_not_a_spellcaster(slot,0);\n      if (spellcaster == -1) {\n        if (g_characters[g_party_slot_to_char[slot]].cls == CLASS_ROGUE) {\n                    /* long Random(void)   [XBIOS $11] */\n          roll = Random();\n          conBonus = g_characters[g_party_slot_to_char[slot]].wDx - 0xe;\n          if (conBonus < 0) {\n            conBonus = 0;\n          }\n          nClasses = conBonus + 1 + ((ushort)roll & 7);\n          g_characters[g_party_slot_to_char[slot]].wUnused_48 =\n               nClasses + g_characters[g_party_slot_to_char[slot]].wUnused_48;\n          if (0xff < g_characters[g_party_slot_to_char[slot]].wUnused_48) {\n            pLevel = &g_characters[g_party_slot_to_char[slot]].wUnused_48;\nLAB_000244ee:\n            *pLevel = 0xff;\n          }\n        }\n        else if (g_characters[g_party_slot_to_char[slot]].cls == CLASS_HUNTER) {\n                    /* long Random(void)   [XBIOS $11] */\n          roll = Random();\n          conBonus = g_characters[g_party_slot_to_char[slot]].wDx - 0xe;\n          if (conBonus < 0) {\n            conBonus = 0;\n          }\n          nClasses = conBonus + 1 + ((ushort)roll & 0x1f);\n          g_characters[g_party_slot_to_char[slot]].wCriticalChance =\n               nClasses +\n               g_characters[g_party_slot_to_char[slot]].wCriticalChance;\n          if (0xff < g_characters[g_party_slot_to_char[slot]].wCriticalChance) {\n            pLevel = &g_characters[g_party_slot_to_char[slot]].wCriticalChance;\n            goto LAB_000244ee;\n          }\n        }\n        else if ((((g_characters[g_party_slot_to_char[slot]].cls == CLASS_WARRIOR\n                   ) || (g_characters[g_party_slot_to_char[slot]].cls ==\n                         CLASS_PALADIN)) ||\n                 (g_characters[g_party_slot_to_char[slot]].cls == CLASS_MONK)) &&\n                (g_characters[g_party_slot_to_char[slot]].wPossessed_flag =\n                      g_characters[g_party_slot_to_char[slot]].wLevel >> 2,\n                7 < g_characters[g_party_slot_to_char[slot]].wPossessed_flag)) {\n          g_characters[g_party_slot_to_char[slot]].wPossessed_flag = 7;\n        }\n      }\n      else {\n                    /* long Random(void)   [XBIOS $11] */\n        roll = Random();\n        conBonus = g_characters[g_party_slot_to_char[slot]].wIq - 0xe;\n        if (conBonus < 0) {\n          conBonus = 0;\n        }\n        nClasses = conBonus + 1 + ((ushort)roll & 3);\n        g_characters[g_party_slot_to_char[slot]].wSp =\n             nClasses + g_characters[g_party_slot_to_char[slot]].wSp;\n        g_characters[g_party_slot_to_char[slot]].wSp_max =\n             nClasses + g_characters[g_party_slot_to_char[slot]].wSp_max;\n      }\n      advance_level(slot);\n      redraw_status_area();\n      prompt_continue();\n      goto LAB_00023a66;\n    }\n  } while( true );\n}',
     '{\n  /* The frame slots this routine keeps a value in across branches:\n     a message half a dozen arms of the switch pick before jumping to\n     the one line that prints it. */\n\n  /* nClasses and conBonus are the original\'s scratch slots, each\n     reused along the way: the magic class and then the number of\n     classes offered, and an attribute bonus that becomes a roll. */\n  short spellcaster;\n  short key;\n  short slot;\n  ushort classMask;\n  ushort cost;\n  short menu_row;\n  ushort nClasses;\n  short conBonus;\n  uint xp;\n  byte classKeys [4];\n  \nLAB_00023a44:\n  if (g_fNight != false) goto LAB_00023a66;\n  load_bpics(0x38);\n  draw_picture_by_name("Review board");\nLAB_00023a64:\nLAB_00023a66:\n  clear_requester();\n  if (g_fNight != false) {\n    print_string("The review Board is closed for the evening. The guild ");\n    print_string("leaders will meet with you in the morning.\\n\\n");\n    prompt_exit();\nreview_cmd_exit:\n                    /* case \'E\', INPUT_MENU_12   -- review_cmd_exit\n                       \'E\' or menu line 12, the (EXIT) line -- leave, returning 0.  The same code is\n                       the tail of the closed-for-the-evening path. */\n    return 0;\n  }\n  print_string("Wouldst thou like to be reviewed for:\\n\\nAdvancement\\n");\n  print_string("Spell Acquiring\\nClass Change");\n  menu_row = g_text_row;\n  g_text_row = 10;\n  print_string("~\\n     (EXIT)   ");\n  do {\n    while( true ) {\n      set_valid_choices(menu_row - 2,menu_row);\n      set_valid_choices(0xb,0xb);\n      g_fMember_prompt = TRUE;\n      key = wait_for_input();\n      g_fMember_prompt = FALSE;\n      clear_valid_choices();\n      if (((short)key < 0x31) || (0x36 < (short)key)) break;\n      if ((g_characters[g_party_slot_to_char[(short)(key - 0x30)]].status &\n          ST_EMPTY) == 0) {\n        view_character(key - 0x30);\n        goto LAB_00023a44;\n      }\n    }\n    if (((short)(menu_row + 0x10c) <= (short)key) && ((short)key <= (short)(menu_row + 0x10e))\n       ) {\n      key = (key - (menu_row - 2)) - INPUT_ENCOUNTER_ALT;\n    }\n    switch (key) {\n  case \'E\':\n  case INPUT_MENU_12:\n      goto review_cmd_exit;\n  case 2:\n  case INPUT_S:\n                    /* case 0x2, \'S\'   -- review_cmd_learn_spells\n                       menu line 2 or \'S\' -- Spell Acquiring.  "Who seeks knowledge of the mystic\n                       arts?"  Quotes the next spell level\'s price from g_spell_level_cost and takes\n                       the gold if the player agrees. */\n  clear_requester();\n  print_string("Who seeks knowledge of the mystic arts?\\n\\n");\n  if ((slot = prompt_cancel()) == 0) goto LAB_00023a66;\n  clear_requester();\n  if ((nClasses = msg_not_a_spellcaster(slot,1)) == 0xffff) goto LAB_00023a66;\n  if ((short)nClasses < 7) {\n    if ((ushort)(g_characters[g_party_slot_to_char[slot]].wLevel + 1) >> 1 <=\n        nClasses) {\n      print_line_delay("\\n\\nThou cannot acquire new spells yet.");\n      goto LAB_00023a64;\n    }\n    print_class_name(g_characters[g_party_slot_to_char[slot]].cls);\n    print_string(" spell level ");\n    print_number((short)nClasses + 1,0);\n    print_string(" will cost thee ");\n    cost = g_spell_level_cost[(short)(nClasses + 1)];\n    print_number((long)g_spell_level_cost[(short)(nClasses + 1)],0);\n    print_string(" in gold. ");\n    if (g_characters[g_party_slot_to_char[slot]].dwGold < (uint)cost) {\n      print_line_delay("\\n\\nThe spell Sages refuse to teach you until you can pay!");\n      goto LAB_00023a64;\n    }\n    print_string("Will you pay?\\n\\nYes\\nNo");\n    while( true ) {\n      set_valid_choices(g_text_row - 1,g_text_row);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key)) break;\n      if ((key == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key)) {\n        clear_requester();\n        g_characters[g_party_slot_to_char[slot]].dwGold =\n             g_characters[g_party_slot_to_char[slot]].dwGold - (uint)cost;\n        learn_next_spell_level(slot);\n        print_line_delay("\\n\\nThe Spell Sages have taught you the lore.\\n");\n        goto LAB_00023a64;\n      }\n    }\n    goto LAB_00023a66;\n  }\n  print_line_delay("\\n\\nThou art at highest level of spell ability!");\n  goto LAB_00023a64;\n  case 3:\n  case \'C\':\n                    /* case 0x3, \'C\'   -- review_cmd_change_class\n                       menu line 3 or \'C\' -- Class Change.  "Which mage seeks to change his class?"\n                        */\n      clear_requester();\n      print_string("Which mage seeks to change his class?");\n      if ((slot = prompt_cancel()) == 0) goto LAB_00023a66;\n      if ((nClasses = msg_not_a_spellcaster(slot,1)) == 0xffff) goto LAB_00023a66;\n      if ((short)nClasses < 3) {\n        print_line_delay("\\nThou must know at least 3 spell levels in your present art first.");\n        goto LAB_00023a64;\n      }\n      clear_requester();\n      pick_party_member(slot);\n      print_char(10);\n      nClasses = 0;\n      classMask = 0;\n      menu_row = g_text_row + 1;\n      if (g_characters[g_party_slot_to_char[slot]].pSpell_level[1] == 0) {\n        nClasses = 1;\n        classKeys[0] = \'C\';\n        classMask = 1;\n        print_string("\\nConjurer");\n      }\n      conBonus = nClasses;\n      if (g_characters[g_party_slot_to_char[slot]].pSpell_level[2] == 0) {\n        nClasses++;\n        classKeys[(short)conBonus] = \'M\';\n        classMask = classMask | 2;\n        print_string("\\nMagician");\n      }\n      conBonus = nClasses;\n      if (g_characters[g_party_slot_to_char[slot]].pSpell_level[0] == 0) {\n        nClasses++;\n        classKeys[(short)conBonus] = \'S\';\n        classMask = classMask | 4;\n        print_string("\\nSorcerer");\n      }\n      conBonus = nClasses;\n      if ((g_characters[g_party_slot_to_char[slot]].pSpell_level[3] == 0) &&\n         ((short)nClasses < 2)) {\n        nClasses++;\n        classKeys[(short)conBonus] = \'W\';\n        classMask = classMask | 8;\n        print_string("\\nWizard");\n      }\n      if (nClasses != 0) goto LAB_00023f5c;\n      print_line_delay("\\n\\nThou cannot change to an old class!\\n");\n      goto LAB_00023a64;\nLAB_00023f5c:\n\n  set_valid_choices(menu_row,menu_row + nClasses + -1);\n  g_text_row = 10;\n  print_string("~\\n     (EXIT)   ");\n  set_valid_choices(0xb,0xb);\n  key = wait_for_input();\n  clear_valid_choices();\n  if ((key == 0x45) || (key == INPUT_MENU_12)) goto LAB_00023a66;\n  if (((short)(menu_row + 0x10e) <= (short)key) &&\n     ((short)key <= (short)(nClasses + menu_row + 0x10d))) {\n    key = (ushort)classKeys[(short)((key - INPUT_MENU_1) - menu_row)];\n  }\n  nClasses = 0;\n  if ((key == \'C\') && ((classMask & 1) != 0)) {\n    g_characters[g_party_slot_to_char[slot]].cls = CLASS_CONJURER;\n    g_characters[g_party_slot_to_char[slot]].pSpell_level[1] = 1;\n    goto LAB_00024046;\n  }\n  if ((key == \'M\') && ((classMask & 2) != 0)) {\n    g_characters[g_party_slot_to_char[slot]].cls = CLASS_MAGICIAN;\n    g_characters[g_party_slot_to_char[slot]].pSpell_level[2] = 1;\n    goto LAB_00024046;\n  }\n  if ((key == \'S\') && ((classMask & 4) != 0)) {\n    g_characters[g_party_slot_to_char[slot]].cls = CLASS_SORCERER;\n    g_characters[g_party_slot_to_char[slot]].pSpell_level[0] = 1;\n    goto LAB_00024046;\n  }\n  if ((key == \'W\') && ((classMask & 8) != 0)) {\n    g_characters[g_party_slot_to_char[slot]].cls = CLASS_WIZARD;\n    g_characters[g_party_slot_to_char[slot]].pSpell_level[3] = 1;\nLAB_00024046:\n    g_characters[g_party_slot_to_char[slot]].wLevel = 1;\n    g_characters[g_party_slot_to_char[slot]].wLevel_base = 1;\n    g_characters[g_party_slot_to_char[slot]].dwExperience = 0;\n    update_cast_class_label(slot);\n    redraw_status_area();\n    clear_requester();\n    g_text_row = 5;\n    print_string("\\n        Done!");\n    goto LAB_00023a64;\n  }\n  goto LAB_00023f5c;\n  case 1:\n  case \'A\':\n                    /* case 0x1, \'A\'   -- review_cmd_advance\n                       menu line 1 or \'A\' -- Advancement.  "The Guild leaders prepare to weigh thy\n                       merits."  Picks a member, then restore_level_xp. */\n      clear_requester();\n      print_string("The Guild leaders prepare to weigh thy merits.\\n\\nWho shall be reviewed?");\n      if ((slot = prompt_cancel()) == 0) goto LAB_00023a66;\n      clear_requester();\n      print_string("The guild leaders deem that ");\n      pick_party_member(slot);\n      restore_level_xp(slot);\n      xp = g_characters[g_party_slot_to_char[slot]].dwExperience;\n      if (g_characters[g_party_slot_to_char[slot]].dwExperience < g_number_acc) {\n        print_string(" still needth ");\n        print_number(g_number_acc - xp,0);\n        print_line_delay(" experience points prior to advancement...\\n");\n        goto LAB_00023a64;\n      }\n      print_string(" hath earned a level of advancement...");\n      g_characters[g_party_slot_to_char[slot]].wLevel_base =\n           ++g_characters[g_party_slot_to_char[slot]].wLevel;\n\n                    /* long Random(void)   [XBIOS $11] */\n      conBonus = g_characters[g_party_slot_to_char[slot]].wCn - 0xe;\n      if (conBonus < 0) {\n        conBonus = 0;\n      }\n      nClasses = conBonus + 1 +\n               (((char *)g_class_hp_die)[g_class_row[0]] & Random());\n      g_characters[g_party_slot_to_char[slot]].nHp_max =\n           nClasses + g_characters[g_party_slot_to_char[slot]].nHp_max;\n      g_characters[g_party_slot_to_char[slot]].nHp =\n           nClasses + g_characters[g_party_slot_to_char[slot]].nHp;\n      spellcaster = msg_not_a_spellcaster(slot,0);\n      if (spellcaster == -1) {\n        if (g_characters[g_party_slot_to_char[slot]].cls == CLASS_ROGUE) {\n                    /* long Random(void)   [XBIOS $11] */\n              conBonus = g_characters[g_party_slot_to_char[slot]].wDx - 0xe;\n          if (conBonus < 0) {\n            conBonus = 0;\n          }\n          nClasses = conBonus + 1 + (Random() & 7);\n          g_characters[g_party_slot_to_char[slot]].wUnused_48 =\n               nClasses + g_characters[g_party_slot_to_char[slot]].wUnused_48;\n          if (0xff < g_characters[g_party_slot_to_char[slot]].wUnused_48) {\n            g_characters[g_party_slot_to_char[slot]].wUnused_48 = 0xff;\n          }\n        }\n        else if (g_characters[g_party_slot_to_char[slot]].cls == CLASS_HUNTER) {\n                    /* long Random(void)   [XBIOS $11] */\n              conBonus = g_characters[g_party_slot_to_char[slot]].wDx - 0xe;\n          if (conBonus < 0) {\n            conBonus = 0;\n          }\n          nClasses = conBonus + 1 + (Random() & 0x1f);\n          g_characters[g_party_slot_to_char[slot]].wCriticalChance =\n               nClasses +\n               g_characters[g_party_slot_to_char[slot]].wCriticalChance;\n          if (0xff < g_characters[g_party_slot_to_char[slot]].wCriticalChance) {\n            g_characters[g_party_slot_to_char[slot]].wCriticalChance = 0xff;\n          }\n        }\n        else if ((((g_characters[g_party_slot_to_char[slot]].cls == CLASS_WARRIOR\n                   ) || (g_characters[g_party_slot_to_char[slot]].cls ==\n                         CLASS_PALADIN)) ||\n                 (g_characters[g_party_slot_to_char[slot]].cls == CLASS_MONK)) &&\n                (g_characters[g_party_slot_to_char[slot]].wPossessed_flag =\n                      g_characters[g_party_slot_to_char[slot]].wLevel >> 2,\n                7 < g_characters[g_party_slot_to_char[slot]].wPossessed_flag)) {\n          g_characters[g_party_slot_to_char[slot]].wPossessed_flag = 7;\n        }\n      }\n      else {\n                    /* long Random(void)   [XBIOS $11] */\n          conBonus = g_characters[g_party_slot_to_char[slot]].wIq - 0xe;\n        if (conBonus < 0) {\n          conBonus = 0;\n        }\n        nClasses = conBonus + 1 + (Random() & 3);\n        g_characters[g_party_slot_to_char[slot]].wSp =\n             nClasses + g_characters[g_party_slot_to_char[slot]].wSp;\n        g_characters[g_party_slot_to_char[slot]].wSp_max =\n             nClasses + g_characters[g_party_slot_to_char[slot]].wSp_max;\n      }\n      advance_level(slot);\n      redraw_status_area();\n      prompt_continue();\n      goto LAB_00023a66;\n    }\n  } while( true );\n}'),

    # combat_choose_actions: eight slots -- the key, the party slot, the
    # option mask, the item power, a counter, the item, the eight menu
    # letters and their count -- plus a scope word the target prompt
    # takes. The decompiler's pField/value pair was one indirect store
    # standing in for six direct ones: each arm writes its own field and
    # jumps to the doppleganger check, and MWC cross-jumps the two that
    # store the key. Both spell-failure messages print in full, and the
    # erratic-chance roll compares Random against the field directly,
    # which is what parks that field in D3 across the call.
    ('{\n  char *pcMsg;\n  short next;\n  short result;\n  long hit;\n  BOOL16 ok;\n  ushort scope;\n  uint roll;\n  BT_COMBAT_ACTION value;\n  BT_COMBAT_ACTION *pField;\n  short nOptions;\n  char keys [8];\n  ushort item;\n  short action;\n  ushort power;\n  ushort mask;\n  short slot;\n  BT_INPUT key;\n  \n  g_combat_over = 0;\n  if ((g_scripted_fight == 0) && (result = party_can_act(), result == 0)) {\n    print_string("Will your stalwart band choose to\\nFight or\\nRun?");\n    set_valid_choices(g_text_row - 1,g_text_row);\n    do {\n      key = wait_for_input();\n      if (key == 0x52) break;\n      if (((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key) || (key == 0x46)) {\n        clear_valid_choices();\n        goto LAB_00015c82;\n      }\n    } while ((BT_INPUT)(g_text_row + INPUT_MENU_1) != key);\n    clear_valid_choices();\n    g_caster_slot = 0x80;\n    g_current_actor = 1;\n    hit = resolve_hit_check();\n                    /* long Random(void)   [XBIOS $11] */\n                    /* long Random(void)   [XBIOS $11] */\n    if ((((short)hit != 0) || (roll = Random(), (roll & 7) == 0)) ||\n       ((g_picture_set == PICSET_CITY &&\n        ((g_fNight == false && (roll = Random(), (roll & 3) == 0)))))) {\n      g_combat_over = 1;\n      return;\n    }\n  }\n  else {\n    scroll_delay(3);\n  }\nLAB_00015c82:\n  do {\n    slot = 1;\nLAB_00015c88:\n    if (slot < 7) {\nLAB_00015c92:\n      *(byte *)((long)vdi_ptsin + slot + 0x100) = 0;\n      clear_requester();\n      mask = 0;\n      if ((g_characters[g_party_slot_to_char[slot]].status & ST_EMPTY) == 0) {\n        if ((((g_characters[g_party_slot_to_char[slot]].status & ST_DEAD) != 0) ||\n            ((g_characters[g_party_slot_to_char[slot]].status & ST_STONED) != 0))\n           || ((g_characters[g_party_slot_to_char[slot]].status & ST_PARALYSED) !=\n               0)) goto LAB_0001644c;\n        if (((g_characters[g_party_slot_to_char[slot]].status & ST_POSSESSED) == 0\n            ) && ((g_characters[g_party_slot_to_char[slot]].status & ST_INSANE) ==\n                  0)) {\n          pick_party_member(slot);\n          print_string(" has these options this battle round:\\n\\n");\n          nOptions = 1;\n          keys[0] = \'P\';\n          print_string("Party attack\\n");\n          next = 1;\n          if (((g_scripted_fight == 0) &&\n              ((next = nOptions, g_monster_group_count[0] != 0 && (g_monster_group_type[0] != 0))))\n             && (slot < 4)) {\n            mask = mask | 1;\n            keys[1] = 0x41;\n            print_string("Attack foes\\n");\n            next = 2;\n          }\n          nOptions = next;\n          keys[nOptions] = \'D\';\n          print_string("Defend\\n");\n          next = nOptions + 1;\n          if (g_characters[g_party_slot_to_char[slot]].wSp != 0) {\n            keys[(short)(nOptions + 1)] = \'C\';\n            print_string("Cast a spell\\n");\n            mask = mask | 2;\n            next = nOptions + 2;\n          }\n          nOptions = next;\n          keys[nOptions] = \'U\';\n          print_string("Use an item\\n");\n          next = nOptions + 1;\n          if (g_characters[g_party_slot_to_char[slot]].cls == CLASS_ROGUE) {\n            keys[(short)(nOptions + 1)] = \'H\';\n            print_string("Hide in shadows\\n");\n            mask = mask | 4;\n            next = nOptions + 2;\n          }\n          nOptions = next;\n          if ((g_characters[g_party_slot_to_char[slot]].cls == CLASS_BARD) &&\n             (result = find_instrument(slot), result != 0)) {\n            keys[nOptions] = \'B\';\n            print_string("Bard song\\n");\n            mask = mask | 8;\n            nOptions++;\n          }\n          print_string("\\nSelect an option.");\n          do {\n            set_valid_choices((g_text_row - nOptions) - 1,g_text_row - 2);\n            key = wait_for_input();\n            clear_valid_choices();\n            if ((key <= (ushort)(g_text_row + INPUT_ENCOUNTER)) &&\n               ((ushort)((g_text_row - nOptions) + INPUT_ENCOUNTER_ALT) <= key)) {\n              key = (nOptions - ((g_text_row - 2) - (key - INPUT_MENU_1))) + -1;\n              key = (BT_INPUT)keys[(short)key];\n            }\n            for (action = 0; action < 7; action++) {\n              if (key == g_action_keys[action]) {\n                if ((g_action_mask[action] == 0) || ((mask & g_action_mask[action]) != 0)) {\n                  action++;\n                  g_party_action[slot] = (BT_COMBAT_ACTION)action;\n                  if (g_party_action[slot] == ACT_USE_ITEM) {\n                    clear_requester();\n                    print_item_list(slot);\n                    print_string("\\n\\nUse item #(1-8)\\n");\n                    g_text_row = 10;\n                    print_string("~\\n    (CANCEL)");\n  do {\n    set_valid_choices(0xb,0xb);\n    set_valid_choices(1,8);\n    key = wait_for_input();\n    clear_valid_choices();\n    if (((short)key < 0x31) || (0x38 < (short)key)) {\n      if (((short)key < 0x10f) || (0x116 < (short)key)) goto LAB_00015c92;\n      key -= INPUT_MENU_2;\n    }\n    else {\n      key -= INPUT_PARTY_1;\n    }\n    item = g_characters[g_party_slot_to_char[slot]].pItems[(short)key];\n  } while (item == 0);\n  if ((item & 0xff) == 0x29) {\n    g_party_spell[slot] = 0xff;\n    g_spell_index = ~SPELL_C_MAFL;\n    pField = g_party_item_slot + slot;\n    goto LAB_00016446;\n  }\n  power = g_item_power_by_id[(short)(item & 0xff)] & 0x7f;\n  if ((((power < 0x10) || ((item & 0x2000) != 0)) || ((item & 0x1000) != 0)) ||\n     ((item & 0x8000) == 0)) {\n    clear_requester();\n    print_line_delay("\\nYou can\\\'t use that.");\n    goto LAB_00015c92;\n  }\n  g_spell_index = g_power_spell_id[(short)power];\n  g_party_spell[slot] = g_spell_index;\n  g_party_item_slot[slot] = (byte)key;\n  g_random_target = g_spell_flags[(short)g_spell_index] & 7;\n  if (3 < g_random_target) goto LAB_00016228;\n  clear_requester();\n  print_string("Use on:\\n");\n  ok = prompt_member_number(g_random_target);\n  if (ok != FALSE) goto LAB_00016228;\n  goto LAB_00015c92;\nLAB_00016228:\n  pField = g_party_target + slot;\n  value = g_random_target;\n  goto LAB_0001644a;\n                  }\n                  if (g_party_action[slot] == ACT_CAST) {\n                    g_spell_caster_slot = (byte)slot;\n                    result = choose_spell_class();\n                    if (result != 0) {\n                      if ((g_spell_flags[(short)g_spell_index] & 8) == 0) {\n                        pcMsg = "\\nNot a combat spell.";\n                      }\n                      else {\n                        if (g_spell_cost[(short)g_spell_index] <=\n                            g_characters[g_party_slot_to_char[slot]].wSp) {\n                          g_party_cast_spell[slot] = g_spell_index;\n                          g_random_target = g_spell_flags[(short)g_spell_index] & 7;\n                          if (g_random_target < 4) {\n                            clear_requester();\n                            print_string("Use on:\\n");\n                            scope = g_random_target;\n                            goto LAB_00016336;\n                          }\n                          goto LAB_00016346;\n                        }\n                        pcMsg = "\\nNot enough magic points.";\n                      }\n                      print_string(pcMsg);\n                      scroll_delay(3);\n                    }\n                    goto LAB_00015c92;\n                  }\n                  if (g_party_action[slot] == ACT_ATTACK_FOES) {\n                    if (g_monster_group_count[1] != 0) {\n                      clear_requester();\n                      print_string("Attack:");\n                    }\n                    scope = 4;\n                  }\n                  else {\n                    if (g_party_action[slot] != ACT_PARTY_ATTACK) {\n                      if (g_party_action[slot] == ACT_HIDE) {\n                        *(byte *)((long)vdi_ptsin + slot + 0x100) = 0;\n                        result = find_equipped_item_of_power(slot,6);\n                    /* long Random(void)   [XBIOS $11] */\n                        if ((result != 0) &&\n                           (scope = g_characters[g_party_slot_to_char[slot]].\n                                    wErraticChance, roll = Random(), roll < scope))\n                        goto LAB_0001644c;\n                        pField = (BT_COMBAT_ACTION *)((long)vdi_ptsin + slot + 0x100);\n                        value = ACT_ATTACK_FOES;\n                        goto LAB_0001644a;\n                      }\n                      if (g_party_action[slot] != ACT_BARD_SONG) goto LAB_0001644c;\n                      key = bard_choose_tune();\n                      if (key == ~INPUT_NONE) goto LAB_00015c92;\n                      pField = g_party_spell + slot;\n                      goto LAB_00016446;\n                    }\n                    clear_requester();\n                    print_string("Attack:\\n");\n                    scope = 1;\n                  }\nLAB_00016336:\n                  ok = prompt_member_number(scope);\n                  if (ok == FALSE) goto LAB_00015c92;\nLAB_00016346:\n                  pField = g_party_spell + slot;\n                  value = g_random_target;\n                  goto LAB_0001644a;\n                }\n                break;\n              }\n            }\n          } while( true );\n        }\n        pField = g_party_action + slot;\n        value = 8;\n        goto LAB_0001644a;\n      }\n      goto LAB_00016478;\n    }\n    clear_requester();\n    print_string("Use these attack commands?\\n\\nYes\\nNo");\n    while( true ) {\n      set_valid_choices(g_text_row - 1,g_text_row);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key)) break;\n      if ((key == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key)) {\n        clear_requester();\n        for (action = 0; action < 7; action++) {\n          if (g_party_action[action] == ACT_PARTY_ATTACK) {\n            g_party_action[action] = ACT_ATTACK_FOES;\n          }\n        }\n        return;\n      }\n    }\n  } while( true );\nLAB_00016446:\n  value = (BT_COMBAT_ACTION)key;\nLAB_0001644a:\n  *pField = value;\nLAB_0001644c:\n  if (g_characters[g_party_slot_to_char[slot]].wIsDoppleganger != 0) {\n    g_party_action[slot] = 8;\n  }\nLAB_00016478:\n  g_unread_word = 0;\n  slot++;\n  goto LAB_00015c88;\n}',
     '{\n  BT_INPUT key;\n  short slot;\n  ushort mask;\n  ushort power;\n  short next;\n  ushort item;\n  char keys [8];\n  short nOptions;\n  ushort scope;\n  \n  g_combat_over = 0;\n  if ((g_scripted_fight == 0) && ((party_can_act()) == 0)) {\n    print_string("Will your stalwart band choose to\\nFight or\\nRun?");\n    set_valid_choices(g_text_row - 1,g_text_row);\n    do {\n      if ((key = wait_for_input()) == 0x52) break;\n      if (((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key) || (key == 0x46)) {\n        clear_valid_choices();\n        goto LAB_00015c82;\n      }\n    } while ((BT_INPUT)(g_text_row + INPUT_MENU_1) != key);\n    clear_valid_choices();\n    g_caster_slot = 0x80;\n    g_current_actor = 1;\n                    /* long Random(void)   [XBIOS $11] */\n                    /* long Random(void)   [XBIOS $11] */\n    if ((((resolve_hit_check()) != 0) || ((Random() & 7) == 0)) ||\n       ((g_picture_set == PICSET_CITY &&\n        ((g_fNight == false && ((Random() & 3) == 0)))))) {\n      g_combat_over = 1;\n      return;\n    }\n  }\n  else {\n    scroll_delay(3);\n  }\nLAB_00015c82:\n  do {\n    slot = 1;\nLAB_00015c88:\n    if (slot < 7) {\nLAB_00015c92:\n      ((byte (*)[0x100])vdi_ptsin)[1][slot] = 0;\n      clear_requester();\n      mask = 0;\n      if ((g_characters[g_party_slot_to_char[slot]].status & ST_EMPTY) == 0) {\n        if ((((g_characters[g_party_slot_to_char[slot]].status & ST_DEAD) != 0) ||\n            ((g_characters[g_party_slot_to_char[slot]].status & ST_STONED) != 0))\n           || ((g_characters[g_party_slot_to_char[slot]].status & ST_PARALYSED) !=\n               0)) goto LAB_0001644c;\n        if (((g_characters[g_party_slot_to_char[slot]].status & ST_POSSESSED) == 0\n            ) && ((g_characters[g_party_slot_to_char[slot]].status & ST_INSANE) ==\n                  0)) {\n          pick_party_member(slot);\n          print_string(" has these options this battle round:\\n\\n");\n          nOptions = 1;\n          nOptions = 0;\n          keys[nOptions++] = \'P\';\n          print_string("Party attack\\n");\n          if (((g_scripted_fight == 0) &&\n              ((g_monster_group_count[0] != 0) && (g_monster_group_type[0] != 0))) &&\n             (slot < 4)) {\n            mask |= 1;\n            keys[nOptions++] = 0x41;\n            print_string("Attack foes\\n");\n          }\n          keys[nOptions++] = \'D\';\n          print_string("Defend\\n");\n          if (g_characters[g_party_slot_to_char[slot]].wSp != 0) {\n            keys[nOptions++] = \'C\';\n            print_string("Cast a spell\\n");\n            mask |= 2;\n          }\n          keys[nOptions++] = \'U\';\n          print_string("Use an item\\n");\n          if (g_characters[g_party_slot_to_char[slot]].cls == CLASS_ROGUE) {\n            keys[nOptions++] = \'H\';\n            print_string("Hide in shadows\\n");\n            mask |= 4;\n          }\n          if ((g_characters[g_party_slot_to_char[slot]].cls == CLASS_BARD) &&\n             ((find_instrument(slot)) != 0)) {\n            keys[nOptions++] = \'B\';\n            print_string("Bard song\\n");\n            mask |= 8;\n          }\n          print_string("\\nSelect an option.");\n          do {\n            set_valid_choices((g_text_row - nOptions) - 1,g_text_row - 2);\n            key = wait_for_input();\n            clear_valid_choices();\n            if ((key <= (ushort)(g_text_row + INPUT_ENCOUNTER)) &&\n               ((ushort)((g_text_row - nOptions) + INPUT_ENCOUNTER_ALT) <= key)) {\n              key = (nOptions - ((g_text_row - 2) - (key - INPUT_MENU_1))) + -1;\n              key = (BT_INPUT)keys[(short)key];\n            }\n            for (next = 0; next < 7; next++) {\n              if (key == g_action_keys[next]) {\n                if ((g_action_mask[next] == 0) || ((mask & g_action_mask[next]) != 0)) {\n                  next++;\n                  g_party_action[slot] = (BT_COMBAT_ACTION)next;\n                  if (g_party_action[slot] == ACT_USE_ITEM) {\n                    clear_requester();\n                    print_item_list(slot);\n                    print_string("\\n\\nUse item #(1-8)\\n");\n                    g_text_row = 10;\n                    print_string("~\\n    (CANCEL)");\n  do {\n    set_valid_choices(0xb,0xb);\n    set_valid_choices(1,8);\n    key = wait_for_input();\n    clear_valid_choices();\n    if (((short)key < 0x31) || (0x38 < (short)key)) {\n      if (((short)key < 0x10f) || (0x116 < (short)key)) goto LAB_00015c92;\n      key -= INPUT_MENU_2;\n    }\n    else {\n      key -= INPUT_PARTY_1;\n    }\n    item = g_characters[g_party_slot_to_char[slot]].pItems[(short)key];\n  } while (item == 0);\n  if ((item & 0xff) == 0x29) {\n    g_party_spell[slot] = 0xff;\n    g_spell_index = ~SPELL_C_MAFL;\n    g_party_item_slot[slot] = key;\n    goto LAB_0001644c;\n  }\n  power = g_item_power_by_id[(short)(item & 0xff)] & 0x7f;\n  if ((((power < 0x10) || ((item & 0x2000) != 0)) || ((item & 0x1000) != 0)) ||\n     ((item & 0x8000) == 0)) {\n    clear_requester();\n    print_line_delay("\\nYou can\\\'t use that.");\n    goto LAB_00015c92;\n  }\n  g_spell_index = g_power_spell_id[(short)power];\n  g_party_spell[slot] = g_spell_index;\n  g_party_item_slot[slot] = (byte)key;\n  g_random_target = g_spell_flags[(short)g_spell_index] & 7;\n  if (3 < g_random_target) goto LAB_00016228;\n  clear_requester();\n  print_string("Use on:\\n");\n  if ((prompt_member_number(g_random_target)) != FALSE) goto LAB_00016228;\n  goto LAB_00015c92;\nLAB_00016228:\n  g_party_target[slot] = g_random_target;\n  goto LAB_0001644c;\n                  }\n                  if (g_party_action[slot] == ACT_CAST) {\n                    g_spell_caster_slot = (byte)slot;\n                    if ((choose_spell_class()) != 0) {\n                      if ((g_spell_flags[(short)g_spell_index] & 8) == 0) {\n                        print_string("\\nNot a combat spell.");\n                      }\n                      else {\n                        if (g_spell_cost[(short)g_spell_index] <=\n                            g_characters[g_party_slot_to_char[slot]].wSp) {\n                          g_party_cast_spell[slot] = g_spell_index;\n                          g_random_target = g_spell_flags[(short)g_spell_index] & 7;\n                          if (g_random_target < 4) {\n                            clear_requester();\n                            print_string("Use on:\\n");\n                            scope = g_random_target;\n                            goto LAB_00016336;\n                          }\n                          goto LAB_00016346;\n                        }\n                        print_string("\\nNot enough magic points.");\n                      }\n                      scroll_delay(3);\n                    }\n                    goto LAB_00015c92;\n                  }\n                  if (g_party_action[slot] == ACT_ATTACK_FOES) {\n                    if (g_monster_group_count[1] != 0) {\n                      clear_requester();\n                      print_string("Attack:");\n                    }\n                    scope = 4;\n                  }\n                  else {\n                    if (g_party_action[slot] != ACT_PARTY_ATTACK) {\n                      if (g_party_action[slot] == ACT_HIDE) {\n                        ((byte (*)[0x100])vdi_ptsin)[1][slot] = 0;\n                    /* long Random(void)   [XBIOS $11] */\n                        if (((find_equipped_item_of_power(slot,6)) != 0) &&\n                           (Random() < (ulong)g_characters[g_party_slot_to_char[slot]].wErraticChance))\n                        goto LAB_0001644c;\n                        ((byte (*)[0x100])vdi_ptsin)[1][slot] = ACT_ATTACK_FOES;\n                        goto LAB_0001644c;\n                      }\n                      if (g_party_action[slot] != ACT_BARD_SONG) goto LAB_0001644c;\n                      key = bard_choose_tune();\n                      if (key == ~INPUT_NONE) goto LAB_00015c92;\n                      g_party_spell[slot] = key;\n                      goto LAB_0001644c;\n                    }\n                    clear_requester();\n                    print_string("Attack:\\n");\n                    scope = 1;\n                  }\nLAB_00016336:\n                  if ((prompt_member_number(scope)) == FALSE) goto LAB_00015c92;\nLAB_00016346:\n                  g_party_spell[slot] = g_random_target;\n                  goto LAB_0001644c;\n                }\n                break;\n              }\n            }\n          } while( true );\n        }\n        g_party_action[slot] = 8;\n        goto LAB_0001644c;\n      }\n      goto LAB_00016478;\n    }\n    clear_requester();\n    print_string("Use these attack commands?\\n\\nYes\\nNo");\n    while( true ) {\n      set_valid_choices(g_text_row - 1,g_text_row);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key)) break;\n      if ((key == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key)) {\n        clear_requester();\n        for (next = 0; next < 7; next++) {\n          if (g_party_action[next] == ACT_PARTY_ATTACK) {\n            g_party_action[next] = ACT_ATTACK_FOES;\n          }\n        }\n        return;\n      }\n    }\n  } while( true );\nLAB_0001644c:\n  if (g_characters[g_party_slot_to_char[slot]].wIsDoppleganger != 0) {\n    g_party_action[slot] = 8;\n  }\nLAB_00016478:\n  g_unread_word = 0;\n  slot++;\n  goto LAB_00015c88;\n}'),

    # combat_round: the slot whose turn it is clears its own initiative and
    # acts, and the slot that must wait is a tail block -- the decompiler
    # inverted the test and duplicated the clear into both arms.
    ('{\n  char *pcVerb;\n  char *pcMsg;\n  BT_TUNE2 tune;\n  short res;\n  long rand;\n  ushort item;\n  BOOL16 ok;\n  long hit;\n  BT_INPUT key;\n  ushort verb_hi;\n  short group;\n  ushort monster;\n  short i;\n  \n  g_song_was_playing = g_song_active;\n  tune = (BT_TUNE2)g_song_tune;\n  stop_song();\n  bard_song_effect();\n  g_combat_picture = 0xff;\n  show_party_picture();\n  party_dissention();\n  g_spell_caster_slot = 0x44;\nLAB_00013212:\n  if (g_spell_caster_slot != 0x44) {\nLAB_00013220:\n    clear_requester();\n    print_string("\\nYou still face ");\n    list_hostile_party_members();\n    monsters_advance();\n  }\n    show_party_picture();\n    combat_choose_actions();\n    if (g_combat_over != 0) goto LAB_00013c2c;\n    mouse_visibility(FALSE);\n    roll_combat_initiative();\n    g_text_row = 11;\n    for (g_init_step = -1; g_init_step != \'\\0\'; g_init_step--) {\n      for (g_spell_caster_slot = 0; g_spell_caster_slot < 7;\n          g_spell_caster_slot = g_spell_caster_slot + 1) {\n        if ((g_party_init[g_spell_caster_slot] != g_init_step) ||\n           ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].\n             status & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0)) {\n          if (g_party_init[g_spell_caster_slot] == g_init_step) {\n            g_party_init[g_spell_caster_slot] = 0;\n          }\n          goto LAB_000139ea;\n        }\n        g_party_init[g_spell_caster_slot] = 0;\n        if (g_spell_caster_slot != 0) goto LAB_00013400;\n        if (((g_characters[g_party_slot_to_char[0]].status & 0x4000) != 0) &&\n           (g_summon_expired != 0)) goto LAB_000139ea;\n          res = roll_dice(3,1,0);\n          item = g_characters[g_party_slot_to_char[0]].pItems[(short)(res + -1)];\n          if (item == 0xff) goto LAB_000139ea;\n          if (item != 0) {\n            if ((short)item < 0x4f) {\n              g_spell_index = g_summon_monster_id[(short)item + 0x1e];\n            }\n            else {\n              g_spell_index = (BT_SPELL)item;\n            }\n            g_caster_slot = 0;\n            g_current_actor = 0x80;\n            if ((g_characters[g_party_slot_to_char[0]].status & 0x8000) != 0) {\n              res = pick_random_party_target();\n              g_current_actor = (byte)res;\n            }\n            goto LAB_00013470;\n          }\n          g_current_actor = 0x80;\n          if ((g_characters[g_party_slot_to_char[0]].status & 0x8000) != 0) {\n            res = pick_random_party_target();\n            g_current_actor = (byte)res;\n          }\n          goto LAB_000136dc;\nLAB_00013400:\n        if (g_party_action[g_spell_caster_slot] != ACT_USE_ITEM) goto LAB_00013516;\n            g_spell_index = g_party_spell[g_spell_caster_slot];\n            g_current_actor = g_party_target[g_spell_caster_slot];\n            g_caster_slot = g_spell_caster_slot;\n            maybe_break_item(g_party_item_slot[g_spell_caster_slot]);\nLAB_00013470:\n            pick_party_member(g_spell_caster_slot);\n        if (g_spell_index != ~SPELL_C_MAFL) goto LAB_000134b4;\n              play_you_sample();\n              print_line_delay(" uses an item with no effect...\\n\\n");\nLAB_000134a4:\n        g_spell_caster_slot--;\n        continue;\nLAB_000134b4:\n        if ((SPELL_ITEM_SUMMON_THOR <= g_spell_index) &&\n           (g_spell_index <= SPELL_ITEM_SUMMON_MONGO_WAND)) goto LAB_000134d0;\n                if ((g_spell_index == SPELL_ITEM_LIGHT_TORCH) ||\n                   (g_spell_index == SPELL_ITEM_LIGHT_LAMP)) {\n                  pcMsg = " makes a light";\n                }\n                else {\n                  pcMsg = " casts a spell";\n                }\n                print_string(pcMsg);\n                dispatch_spell();\n                goto LAB_00013cdc;\nLAB_000134d0:\n                monster_breath_attack();\n                goto LAB_00013cdc;\nLAB_00013516:\n        if (g_party_action[g_spell_caster_slot] != ACT_BARD_SONG) goto LAB_00013542;\n        if ((bard_play_tune_travel()) == FALSE) goto LAB_000134a4;\nLAB_00013538:\n        restore_scroll_speed();\n        goto LAB_000134a4;\nLAB_00013542:\n        if (g_party_action[g_spell_caster_slot] != ACT_CAST) goto LAB_000135c8;\n                g_spell_index = g_party_cast_spell[g_spell_caster_slot];\n                g_current_actor = g_party_spell[g_spell_caster_slot];\n                g_caster_slot = g_spell_caster_slot;\n                pick_party_member(g_spell_caster_slot);\n                if ((SPELL_W_GRSU < g_spell_index) && (g_spell_index < SPELL_ITEM_LIGHT_TORCH))\n                goto LAB_000134d0;\n                goto LAB_00013cd6;\nLAB_000135c8:\n              if (g_party_action[g_spell_caster_slot] == ACT_ATTACK_FOES) {\n                g_random_target = g_party_spell[g_spell_caster_slot];\n              }\n              else {\n                if (g_party_action[g_spell_caster_slot] != 8) goto LAB_000139ea;\n                if ((g_characters\n                     [g_party_slot_to_char[g_spell_caster_slot]].\n                     status & ST_INSANE) == 0) {\n                  item = g_characters\n                          [g_party_slot_to_char[g_spell_caster_slot]].\n                          wIsHostile;\n                }\n                else {\n                    /* long Random(void)   [XBIOS $11] */\n                  rand = Random();\n                  item = (ushort)rand & 1;\n                }\n                if (item == 0) {\n                  if (g_monster_group_count[0] == 0) goto LAB_000139ea;\n                  g_random_target = 0x80;\n                }\n                else {\n                  pick_random_party_target();\n                }\n              }\n              g_current_actor = g_random_target;\n              if ((g_random_target == 0) &&\n                 ((g_characters[g_party_slot_to_char[0]].status & 0x4000) == 0)) {\n                g_characters[g_party_slot_to_char[0]].status =\n                     g_characters[g_party_slot_to_char[0]].status | 0x8000;\n              }\n              goto LAB_000136dc;\nLAB_000136dc:\n          if (g_current_actor < 0x80) {\n            if ((g_characters[g_party_slot_to_char[g_current_actor]].\n                 status & (ST_PARALYSED|ST_STONED|ST_DEAD)) == 0) {\nLAB_0001373e:\n              pick_party_member(g_spell_caster_slot);\n              if (g_spell_caster_slot == 0) {\n                g_random_target =\n                     g_race_attack_msg[g_characters[g_party_slot_to_char[0]].race] <<\n                     1;\n                    /* long Random(void)   [XBIOS $11] */\n                rand = Random();\n                g_random_target += ((byte)rand & 1);\n                verb_hi = (ushort)\n                        ((uint)g_apszMelee_verbs[g_random_target] >> 0x10);\n              }\n              else {\n                item = find_item_of_class(1,g_current_actor);\n                if (item == 0) {\n                  pcVerb = " swings at ";\n                }\n                else {\n                  pcVerb = " chops at ";\n                }\n              }\n              print_string(pcVerb);\n              print_actor_name();\n              ok = cast_spell();\n              if (ok != FALSE) {\n                print_string(", and hits ");\n                if (g_characters\n                    [g_party_slot_to_char[g_spell_caster_slot]].\n                    wPossessed_flag != 0) {\n                  print_number((short)g_characters\n                                      [g_party_slot_to_char\n                                                      [g_spell_caster_slot]].\n                                      wPossessed_flag + 1,0);\n                  print_string(" times ");\n                }\n                print_string("for ");\n                print_number(g_damage_total,0);\n                g_fPlural = 1 < (long)g_damage_total;\n                print_string(" point^^s^ of damage");\n                g_random_target = g_current_actor;\n                res = apply_status_effect(g_current_actor);\n                if ((res == 0) && (g_monster_special == MATK_NONE)) {\n                  pcMsg = ".\\n\\n";\n                }\n                else {\n                  if (g_spell_blocked != false) {\n                    return 0xff;\n                  }\n                  print_string(g_apszAttack_effects[(short)g_monster_special]);\n                  if ((g_current_actor == 0) || (0x7f < g_current_actor)) {\n                    if (g_pic_impersonal\n                        [(short)g_portrait_by_type\n                                        [g_monster_group_type\n                                                        [(short)(g_current_actor & 0x7f)]]] == 0) {\n                      pcMsg = "it!\\n\\n";\n                    }\n                    else {\n                      pcMsg = "him!\\n\\n";\n                    }\n                  }\n                  else {\n                    pcMsg = "him!\\n\\n";\n                  }\n                }\n                print_string(pcMsg);\n                if (g_current_actor < 0x80) {\n                  refresh_cast_row(g_current_actor);\n                }\n                res = find_last_able_member();\n                if (res == 0) {\n                  return 0xff;\n                }\n                goto LAB_00013538;\n              }\n              print_string(", but misses!\\n\\n");\n              restore_scroll_speed();\n              goto LAB_000139ea;\n            }\n          }\n          else {\n            g_random_target = g_current_actor & 0x7f;\n            if (g_monster_group_count[g_random_target] != 0) goto LAB_0001373e;\n          }\nLAB_000139ea:\n          g_unread_word = 0;\n      }\n      for (g_attacker_group = 0; g_attacker_group < 4; g_attacker_group++) {\n        if ((g_monster_group_count[g_attacker_group] != 0) &&\n           (g_group_blind[g_attacker_group] == 0)) {\n          (*(uint *)((char *)&g_monster_group_type + 4)) = g_monster_init + g_attacker_group * 100;\n          for (monster = 0; monster < g_monster_group_count[g_attacker_group];\n              monster = monster + 1) {\n            if (*(char *)((long)(short)monster + (*(uint *)((char *)&g_monster_group_type + 4))) == g_init_step) {\n              resolve_melee_attack(monster);\n              if (g_spell_blocked != false) {\n                return 0xff;\n              }\n              monster--;\n            }\n          }\n        }\n      }\n    }\n    g_group_blind[0] = 0;\n    g_group_blind[1] = 0;\n    g_group_blind[2] = 0;\n    g_group_blind[3] = 0;\n    party_disbelieves();\n    mouse_visibility(TRUE);\n    if (g_spell_blocked != false) {\n      return 0xff;\n    }\n    if (((g_fSummon_acts != 0) &&\n        ((g_characters[g_party_slot_to_char[0]].status & 0x4000) != 0)) &&\n       (g_summon_expired == 0)) {\n      g_caster_slot = 1;\n      g_current_actor = 0x80;\n      hit = resolve_hit_check();\n      if ((short)hit == 0) {\n        g_summon_expired = 1;\n        print_string("Your foes see through your illusion!\\n\\n");\n        restore_scroll_speed();\n      }\n    }\n    apply_poison_damage();\n    regen_spell_points_tick();\n    res = check_special_slot();\n    g_random_target = (byte)res;\n    redraw_status_area();\n    if (g_random_target != 0) {\n      return 0xff;\n    }\n    for (group = 0; group < 4; group++) {\n      if (g_monster_group_count[group] != 0) goto LAB_00013220;\n    }\n    res = party_can_act();\n    if (res == 0) {\n      if (g_scripted_fight == 0) goto LAB_00013c2c;\n      clear_requester();\n      print_string("Do you wish to continue?\\n\\nYes\\nNo");\n      do {\n        set_valid_choices(g_text_row - 1,g_text_row);\n        key = wait_for_input();\n        clear_valid_choices();\n        if ((key == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key))\n        goto LAB_00013c3a;\n      } while ((key != INPUT_Y) && ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) != key));\n    }\n    goto LAB_00013212;\nLAB_00013c2c:\n  if (g_combat_over == 0) {\n    award_treasure_and_xp();\n  }\nLAB_00013c3a:\n  reset_combat_state();\n  clear_requester();\n  g_scripted_fight = 0;\n  if (g_characters[g_party_slot_to_char[0]].race == RACE_HUMAN) {\n    g_characters[g_party_slot_to_char[0]].status =\n         g_characters[g_party_slot_to_char[0]].status | ST_EMPTY;\n  }\n  if ((g_song_was_playing != 0) && (g_song_bard_slot != 0)) {\n    start_bard_song(tune,g_song_arg);\n  }\n  redraw_status_area();\n  for (i = 0; i < 4; i++) {\n    g_monster_group_count[i] = 0;\n    g_monster_group_type[i] = 0;\n  }\n  return 0;\nLAB_00013cd6:\n  msg_spell_fizzles();\nLAB_00013cdc:\n  if (g_spell_blocked == false) goto LAB_000134a4;\n  return 0xff;\n}',
     '{\n  ushort item;\n  BT_TUNE2 tune;\n  ushort monster;\n  short group;\n  \n  g_song_was_playing = g_song_active;\n  tune = (BT_TUNE2)g_song_tune;\n  stop_song();\n  bard_song_effect();\n  g_combat_picture = 0xff;\n  show_party_picture();\n  party_dissention();\n  g_spell_caster_slot = 0x44;\nLAB_00013212:\n  if (g_spell_caster_slot != 0x44) {\nLAB_00013220:\n    clear_requester();\n    print_string("\\nYou still face ");\n    list_hostile_party_members();\n    monsters_advance();\n  }\n    show_party_picture();\n    combat_choose_actions();\n    if (g_combat_over != 0) goto LAB_00013c2c;\n    mouse_visibility(FALSE);\n    roll_combat_initiative();\n    g_text_row = 11;\n    for (g_init_step = 0xff; g_init_step != 0; g_init_step--) {\n      for (g_spell_caster_slot = 0; g_spell_caster_slot < 7;\n          g_spell_caster_slot = g_spell_caster_slot + 1) {\n        if ((g_party_init[g_spell_caster_slot] != g_init_step) ||\n           ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].\n             status & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0)) goto LAB_000139e6;\n        g_party_init[g_spell_caster_slot] = 0;\n        if (g_spell_caster_slot != 0) goto LAB_00013400;\n        if (((g_characters[g_party_slot_to_char[0]].status & 0x4000) != 0) &&\n           (g_summon_expired != 0)) goto LAB_000139ea;\n          item = g_characters[g_party_slot_to_char[0]].pItems[(short)((roll_dice(3,1,0)) + -1)];\n          if (item == 0xff) goto LAB_000139ea;\n          if (item != 0) {\n            if ((short)item < 0x4f) {\n              g_spell_index = ((byte (*)[1])g_summon_monster_id)[item][0x1e];\n            }\n            else {\n              g_spell_index = item;\n            }\n            g_caster_slot = 0;\n            g_current_actor = 0x80;\n            if ((g_characters[g_party_slot_to_char[0]].status & 0x8000) != 0) {\n              g_current_actor = pick_random_party_target();\n            }\n            goto LAB_00013470;\n          }\n          g_current_actor = 0x80;\n          if ((g_characters[g_party_slot_to_char[0]].status & 0x8000) != 0) {\n            g_current_actor = pick_random_party_target();\n          }\n          goto LAB_000136dc;\nLAB_00013400:\n        if (g_party_action[g_spell_caster_slot] != ACT_USE_ITEM) goto LAB_00013516;\n            g_spell_index = g_party_spell[g_spell_caster_slot];\n            g_current_actor = g_party_target[g_spell_caster_slot];\n            g_caster_slot = g_spell_caster_slot;\n            maybe_break_item(g_party_item_slot[g_spell_caster_slot]);\nLAB_00013470:\n            pick_party_member(g_spell_caster_slot);\n        if (g_spell_index != ~SPELL_C_MAFL) goto LAB_000134b4;\n              play_you_sample();\n              print_line_delay(" uses an item with no effect...\\n\\n");\nLAB_000134a4:\n        g_spell_caster_slot--;\n        continue;\nLAB_000134b4:\n        if ((SPELL_ITEM_SUMMON_THOR <= g_spell_index) &&\n           (g_spell_index <= SPELL_ITEM_SUMMON_MONGO_WAND)) goto LAB_000134d0;\n                if ((g_spell_index == SPELL_ITEM_LIGHT_TORCH) ||\n                   (g_spell_index == SPELL_ITEM_LIGHT_LAMP)) {\n                  print_string(" makes a light");\n                }\n                else {\n                  print_string(" casts a spell");\n                }\n                dispatch_spell();\n                goto LAB_00013cdc;\nLAB_000134d0:\n                monster_breath_attack();\n                goto LAB_00013cdc;\nLAB_00013516:\n        if (g_party_action[g_spell_caster_slot] != ACT_BARD_SONG) goto LAB_00013542;\n        if ((bard_play_tune_travel()) == FALSE) goto LAB_000134a4;\nLAB_00013538:\n        restore_scroll_speed();\n        goto LAB_000134a4;\nLAB_00013542:\n        if (g_party_action[g_spell_caster_slot] != ACT_CAST) goto LAB_000135c8;\n                g_spell_index = g_party_cast_spell[g_spell_caster_slot];\n                g_current_actor = g_party_spell[g_spell_caster_slot];\n                g_caster_slot = g_spell_caster_slot;\n                pick_party_member(g_spell_caster_slot);\n                if ((SPELL_W_GRSU < g_spell_index) && (g_spell_index < SPELL_ITEM_LIGHT_TORCH))\n                goto LAB_000134d0;\n                goto LAB_00013cd6;\nLAB_000135c8:\n              if (g_party_action[g_spell_caster_slot] == ACT_ATTACK_FOES) {\n                g_random_target = g_party_spell[g_spell_caster_slot];\n              }\n              else {\n                if (g_party_action[g_spell_caster_slot] != 8) goto LAB_000139ea;\n                if ((g_characters\n                     [g_party_slot_to_char[g_spell_caster_slot]].\n                     status & ST_INSANE) == 0) {\n                  item = g_characters\n                          [g_party_slot_to_char[g_spell_caster_slot]].\n                          wIsHostile;\n                }\n                else {\n                    /* long Random(void)   [XBIOS $11] */\n                  item = Random() & 1;\n                }\n                if (item == 0) {\n                  if (g_monster_group_count[0] == 0) goto LAB_000139ea;\n                  g_random_target = 0x80;\n                }\n                else {\n                  pick_random_party_target();\n                }\n              }\n              g_current_actor = g_random_target;\n              if ((g_random_target == 0) &&\n                 ((g_characters[g_party_slot_to_char[0]].status & 0x4000) == 0)) {\n                g_characters[g_party_slot_to_char[0]].status =\n                     g_characters[g_party_slot_to_char[0]].status | 0x8000;\n              }\n              goto LAB_000136dc;\nLAB_000136dc:\n          if (g_current_actor < 0x80) {\n            if ((g_characters[g_party_slot_to_char[g_current_actor]].\n                 status & (ST_PARALYSED|ST_STONED|ST_DEAD)) == 0) {\nLAB_0001373e:\n              pick_party_member(g_spell_caster_slot);\n              if (g_spell_caster_slot == 0) {\n                g_random_target =\n                     g_race_attack_msg[g_characters[g_party_slot_to_char[0]].race] <<\n                     1;\n                    /* long Random(void)   [XBIOS $11] */\n                g_random_target += Random() & 1;\n                print_string(g_apszMelee_verbs[g_random_target]);\n              }\n              else if ((find_item_of_class(1,g_current_actor)) == 0) {\n                print_string(" swings at ");\n              }\n              else {\n                print_string(" chops at ");\n              }\n              print_actor_name();\n              if ((cast_spell()) != FALSE) {\n                print_string(", and hits ");\n                if (g_characters\n                    [g_party_slot_to_char[g_spell_caster_slot]].\n                    wPossessed_flag != 0) {\n                  print_number((short)g_characters\n                                      [g_party_slot_to_char\n                                                      [g_spell_caster_slot]].\n                                      wPossessed_flag + 1,0);\n                  print_string(" times ");\n                }\n                print_string("for ");\n                print_number(g_damage_total,0);\n                g_fPlural = 1 < (long)g_damage_total;\n                print_string(" point^^s^ of damage");\n                g_random_target = g_current_actor;\n                if (((apply_status_effect(g_current_actor)) == 0) && (g_monster_special == MATK_NONE)) {\n                  print_string(".\\n\\n");\n                }\n                else {\n                  if (g_spell_blocked != false) {\n                    return 0xff;\n                  }\n                  print_string(g_apszAttack_effects[(short)g_monster_special]);\n                  if ((g_current_actor == 0) || (0x7f < g_current_actor)) {\n                    if (g_pic_impersonal\n                        [(short)g_portrait_by_type\n                                        [g_monster_group_type\n                                                        [(short)(g_current_actor & 0x7f)]]] == 0) {\n                      print_string("it!\\n\\n");\n                    }\n                    else {\n                      print_string("him!\\n\\n");\n                    }\n                  }\n                  else {\n                    print_string("him!\\n\\n");\n                  }\n                }\n                if (g_current_actor < 0x80) {\n                  refresh_cast_row(g_current_actor);\n                }\n                if ((find_last_able_member()) == 0) {\n                  return 0xff;\n                }\n                goto LAB_00013538;\n              }\n              print_string(", but misses!\\n\\n");\n              restore_scroll_speed();\n              goto LAB_000139ea;\n            }\n          }\n          else {\n            g_random_target = g_current_actor & 0x7f;\n            if (g_monster_group_count[g_random_target] != 0) goto LAB_0001373e;\n          }\nLAB_000139ea:\n          g_unread_word = 0;\n      }\n      for (g_attacker_group = 0; g_attacker_group < 4; g_attacker_group++) {\n        if ((g_monster_group_count[g_attacker_group] != 0) &&\n           (g_group_blind[g_attacker_group] == 0)) {\n          (*(uint *)((char *)&g_monster_group_type + 4)) = g_monster_init + g_attacker_group * 100;\n          for (monster = 0; monster < g_monster_group_count[g_attacker_group];\n              monster = monster + 1) {\n            if (*(char *)((long)(short)monster + (*(uint *)((char *)&g_monster_group_type + 4))) == g_init_step) {\n              resolve_melee_attack(monster);\n              if (g_spell_blocked != false) {\n                return 0xff;\n              }\n              monster--;\n            }\n          }\n        }\n      }\n    }\n    g_group_blind[0] = 0;\n    g_group_blind[1] = 0;\n    g_group_blind[2] = 0;\n    g_group_blind[3] = 0;\n    party_disbelieves();\n    mouse_visibility(TRUE);\n    if (g_spell_blocked != false) {\n      return 0xff;\n    }\n    if (((g_fSummon_acts != 0) &&\n        ((g_characters[g_party_slot_to_char[0]].status & 0x4000) != 0)) &&\n       (g_summon_expired == 0)) {\n      g_caster_slot = 1;\n      g_current_actor = 0x80;\n      if ((resolve_hit_check()) == 0) {\n        g_summon_expired = 1;\n        print_string("Your foes see through your illusion!\\n\\n");\n        restore_scroll_speed();\n      }\n    }\n    apply_poison_damage();\n    regen_spell_points_tick();\n    g_random_target = check_special_slot();\n    redraw_status_area();\n    if (g_random_target != 0) {\n      return 0xff;\n    }\n    for (group = 0; group < 4; group++) {\n      if (g_monster_group_count[group] != 0) goto LAB_00013220;\n    }\n    if ((party_can_act()) == 0) {\n      if (g_scripted_fight == 0) goto LAB_00013c2c;\n      clear_requester();\n      print_string("Do you wish to continue?\\n\\nYes\\nNo");\n      do {\n        set_valid_choices(g_text_row - 1,g_text_row);\n        group = wait_for_input();\n        clear_valid_choices();\n        if ((group == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == group))\n        goto LAB_00013c3a;\n      } while ((group != INPUT_Y) && ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) != group));\n    }\n    goto LAB_00013212;\nLAB_00013c2c:\n  if (g_combat_over == 0) {\n    award_treasure_and_xp();\n  }\nLAB_00013c3a:\n  reset_combat_state();\n  clear_requester();\n  g_scripted_fight = 0;\n  if (g_characters[g_party_slot_to_char[0]].race == RACE_HUMAN) {\n    g_characters[g_party_slot_to_char[0]].status =\n         g_characters[g_party_slot_to_char[0]].status | ST_EMPTY;\n  }\n  if ((g_song_was_playing != 0) && (g_song_bard_slot != 0)) {\n    start_bard_song(tune,g_song_arg);\n  }\n  redraw_status_area();\n  for (group = 0; group < 4; group++) {\n    g_monster_group_count[group] = 0;\n    g_monster_group_type[group] = 0;\n  }\n  return 0;\nLAB_00013cd6:\n  msg_spell_fizzles();\nLAB_00013cdc:\n  if (g_spell_blocked == false) goto LAB_000134a4;\n  return 0xff;\nLAB_000139e6:\n        if (g_party_init[g_spell_caster_slot] == g_init_step) {\n          g_party_init[g_spell_caster_slot] = 0;\n        }\n        goto LAB_000139ea;\n}'),

    # adventurers_guild_menu: the re-encode-and-write path is the leading
    # arm and the first visit's read is its else, which is the order the
    # program lays them out.
    ('{\n  /* Stack slots the routine reaches by address rather than by\n     name; the switch above left the frame open.  Each is given\n     room either side, because the code writes around it. */\n  BOOL16 retry;\n  byte unused [8];\n  BT_INPUT key;\n  BT_DIRENT *pFound;\n  BT_DIRENT *pEntry;\n  byte checksum;\n  byte fChecksumValue [2];\n  short done;\n  short found;\n  BT_INPUT answer;\n  short n;\n  short fhandle;\n  short i;\n  \n  g_characters[g_party_slot_to_char[0]].status = ST_EMPTY;\n  for (i = 0; i < 7; i++) {\n    g_characters[g_party_slot_to_char[i]].dwEffect_timer = 0;\n  }\n  clear_input_flag();\n  redraw_status_area();\n  show_guild_title();\n  if (g_fTamper_detected != FALSE) goto LAB_0001a6b4;\n  fhandle = open_file_with_disk_prompt("items",DISK_CHARACTER);\n  if (g_fGarth_stock_read == false) {\n    checksum = 0;\n    do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n      if (0 <= Fread(fhandle, 0x80, g_saved_items)) break;\n    } while (disk_error_retry() == FALSE);\n    do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n      if (0 <= Fread(fhandle, 1, fChecksumValue)) break;\n    } while (disk_error_retry() == FALSE);\n    for (i = 0; i < 0x80; i++) {\n      g_saved_items[i] = fChecksumValue[0] ^ (byte)i ^ g_saved_items[i];\n    }\n    for (i = 0; i < 0x80; i++) {\n      checksum = g_saved_items[i] ^ checksum;\n    }\n    if (fChecksumValue[0] != checksum) {\n      g_fTamper_detected = TRUE;\n    }\n    g_fGarth_stock_read = true;\n  }\n  else {\n    fChecksumValue[0] = 0;\n    for (i = 0; i < 0x80; i++) {\n      fChecksumValue[0] = g_saved_items[i] ^ fChecksumValue[0];\n    }\n    for (i = 0; i < 0x80; i++) {\n      g_saved_items[i] = fChecksumValue[0] ^ (byte)i ^ g_saved_items[i];\n    }\n    do {\n                    /* long Fwrite(short handle, long count, void *buf)   [GEMDOS $40] */\n      if (0 <= Fwrite(fhandle, 0x80, g_saved_items)) break;\n    } while (disk_error_retry() == FALSE);\n    do {\n                    /* long Fwrite(short handle, long count, void *buf)   [GEMDOS $40] */\n      if (0 <= Fwrite(fhandle, 0x140, fChecksumValue)) break;\n    } while (disk_error_retry() == FALSE);\n    for (i = 0; i < 0x80; i++) {\n      g_saved_items[i] = fChecksumValue[0] ^ (byte)i ^ g_saved_items[i];\n    }\n  }\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(fhandle);\nLAB_0001a6b2:\nLAB_0001a6b4:\n  clear_requester();\n  if (g_dir_count == 0) {\n    restore_mouse_form();\n    fhandle = open_file_with_disk_prompt("nmlst",DISK_CHARACTER);\n    n = 0;\n    while (n < 100) {\n      do {\n        if (0 <= Fread(fhandle, 0x11, g_dir_entries + g_dir_count)) break;\n      } while (disk_error_retry() == FALSE);\n      n++;\n      if (g_dir_entries[g_dir_count].pName[0] != \'\\0\') {\n        g_dir_count++;\n      }\n    }\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n    Fclose(fhandle);\n  }\n  print_string("Thou art in the Guild of Adventurers.");\n  g_text_row = 3;\n  print_string("\\nAdd member");\n  print_string("\\nRemove member");\n  print_string("\\nCreate a member");\n  print_string("\\nDelete a member");\n  print_string("\\nSave party");\n  print_string("\\nLeave game");\n  print_string("\\nEnter the city");\n  do {\n    set_valid_choices(4,10);\n    g_fGuild_menu = TRUE;\n    g_fMember_prompt = TRUE;\n    key = wait_for_input();\n    g_fMember_prompt = FALSE;\n    g_fGuild_menu = FALSE;\n    clear_valid_choices();\n    switch (key) {\n  case \'A\':\n  case INPUT_MENU_5:\n      guild_add_members();\n      goto LAB_0001a6b4;\n  case \'R\':\n  case INPUT_MENU_6:\n      remove_member_to_disk();\n      goto LAB_0001a6b4;\n  case \'C\':\n  case INPUT_MENU_7:\n      create_character();\n      goto LAB_0001a6b4;\n  case \'D\':\n  case INPUT_MENU_8:\n      delete_member_from_disk();\n      goto LAB_0001a6b4;\n  case INPUT_S:\n  case INPUT_MENU_9:\n      found = 0;\nLAB_0001a854:\n  if (found == 0) {\n    clear_requester();\n    if ((g_characters[g_party_slot_to_char[1]].status & ST_EMPTY) != 0) {\n      print_and_wait_continue("\\nThere is no party to save!");\n      goto LAB_0001a6b2;\n    }\n    print_string("\\nName to save party under?\\n");\n    pEntry = (BT_DIRENT *)input_string();\n    if (pEntry == (BT_DIRENT *)0x0) {\nLAB_0001a99c:\n      found = 1;\n    }\n    else {\n      pEntry->type = DIRENT_PARTY;\n      pEntry->pName[14] = \'\\0\';\n      pFound = find_dir_entry_by_name(pEntry->pName);\n      if ((pFound == (BT_DIRENT *)0x0) || (pFound->type != DIRENT_PARTY)) {\n        check_duplicate_name(pEntry);\n        goto LAB_0001a99c;\n      }\n      clear_requester();\n      print_string("That name is already in use.");\n      print_string("\\nDo you still want to use it?\\n\\nYes\\nNo");\n      set_valid_choices(g_text_row - 1,g_text_row);\n      done = 0;\n      while (done == 0) {\n        answer = wait_for_input();\n        clear_valid_choices();\n        if ((answer == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == answer)) {\n          done = 1;\n        }\n        if ((answer == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == answer)) {\n          done = 1;\n          found = 1;\n          check_duplicate_name(pEntry);\n        }\n      }\n    }\n    goto LAB_0001a854;\n  }\n  goto LAB_0001a6b4;\n  case \'L\':\n  case INPUT_MENU_10:\n      clear_requester();\n      print_string("\\nLeave the game?\\n\\nYes\\nNo");\n      set_valid_choices(g_text_row - 1,g_text_row);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key)) {\n        clear_requester();\n        for (key = 1; key < 7; key++) {\n          save_party_members(key);\n        }\n        return TRUE;\n      }\n      goto LAB_0001a6b4;\n  case INPUT_PARTY_1:\n  case INPUT_PARTY_2:\n  case INPUT_PARTY_3:\n  case INPUT_PARTY_4:\n  case INPUT_PARTY_5:\n  case INPUT_PARTY_6:\n      if ((g_characters[g_party_slot_to_char[(ushort)(key - 0x30)]].status &\n          ST_EMPTY) == 0) {\n        view_character(key - 0x30);\n        show_guild_title();\n      }\n      goto LAB_0001a6b4;\n  case \'E\':\n  case INPUT_MENU_11:\n      clear_requester();\n      if ((g_characters[g_party_slot_to_char[1]].status &\n          (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0) {\n        return FALSE;\n      }\n      print_string("You must have a party to enter the city.");\n      prompt_continue();\n      goto LAB_0001a6b4;\n  case \'V\':\n      if (g_sound_enabled != false) {\n        wait_for_sound_driver();\n        g_sound_enabled = false;\n        goto LAB_0001a6b4;\n      }\n      g_sound_enabled = true;\n      if (g_song_active == false) goto LAB_0001a6b4;\n      start_bard_song((ushort)g_song_tune,g_song_arg);\n      goto LAB_0001a6b2;\n  case INPUT_ENCOUNTER:\n      g_scripted_fight = 0;\n      g_fixed_encounter = 0;\n      g_picture_set = PICSET_SEWERS;\n      g_dungeon_level = 7;\n      combat_round();\n      goto LAB_0001a6b4;\n  case \'Z\':\n      prompt_spell_target();\n      goto LAB_0001a6b4;\n  case INPUT_N:\n      reorder_marching_order();\n      goto LAB_0001a6b4;\n    }\n  } while( true );\n\n}',
     '{\n  /* Stack slots the routine reaches by address rather than by\n     name; the switch above left the frame open.  Each is given\n     room either side, because the code writes around it. */\n  short i;\n  BOOL16 retry;\n  short fhandle;\n  short n;\n  BT_INPUT answer;\n  short found;\n  short done;\n  byte fChecksumValue [2];\n  byte checksum;\n  BT_DIRENT *pEntry;\n  BT_DIRENT *pFound;\n  BT_INPUT key;\n  byte unused [8];\n  \n  g_characters[g_party_slot_to_char[0]].status = ST_EMPTY;\n  for (i = 0; i < 7; i++) {\n    g_characters[g_party_slot_to_char[i]].dwEffect_timer = 0;\n  }\n  clear_input_flag();\n  redraw_status_area();\n  show_guild_title();\n  if (g_fTamper_detected != FALSE) goto LAB_0001a6b4;\n  fhandle = open_file_with_disk_prompt("items",DISK_CHARACTER);\n  if (g_fGarth_stock_read != false) {\n    fChecksumValue[0] = 0;\n    for (i = 0; i < 0x80; i++) {\n      fChecksumValue[0] ^= g_saved_items[i];\n    }\n    for (i = 0; i < 0x80; i++) {\n      g_saved_items[i] ^= i ^ fChecksumValue[0];\n    }\n    do {\n                    /* long Fwrite(short handle, long count, void *buf)   [GEMDOS $40] */\n      if (0 <= Fwrite(fhandle, 0x80, g_saved_items)) break;\n    } while (disk_error_retry() == FALSE);\n    do {\n                    /* long Fwrite(short handle, long count, void *buf)   [GEMDOS $40] */\n      if (0 <= Fwrite(fhandle, 0x140, fChecksumValue)) break;\n    } while (disk_error_retry() == FALSE);\n    for (i = 0; i < 0x80; i++) {\n      g_saved_items[i] ^= i ^ fChecksumValue[0];\n    }\n  }\n  else {\n    checksum = 0;\n    do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n      if (0 <= Fread(fhandle, 0x80, g_saved_items)) break;\n    } while (disk_error_retry() == FALSE);\n    do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n      if (0 <= Fread(fhandle, 1, fChecksumValue)) break;\n    } while (disk_error_retry() == FALSE);\n    for (i = 0; i < 0x80; i++) {\n      g_saved_items[i] ^= i ^ fChecksumValue[0];\n    }\n    for (i = 0; i < 0x80; i++) {\n      checksum ^= g_saved_items[i];\n    }\n    if (fChecksumValue[0] != checksum) {\n      g_fTamper_detected = TRUE;\n    }\n    g_fGarth_stock_read = true;\n  }\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(fhandle);\nLAB_0001a6b2:\nLAB_0001a6b4:\n  clear_requester();\n  if (g_dir_count == 0) {\n    restore_mouse_form();\n    fhandle = open_file_with_disk_prompt("nmlst",DISK_CHARACTER);\n    n = 0;\n    while (n < 100) {\n      do {\n        if (0 <= Fread(fhandle, 0x11, ((char (*)[17])g_dir_entries)[g_dir_count])) break;\n      } while (disk_error_retry() == FALSE);\n      n++;\n      if (((char (*)[17])g_dir_entries)[g_dir_count][0] != \'\\0\') {\n        g_dir_count++;\n      }\n    }\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n    Fclose(fhandle);\n  }\n  print_string("Thou art in the Guild of Adventurers.");\n  g_text_row = 3;\n  print_string("\\nAdd member");\n  print_string("\\nRemove member");\n  print_string("\\nCreate a member");\n  print_string("\\nDelete a member");\n  print_string("\\nSave party");\n  print_string("\\nLeave game");\n  print_string("\\nEnter the city");\n  do {\n    set_valid_choices(4,10);\n    g_fGuild_menu = TRUE;\n    g_fMember_prompt = TRUE;\n    key = wait_for_input();\n    g_fMember_prompt = FALSE;\n    g_fGuild_menu = FALSE;\n    clear_valid_choices();\n    switch (key) {\n  case \'A\':\n  case INPUT_MENU_5:\n      guild_add_members();\n      goto LAB_0001a6b4;\n  case \'R\':\n  case INPUT_MENU_6:\n      remove_member_to_disk();\n      goto LAB_0001a6b4;\n  case \'C\':\n  case INPUT_MENU_7:\n      create_character();\n      goto LAB_0001a6b4;\n  case \'D\':\n  case INPUT_MENU_8:\n      delete_member_from_disk();\n      goto LAB_0001a6b4;\n  case INPUT_S:\n  case INPUT_MENU_9:\n      found = 0;\nLAB_0001a854:\n  if (found == 0) {\n    clear_requester();\n    if ((g_characters[g_party_slot_to_char[1]].status & ST_EMPTY) != 0) {\n      print_and_wait_continue("\\nThere is no party to save!");\n      goto LAB_0001a6b2;\n    }\n    print_string("\\nName to save party under?\\n");\n    pEntry = (BT_DIRENT *)input_string();\n    if (pEntry == (BT_DIRENT *)0x0) {\nLAB_0001a99c:\n      found = 1;\n    }\n    else {\n      pEntry->type = DIRENT_PARTY;\n      pEntry->pName[14] = \'\\0\';\n      pFound = find_dir_entry_by_name(pEntry->pName);\n      if ((pFound == (BT_DIRENT *)0x0) || (pFound->type != DIRENT_PARTY)) {\n        check_duplicate_name(pEntry);\n        goto LAB_0001a99c;\n      }\n      clear_requester();\n      print_string("That name is already in use.");\n      print_string("\\nDo you still want to use it?\\n\\nYes\\nNo");\n      set_valid_choices(g_text_row - 1,g_text_row);\n      done = 0;\n      while (done == 0) {\n        answer = wait_for_input();\n        clear_valid_choices();\n        if ((answer == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == answer)) {\n          done = 1;\n        }\n        if ((answer == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == answer)) {\n          done = 1;\n          found = 1;\n          check_duplicate_name(pEntry);\n        }\n      }\n    }\n    goto LAB_0001a854;\n  }\n  goto LAB_0001a6b4;\n  case \'L\':\n  case INPUT_MENU_10:\n      clear_requester();\n      print_string("\\nLeave the game?\\n\\nYes\\nNo");\n      set_valid_choices(g_text_row - 1,g_text_row);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key == INPUT_Y) || ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) == key)) {\n        clear_requester();\n        for (key = 1; key < 7; key++) {\n          save_party_members(key);\n        }\n        return TRUE;\n      }\n      goto LAB_0001a6b4;\n  case INPUT_PARTY_1:\n  case INPUT_PARTY_2:\n  case INPUT_PARTY_3:\n  case INPUT_PARTY_4:\n  case INPUT_PARTY_5:\n  case INPUT_PARTY_6:\n      if ((g_characters[g_party_slot_to_char[(ushort)(key - 0x30)]].status &\n          ST_EMPTY) == 0) {\n        view_character(key - 0x30);\n        show_guild_title();\n      }\n      goto LAB_0001a6b4;\n  case \'E\':\n  case INPUT_MENU_11:\n      clear_requester();\n      if ((g_characters[g_party_slot_to_char[1]].status &\n          (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0) {\n        return FALSE;\n      }\n      print_string("You must have a party to enter the city.");\n      prompt_continue();\n      goto LAB_0001a6b4;\n  case \'V\':\n      if (g_sound_enabled != false) {\n        wait_for_sound_driver();\n        g_sound_enabled = false;\n        goto LAB_0001a6b4;\n      }\n      g_sound_enabled = true;\n      if (g_song_active == false) goto LAB_0001a6b4;\n      start_bard_song((ushort)g_song_tune,g_song_arg);\n      goto LAB_0001a6b2;\n  case INPUT_ENCOUNTER:\n      g_scripted_fight = 0;\n      g_fixed_encounter = 0;\n      g_picture_set = PICSET_SEWERS;\n      g_dungeon_level = 7;\n      combat_round();\n      goto LAB_0001a6b4;\n  case \'Z\':\n      prompt_spell_target();\n      goto LAB_0001a6b4;\n  case INPUT_N:\n      reorder_marching_order();\n      goto LAB_0001a6b4;\n    }\n  } while( true );\n\n}'),

    # wait_for_input: seven slots. The BIOS key code is the one long and
    # leads the frame; the word after it carries the decoded key in the
    # keyboard branch and the hotspot in the mouse branch, whose live
    # ranges never meet. The tick counter is a ushort, both tick shifts
    # are recomputed rather than kept, and every probe -- the timer, the
    # party check, the mouse area, the AES event, the console poll -- is
    # called in its own condition. The upkeep flag is set once, tested
    # once, and cleared on the two encounter exits, where it can no
    # longer matter: the program stores it anyway.
    ('{\n  char left;\n  long mark;\n  short res;\n  uint secs;\n  BT_INPUT hot;\n  long keyCode;\n  ushort events;\n  BT_MOUSE_EVENT event;\n  BOOL8 expired;\n  ushort divisor;\n  short dragged;\n  short row;\n  short over;\n  BT_INPUT asciiKey;\n  \n  over = 0;\n  dragged = 0;\n  g_bInput_was_mouse = false;\nLAB_0001ca5c:\n  do {\n    do {\n      res = timer_expired();\n      if (res != 0) {\n        update_mouse_shape(g_nMouse_x,g_nMouse_y,(short)(char)g_fExploring);\n        divisor = 200;\n        keyCode = read_system_timer();\n        secs = keyCode / divisor;\n        if (g_tick != (secs & 0xffff)) {\n          g_tick = secs & 0xffff;\n          mark = g_tick >> 4;\n          if (((mark != g_last_poison_tick) && (g_last_poison_tick = mark, g_fPause_upkeep == 0))\n             && (g_fExploring != 0)) {\n            apply_poison_damage();\n            res = find_last_active_member();\n            if (res == 0) {\n              g_fExploring = 0;\n              party_wiped_out();\n              return INPUT_PARTY_WIPED;\n            }\n          }\n          mark = g_tick >> 5;\n          if ((mark != g_last_spell_tick) && (g_fPause_upkeep == 0)) {\n            g_last_spell_tick = mark;\n            if ((g_cSong_turns != 0) &&\n               (g_cSong_turns-- == 1)) {\n              stop_bard_song();\n            }\n            if (((g_cLight_turns != 0) && (g_cLight_turns != -1)) &&\n               (g_cLight_turns-- == 1)) {\n              close_panel(PANEL_LIGHT);\n            }\n            if (((g_cLevitation_turns != 0) && (g_cLevitation_turns != -1)) &&\n               (g_cLevitation_turns-- == 1)) {\n              close_panel(PANEL_LEVITATION);\n            }\n            if (((g_cCompass_turns != 0) && (g_cCompass_turns != -1)) &&\n               (g_cCompass_turns-- == 1)) {\n              close_panel(PANEL_COMPASS);\n            }\n            if (((g_cDetect_turns != 0) && (g_cDetect_turns != -1)) &&\n               (g_cDetect_turns-- == 1)) {\n              close_panel(PANEL_DETECT);\n            }\n            if (((g_cArmor_turns != 0) && (g_cArmor_turns != -1)) &&\n               (g_cArmor_turns-- == 1)) {\n              close_panel(PANEL_ARMOR);\n            }\n            if (g_fExploring != 0) {\n              if (((g_picture_set == PICSET_CITY) && (g_fNight == false)) ||\n                 (g_fSp_regen_square != false)) {\n                party_needs_sp_restore();\n              }\n              regen_spell_points_tick();\n              if ((g_fDamage_square != false) && (res = damage_party_by_level(), res == 0xff)) {\n                return INPUT_PARTY_WIPED;\n              }\n            }\n          }\n          if ((g_last_hour_tick != (g_tick >> 7 & 0xffffU)) &&\n             (g_last_hour_tick = g_tick >> 7 & 0xffff, g_fPause_upkeep == 0)) {\n            if (22 < g_hour++) {\n              g_hour = 0;\n            }\n            if ((g_hour < 6) || (18 < g_hour)) {\n              g_fNight = true;\n            }\n            else {\n              g_fNight = false;\n            }\n            if ((g_picture_set == PICSET_CITY) && (g_fExploring != 0)) {\n              g_dungeon_level = g_fNight;\n              apply_time_of_day_color();\n            }\n          }\n                    /* long Random(void)   [XBIOS $11] */\n          if ((g_fExploring != 0) &&\n             (((secs = Random(), (secs & 0x7f >> g_fNight) == 2 ||\n               (g_fTamper_detected != FALSE)) && (over == 0)))) {\n            return INPUT_ENCOUNTER;\n          }\n                    /* long Random(void)   [XBIOS $11] */\n          if (((g_fExploring != 0) && (secs = Random(), (secs & 0xff) == 2)) &&\n             (over == 0)) {\n            return INPUT_ENCOUNTER_ALT;\n          }\n        }\n      }\n      res = mouse_in_area();\n      if ((res != 0) && (dragged != 0)) {\n        hot = find_menu_hotspot(g_hotspots,g_nMouse_x,g_nMouse_y);\n        if ((hot < INPUT_PARTY_1) || (INPUT_PARTY_6 < hot)) {\n          if (over != 0) {\n            if (dragged != over) {\n              get_cast_row_elements(over);\n            }\n            over = 0;\n          }\n        }\n        else {\n          if ((g_fExploring == 0) && (g_fGuild_menu == 0)) {\n            if ((BT_INPUT)(hot - 0x2f) == dragged) {\nLAB_0001ce7a:\n              row = hot - 0x2f;\n              set_cast_row_color(row);\n            }\n            else {\n              get_cast_row_elements(dragged);\n            }\n          }\n          else {\n            if ((BT_INPUT)(hot - 0x2f) == over) goto LAB_0001cecc;\n            if (dragged != over) {\n              get_cast_row_elements(over);\n            }\n            if ((g_characters[g_party_slot_to_char[(ushort)(hot - 0x30)]].status &\n                ST_EMPTY) == 0) goto LAB_0001ce7a;\n          }\n          row = hot - 0x2f;\n          over = row;\n        }\n      }\nLAB_0001cecc:\n                    /* long Bconstat(short dev)   [BIOS $01] */\n      keyCode = Bconstat(2);\n      if (keyCode != 0) {\n                    /* long Bconin(short dev)   [BIOS $02] */\n        keyCode = Bconin(2);\n        asciiKey = (BT_INPUT)keyCode;\n        if (asciiKey == INPUT_NONE) {\n          asciiKey = (BT_INPUT)((uint)keyCode >> 0x10) | 0x1000;\n        }\n        else if ((0x60 < asciiKey) && (asciiKey < 0x7b)) {\n          asciiKey -= 0x20;\n        }\n        if (dragged != 0) {\n          get_cast_row_elements(dragged);\n        }\n        if (over != 0) {\n          get_cast_row_elements(over);\n          return asciiKey;\n        }\n        return asciiKey;\n      }\n      if (((g_fList_window != 0) || (g_fSlider_dialog != 0)) &&\n         (events = evnt_multi(0x30,0,0,0,0,0,0,0,0,0,0,0,0,0,g_aes_msgbuf,0x23,0,&g_evnt_mx,\n                             &g_evnt_my,&g_evnt_scratch,&g_evnt_scratch,&g_evnt_kstate,\n                             &g_evnt_scratch), (events & 0x10) != 0)) {\n        if ((g_aes_msgbuf[0] == 0x1a) || (g_aes_msgbuf[0] == 0x19)) {\n          g_wind_msg_arg = g_aes_msgbuf[4];\n          return INPUT_WIND_MSG;\n        }\n        if (g_aes_msgbuf[0] == 0x18) {\n          g_wind_msg_arg = -1 - g_aes_msgbuf[4];\n          return INPUT_WIND_MSG;\n        }\n      }\n      event = poll_mouse_buttons();\n    } while (event == MOUSE_NONE);\n    if (event == MOUSE_LEFT_DOWN) {\n      update_mouse_shape(g_nMouse_x,g_nMouse_y,(short)(char)g_fExploring);\n      if ((g_cursor == CURSOR_ARROW) && (g_fSlider_dialog == 0)) {\n        return INPUT_MOUSE_MOVED;\n      }\n      g_click_x = g_nMouse_x;\n      g_click_y = g_nMouse_y;\n      hot = find_menu_hotspot(g_hotspots,g_nMouse_x,g_nMouse_y);\n      if (((hot < INPUT_PARTY_1) || (INPUT_PARTY_6 < hot)) || (g_fModal_dialog != FALSE)) {\n        if (hot != INPUT_WIND_MSG) {\n          g_bInput_was_mouse = true;\n          return hot;\n        }\n      }\n      else {\n        dragged = hot - 0x2f;\n        set_cast_row_color(dragged);\n        over = dragged;\n      }\n      goto LAB_0001ca5c;\n    }\n    if ((event == MOUSE_LEFT_UP) && (dragged != 0)) {\n      if (over == 0) {\n        if (dragged == 0) goto LAB_0001ca5c;\n        get_cast_row_elements(dragged);\n      }\n      else {\n        if (dragged == over) {\n          get_cast_row_elements(dragged);\n          g_bInput_was_mouse = true;\n          return over + 0x2f;\n        }\n        if ((g_fExploring != 0) || (g_fGuild_menu != 0)) {\n          move_party_member(dragged - 1,over - 1);\n          over = 0;\n        }\n      }\n      dragged = 0;\n      goto LAB_0001ca5c;\n    }\n    if (event == MOUSE_RIGHT_DOWN) {\n      if (dragged != 0) {\n        get_cast_row_elements(dragged);\n      }\n      if (over != 0) {\n        get_cast_row_elements(over);\n      }\n      if (g_fExploring != 0) {\n        g_fExploring = 0;\n        hot = speed_slider_dialog();\n        if (hot != INPUT_NONE) {\n          return hot;\n        }\n      }\n      return 0x11b;\n    }\n  } while( true );\n}',
     '{\n  long keyCode;\n  /* the keyboard branch and the mouse branch never overlap, so one word\n     carries the decoded key and then the hotspot under the pointer */\n  BT_INPUT hot;\n  short over;\n  ushort secs;\n  short dragged;\n  short expired;\n  BT_MOUSE_EVENT event;\n  \n  expired = 1;\n  over = 0;\n  dragged = 0;\n  g_bInput_was_mouse = false;\nLAB_0001ca5c:\n  do {\n    do {\n      if (((timer_expired()) != 0) && (expired != 0)) {\n        update_mouse_shape(g_nMouse_x,g_nMouse_y,(short)(char)g_fExploring);\n        secs = (read_system_timer()) / 200;\n        if (g_tick != secs) {\n          g_tick = secs;\n          if ((((g_tick >> 4) != g_last_poison_tick) &&\n              (g_last_poison_tick = g_tick >> 4, g_fPause_upkeep == 0)) &&\n             (g_fExploring != 0)) {\n            apply_poison_damage();\n            if ((find_last_active_member()) == 0) {\n              g_fExploring = 0;\n              party_wiped_out();\n              return INPUT_PARTY_WIPED;\n            }\n          }\n          if (((g_tick >> 5) != g_last_spell_tick) && (g_fPause_upkeep == 0)) {\n            g_last_spell_tick = g_tick >> 5;\n            if ((g_cSong_turns != 0) &&\n               (g_cSong_turns-- == 1)) {\n              stop_bard_song();\n            }\n            if (((g_cLight_turns != 0) && (g_cLight_turns != 0xff)) &&\n               (g_cLight_turns-- == 1)) {\n              close_panel(PANEL_LIGHT);\n            }\n            if (((g_cLevitation_turns != 0) && (g_cLevitation_turns != 0xff)) &&\n               (g_cLevitation_turns-- == 1)) {\n              close_panel(PANEL_LEVITATION);\n            }\n            if (((g_cCompass_turns != 0) && (g_cCompass_turns != 0xff)) &&\n               (g_cCompass_turns-- == 1)) {\n              close_panel(PANEL_COMPASS);\n            }\n            if (((g_cDetect_turns != 0) && (g_cDetect_turns != 0xff)) &&\n               (g_cDetect_turns-- == 1)) {\n              close_panel(PANEL_DETECT);\n            }\n            if (((g_cArmor_turns != 0) && (g_cArmor_turns != 0xff)) &&\n               (g_cArmor_turns-- == 1)) {\n              close_panel(PANEL_ARMOR);\n            }\n            if (g_fExploring != 0) {\n              if (((g_picture_set == PICSET_CITY) && (g_fNight == false)) ||\n                 (g_fSp_regen_square != false)) {\n                party_needs_sp_restore();\n              }\n              regen_spell_points_tick();\n              if ((g_fDamage_square != false) && ((damage_party_by_level()) == 0xff)) {\n                return INPUT_PARTY_WIPED;\n              }\n            }\n          }\n          if ((g_last_hour_tick != (g_tick >> 7 & 0xffffU)) &&\n             (g_last_hour_tick = g_tick >> 7 & 0xffff, g_fPause_upkeep == 0)) {\n            if (22 < g_hour++) {\n              g_hour = 0;\n            }\n            if ((g_hour < 6) || (18 < g_hour)) {\n              g_fNight = true;\n            }\n            else {\n              g_fNight = false;\n            }\n            if ((g_picture_set == PICSET_CITY) && (g_fExploring != 0)) {\n              g_dungeon_level = g_fNight;\n              apply_time_of_day_color();\n            }\n          }\n                    /* long Random(void)   [XBIOS $11] */\n          if ((g_fExploring != 0) &&\n             (((secs = Random(), (secs & 0x7f >> g_fNight) == 2 ||\n               (g_fTamper_detected != FALSE)) && (over == 0)))) {\n            expired = 0;\n            return INPUT_ENCOUNTER;\n          }\n                    /* long Random(void)   [XBIOS $11] */\n          if (((g_fExploring != 0) && (secs = Random(), (secs & 0xff) == 2)) &&\n             (over == 0)) {\n            expired = 0;\n            return INPUT_ENCOUNTER_ALT;\n          }\n        }\n      }\n      if (((mouse_in_area()) != 0) && (dragged != 0)) {\n        hot = find_menu_hotspot(g_hotspots,g_nMouse_x,g_nMouse_y);\n        if ((hot < INPUT_PARTY_1) || (INPUT_PARTY_6 < hot)) {\n          if (over != 0) {\n            if (dragged != over) {\n              get_cast_row_elements(over);\n            }\n            over = 0;\n          }\n        }\n        else {\n          if ((g_fExploring == 0) && (g_fGuild_menu == 0)) {\n            if ((BT_INPUT)(hot - 0x2f) == dragged) {\nLAB_0001ce7a:\n              set_cast_row_color(hot - 0x2f);\n            }\n            else {\n              get_cast_row_elements(dragged);\n            }\n          }\n          else {\n            if ((BT_INPUT)(hot - 0x2f) == over) goto LAB_0001cecc;\n            if (dragged != over) {\n              get_cast_row_elements(over);\n            }\n            if ((g_characters[g_party_slot_to_char[(ushort)(hot - 0x30)]].status &\n                ST_EMPTY) == 0) goto LAB_0001ce7a;\n          }\n          over = hot - 0x2f;\n        }\n      }\nLAB_0001cecc:\n                    /* long Bconstat(short dev)   [BIOS $01] */\n      if ((Bconstat(2)) != 0) {\n                    /* long Bconin(short dev)   [BIOS $02] */\n        keyCode = Bconin(2);\n        hot = (BT_INPUT)keyCode;\n        if (hot == INPUT_NONE) {\n          hot = (BT_INPUT)((uint)keyCode >> 0x10) | 0x1000;\n        }\n        else if ((0x60 < hot) && (hot < 0x7b)) {\n          hot -= 0x20;\n        }\n        if (dragged != 0) {\n          get_cast_row_elements(dragged);\n        }\n        if (over != 0) {\n          get_cast_row_elements(over);\n          return hot;\n        }\n        return hot;\n      }\n      if (((g_fList_window != 0) || (g_fSlider_dialog != 0)) &&\n         (((evnt_multi(0x30,0,0,0,0,0,0,0,0,0,0,0,0,0,g_aes_msgbuf,0x23,0,&g_evnt_mx,\n                       &g_evnt_my,&g_evnt_scratch,&g_evnt_scratch,&g_evnt_kstate,\n                       &g_evnt_scratch)) & 0x10) != 0)) {\n        if ((g_aes_msgbuf[0] == 0x1a) || (g_aes_msgbuf[0] == 0x19)) {\n          g_wind_msg_arg = g_aes_msgbuf[4];\n          return INPUT_WIND_MSG;\n        }\n        if (g_aes_msgbuf[0] == 0x18) {\n          g_wind_msg_arg = -1 - g_aes_msgbuf[4];\n          return INPUT_WIND_MSG;\n        }\n      }\n      event = poll_mouse_buttons();\n    } while (event == MOUSE_NONE);\n    if (event == MOUSE_LEFT_DOWN) {\n      update_mouse_shape(g_nMouse_x,g_nMouse_y,(short)(char)g_fExploring);\n      if ((g_cursor == CURSOR_ARROW) && (g_fSlider_dialog == 0)) {\n        return INPUT_MOUSE_MOVED;\n      }\n      g_click_x = g_nMouse_x;\n      g_click_y = g_nMouse_y;\n      hot = find_menu_hotspot(g_hotspots,g_nMouse_x,g_nMouse_y);\n      if (((hot < INPUT_PARTY_1) || (INPUT_PARTY_6 < hot)) || (g_fModal_dialog != FALSE)) {\n        if (hot != INPUT_WIND_MSG) {\n          g_bInput_was_mouse = true;\n          return hot;\n        }\n      }\n      else {\n        dragged = hot - 0x2f;\n        set_cast_row_color(dragged);\n        over = dragged;\n      }\n      goto LAB_0001ca5c;\n    }\n    if ((event == MOUSE_LEFT_UP) && (dragged != 0)) {\n      if (over == 0) {\n        if (dragged == 0) goto LAB_0001ca5c;\n        get_cast_row_elements(dragged);\n      }\n      else {\n        if (dragged == over) {\n          get_cast_row_elements(dragged);\n          g_bInput_was_mouse = true;\n          return over + 0x2f;\n        }\n        if ((g_fExploring != 0) || (g_fGuild_menu != 0)) {\n          move_party_member(dragged - 1,over - 1);\n          over = 0;\n        }\n      }\n      dragged = 0;\n      goto LAB_0001ca5c;\n    }\n    if (event == MOUSE_RIGHT_DOWN) {\n      if (dragged != 0) {\n        get_cast_row_elements(dragged);\n      }\n      if (over != 0) {\n        get_cast_row_elements(over);\n      }\n      if (g_fExploring != 0) {\n        g_fExploring = 0;\n        hot = speed_slider_dialog();\n        if (hot != INPUT_NONE) {\n          return hot;\n        }\n      }\n      return 0x11b;\n    }\n  } while( true );\n}'),

    # temple_healing: four slots in the order key, ailment, payer, cost.
    # The party digit is subtracted from the key in place, and the seven
    # status tests run as one flat chain in the order the program checks
    # them, so their seven constants share a single store into the
    # ailment word rather than nesting into an else pyramid.
    ('{\n  uint cost;\n  short payer;\n  short ailment;\n  BT_INPUT key;\n  \n  get_temple_name(a1,a2);\nLAB_000230c6:\n  clear_requester();\n  print_string("Welcome, oh weary ones, to our humble temple. Who needeth healing?");\n  do {\n    g_text_row = 10;\n    print_string("~\\n     (EXIT)   ");\n    set_valid_choices(0xb,0xb);\n    g_fMember_prompt = TRUE;\n    key = wait_for_input();\n    g_fMember_prompt = FALSE;\n    clear_valid_choices();\n    if ((key == 0x45) || (key == INPUT_MENU_12)) {\n      return 0;\n    }\n  } while ((((short)key < 0x31) || (0x36 < (short)key)) ||\n          (key = key - 0x30,\n          (g_characters[g_party_slot_to_char[(short)key]].status & ST_EMPTY) != 0\n          ));\n  do {\n    clear_requester();\n    pick_party_member(key);\n    ailment = 0;\n    if ((g_characters[g_party_slot_to_char[(short)key]].status & ST_DEAD) == 0) {\n      if ((g_characters[g_party_slot_to_char[(short)key]].status & ST_OLD) == 0)\n      {\n        if ((g_characters[g_party_slot_to_char[(short)key]].status & ST_POISONED)\n            == 0) {\n          if ((g_characters[g_party_slot_to_char[(short)key]].status & ST_STONED)\n              == 0) {\n            if ((g_characters[g_party_slot_to_char[(short)key]].status &\n                ST_PARALYSED) == 0) {\n              if ((g_characters[g_party_slot_to_char[(short)key]].status &\n                  ST_POSSESSED) == 0) {\n                if ((g_characters[g_party_slot_to_char[(short)key]].status &\n                    ST_INSANE) != 0) {\n                  ailment = 7;\n                }\n              }\n              else {\n                ailment = 1;\n              }\n            }\n            else {\n              ailment = 5;\n            }\n          }\n          else {\n            ailment = 4;\n          }\n        }\n        else {\n          ailment = 6;\n        }\n      }\n      else {\n        ailment = 2;\n      }\n    }\n    else {\n      ailment = 3;\n    }\n    if (ailment == 0) goto LAB_000235b4;\n    print_string(" is in bad shape, indeed. It will cost ");\n    cost = (uint)g_characters[g_party_slot_to_char[(short)key]].wLevel;\n    if (cost < 0xd) {\n      cost = (long)g_temple_price[ailment] * cost;\n    }\n    else {\n      cost = (uint)(short)(g_temple_price[ailment] * 0xd);\n    }\n    print_number(cost,0);\n    print_string(" in gold. Who will pay?");\n    payer = prompt_cancel();\n    if (payer == 0) goto LAB_000230c6;\n    if (cost <= g_characters[g_party_slot_to_char[payer]].dwGold) break;\nLAB_00023362:\n    g_text_row = 10;\n    clear_requester();\n    print_string("~\\nNot enough gold.   ");\n    scroll_delay(4);\n  } while( true );\n  g_characters[g_party_slot_to_char[payer]].dwGold =\n       g_characters[g_party_slot_to_char[payer]].dwGold - cost;\n  if (ailment == 2) {\n    g_characters[g_party_slot_to_char[(short)key]].wSt =\n         g_characters[g_party_slot_to_char[(short)key]].wSt_base;\n    g_characters[g_party_slot_to_char[(short)key]].wIq =\n         g_characters[g_party_slot_to_char[(short)key]].wIq_base;\n    g_characters[g_party_slot_to_char[(short)key]].wDx =\n         g_characters[g_party_slot_to_char[(short)key]].wDx_base;\n    g_characters[g_party_slot_to_char[(short)key]].wCn =\n         g_characters[g_party_slot_to_char[(short)key]].wCn_base;\n    g_characters[g_party_slot_to_char[(short)key]].wLk =\n         g_characters[g_party_slot_to_char[(short)key]].wLk_base;\n  }\n  else if (ailment == 6) {\n    g_characters[g_party_slot_to_char[(short)key]].wIsHostile = 0;\n  }\n  if (g_characters[g_party_slot_to_char[(short)key]].nHp == 0) {\n    g_characters[g_party_slot_to_char[(short)key]].nHp = 1;\n  }\n  if (ailment == 3) {\n    g_characters[g_party_slot_to_char[(short)key]].status =\n         g_characters[g_party_slot_to_char[(short)key]].status & ~ST_DEAD;\n  }\n  else {\n    g_characters[g_party_slot_to_char[(short)key]].status = 0;\n  }\nLAB_00023576:\n  clear_requester();\n  print_string("\\n\\nThe priests lay hands on him...\\n\\n");\n  play_chant_sample();\n  print_string("...and he is healed!");\n  redraw_status_area();\nLAB_000235a4:\n  scroll_delay(4);\n  goto LAB_000230c6;\nLAB_000235b4:\n  if (g_characters[g_party_slot_to_char[(short)key]].wLevel ==\n      g_characters[g_party_slot_to_char[(short)key]].wLevel_base)\n  goto LAB_00023726;\n    print_string(" has been drained of life force. It will cost ");\n    cost = (uint)g_characters[g_party_slot_to_char[(short)key]].wLevel;\n    if (cost < 0xd) {\n      cost = (long)g_temple_rate * cost;\n    }\n    else {\n      cost = (uint)(short)(g_temple_rate * 0xd);\n    }\n    print_number(cost,0);\n    print_string(" in gold. Who will pay?");\n    payer = prompt_cancel();\n    if (payer == 0) goto LAB_000230c6;\n    if (g_characters[g_party_slot_to_char[payer]].dwGold < cost)\n    goto LAB_00023362;\n      g_characters[g_party_slot_to_char[payer]].dwGold =\n           g_characters[g_party_slot_to_char[payer]].dwGold - cost;\n      g_characters[g_party_slot_to_char[(short)key]].wLevel =\n           g_characters[g_party_slot_to_char[(short)key]].wLevel_base;\n      restore_level_xp(key);\n      g_characters[g_party_slot_to_char[(short)key]].dwExperience =\n           g_number_acc;\n      goto LAB_00023576;\nLAB_00023726:\n    cost = ((long)g_characters[g_party_slot_to_char[(short)key]].\n                         nHp_max -\n                    (long)g_characters[g_party_slot_to_char[(short)key]].nHp) * 10;\n    if (cost == 0) {\n      print_string(" does not require any healing.");\n      goto LAB_000235a4;\n    }\n    print_string(" has wounds which need tending. It will cost ");\n    print_number(cost,0);\n    print_string(" in gold. Who will pay?");\n    payer = prompt_cancel();\n    if (payer == 0) goto LAB_000230c6;\n    if (g_characters[g_party_slot_to_char[payer]].dwGold < cost)\n    goto LAB_00023362;\n      g_characters[g_party_slot_to_char[payer]].dwGold =\n           g_characters[g_party_slot_to_char[payer]].dwGold - cost;\n      g_characters[g_party_slot_to_char[(short)key]].nHp =\n           g_characters[g_party_slot_to_char[(short)key]].nHp_max;\n      goto LAB_00023576;\n}',
     '{\n  short key;\n  short ailment;\n  short payer;\n  long cost;\n  \n  get_temple_name(a1,a2);\nLAB_000230c6:\n  clear_requester();\n  print_string("Welcome, oh weary ones, to our humble temple. Who needeth healing?");\n  do {\n    g_text_row = 10;\n    print_string("~\\n     (EXIT)   ");\n    set_valid_choices(0xb,0xb);\n    g_fMember_prompt = TRUE;\n    key = wait_for_input();\n    g_fMember_prompt = FALSE;\n    clear_valid_choices();\n    if ((key == 0x45) || (key == INPUT_MENU_12)) {\n      return 0;\n    }\n  } while ((((short)key < 0x31) || (0x36 < (short)key)) ||\n          (key -= 0x30,\n          (g_characters[g_party_slot_to_char[key]].status & ST_EMPTY) != 0));\n  do {\n    clear_requester();\n    pick_party_member(key);\n    ailment = 0;\n    if ((g_characters[g_party_slot_to_char[key]].status & ST_DEAD) != 0) {\n      ailment = 3;\n    }\n    else if ((g_characters[g_party_slot_to_char[key]].status & ST_OLD) != 0) {\n      ailment = 2;\n    }\n    else if ((g_characters[g_party_slot_to_char[key]].status & ST_POISONED) != 0) {\n      ailment = 6;\n    }\n    else if ((g_characters[g_party_slot_to_char[key]].status & ST_STONED) != 0) {\n      ailment = 4;\n    }\n    else if ((g_characters[g_party_slot_to_char[key]].status & ST_PARALYSED) != 0) {\n      ailment = 5;\n    }\n    else if ((g_characters[g_party_slot_to_char[key]].status & ST_POSSESSED) != 0) {\n      ailment = 1;\n    }\n    else if ((g_characters[g_party_slot_to_char[key]].status & ST_INSANE) != 0) {\n      ailment = 7;\n    }\n    if (ailment == 0) goto LAB_000235b4;\n    print_string(" is in bad shape, indeed. It will cost ");\n    if ((cost = g_characters[g_party_slot_to_char[key]].wLevel) < 0xd) {\n      cost = (long)g_temple_price[ailment] * cost;\n    }\n    else {\n      cost = g_temple_price[ailment] * 0xd;\n    }\n    print_number(cost,0);\n    print_string(" in gold. Who will pay?");\n    if ((payer = prompt_cancel()) == 0) goto LAB_000230c6;\n    if (g_characters[g_party_slot_to_char[payer]].dwGold >= cost) break;\nLAB_00023362:\n    g_text_row = 10;\n    clear_requester();\n    print_string("~\\nNot enough gold.   ");\n    scroll_delay(4);\n  } while( true );\n  g_characters[g_party_slot_to_char[payer]].dwGold -= cost;\n  if (ailment == 2) {\n    g_characters[g_party_slot_to_char[key]].wSt =\n         g_characters[g_party_slot_to_char[key]].wSt_base;\n    g_characters[g_party_slot_to_char[key]].wIq =\n         g_characters[g_party_slot_to_char[key]].wIq_base;\n    g_characters[g_party_slot_to_char[key]].wDx =\n         g_characters[g_party_slot_to_char[key]].wDx_base;\n    g_characters[g_party_slot_to_char[key]].wCn =\n         g_characters[g_party_slot_to_char[key]].wCn_base;\n    g_characters[g_party_slot_to_char[key]].wLk =\n         g_characters[g_party_slot_to_char[key]].wLk_base;\n  }\n  else if (ailment == 6) {\n    g_characters[g_party_slot_to_char[key]].wIsHostile = 0;\n  }\n  if (g_characters[g_party_slot_to_char[key]].nHp == 0) {\n    g_characters[g_party_slot_to_char[key]].nHp = 1;\n  }\n  if (ailment == 3) {\n    g_characters[g_party_slot_to_char[key]].status &= ~ST_DEAD;\n  }\n  else {\n    g_characters[g_party_slot_to_char[key]].status = 0;\n  }\nLAB_00023576:\n  clear_requester();\n  print_string("\\n\\nThe priests lay hands on him...\\n\\n");\n  play_chant_sample();\n  print_string("...and he is healed!");\n  redraw_status_area();\nLAB_000235a4:\n  scroll_delay(4);\n  goto LAB_000230c6;\nLAB_000235b4:\n  if (g_characters[g_party_slot_to_char[key]].wLevel ==\n      g_characters[g_party_slot_to_char[key]].wLevel_base)\n  goto LAB_00023726;\n    print_string(" has been drained of life force. It will cost ");\n    if ((cost = g_characters[g_party_slot_to_char[key]].wLevel) < 0xd) {\n      cost = (long)g_temple_rate * cost;\n    }\n    else {\n      cost = g_temple_rate * 0xd;\n    }\n    print_number(cost,0);\n    print_string(" in gold. Who will pay?");\n    if ((payer = prompt_cancel()) == 0) goto LAB_000230c6;\n    if (g_characters[g_party_slot_to_char[payer]].dwGold < cost)\n    goto LAB_00023362;\n      g_characters[g_party_slot_to_char[payer]].dwGold -= cost;\n      g_characters[g_party_slot_to_char[key]].wLevel =\n           g_characters[g_party_slot_to_char[key]].wLevel_base;\n      restore_level_xp(key);\n      g_characters[g_party_slot_to_char[key]].dwExperience =\n           g_number_acc;\n      goto LAB_00023576;\nLAB_00023726:\n    cost = ((long)g_characters[g_party_slot_to_char[key]].\n                         nHp_max -\n                    (long)g_characters[g_party_slot_to_char[key]].nHp) * 10;\n    if (cost == 0) goto LAB_00023790;\n    print_string(" has wounds which need tending. It will cost ");\n    print_number(cost,0);\n    print_string(" in gold. Who will pay?");\n    if ((payer = prompt_cancel()) == 0) goto LAB_000230c6;\n    if (g_characters[g_party_slot_to_char[payer]].dwGold < cost)\n    goto LAB_00023362;\n      g_characters[g_party_slot_to_char[payer]].dwGold -= cost;\n      g_characters[g_party_slot_to_char[key]].nHp =\n           g_characters[g_party_slot_to_char[key]].nHp_max;\n      goto LAB_00023576;\nLAB_00023790:\n  print_string(" does not require any healing.");\n  goto LAB_000235a4;\n}'),

    # tavern: six slots. The row parameter is turned into 29 minus itself
    # once, at the top, and read back from the stack everywhere after;
    # the drinker and the tipper share one word whose store flags are the
    # cancel test; and the menu row becomes the first drink's row, so the
    # decompiler's last_row is just that plus five folded into the two
    # menu-code constants. Gold and the drink timer change in place, and
    # the price and key tables are read as signed bytes.
    ('{\n  char *pcMsg;\n  ushort first_row;\n  BT_INPUT key;\n  /* menu_row is the original\'s scratch slot: the menu\'s text row while\n     the drink is chosen, and then the party member who is buying. */\n  ushort menu_row;\n  ushort last_row;\n  short slot;\n  short drink;\n  short nDrinks;\n  uint amount;\n  \nLAB_00021ee6:\n  load_bpics(BPIC_TAVERN);\n  get_tavern_name(29 - row);\nLAB_00021efe:\n  do {\n    do {\n      do {\n        clear_requester();\n        print_string("Hail, travelers! Step to the bar and I\\\'ll draw you a tankard.");\n        print_string("\\n\\nYou can:\\nOrder a drink\\nTalk to barkeep");\n        menu_row = g_text_row;\n        while( true ) {\n          while( true ) {\n            set_valid_choices(menu_row - 1,menu_row);\n            g_text_row = 10;\n            print_string("~\\n     (EXIT)   ");\n            set_valid_choices(0xb,0xb);\n            key = wait_for_input();\n            clear_valid_choices();\n            if (((short)key < 0x31) || (0x36 < (short)key)) break;\n            if ((g_characters[g_party_slot_to_char[(short)(key - 0x30)]].status &\n                ST_EMPTY) == 0) {\n              view_character(key - 0x30);\n              goto LAB_00021ee6;\n            }\n          }\n          if ((key == 0x4f) || ((BT_INPUT)(menu_row + INPUT_ENCOUNTER_ALT) == key)) {\n            clear_requester();\n            print_string("Who will drink?");\n            menu_row = prompt_cancel();\n            if ((menu_row != 0) &&\n               ((g_characters[g_party_slot_to_char[(short)menu_row]].status &\n                (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0)) {\n              clear_requester();\n              print_string("Seat thyself, ");\n              pick_party_member(menu_row);\n              print_string(". We\\\'ve got...\\nAle\\nBeer\\nMead\\nFoul spirits\\nGinger Ale\\n");\n              if (((short)(29 - row) == 5) && (col == 28)) {\n                nDrinks = 6;\n                print_string("Wine");\n              }\n              else {\n                nDrinks = 5;\n              }\n              last_row = g_text_row;\n              first_row = last_row - 5;\n              print_string("\\n\\nWhat\\\'ll it be?");\n              set_valid_choices(first_row,(first_row + nDrinks) - 1);\n              g_text_row = 10;\n              print_string("~\\n    (CANCEL)");\n              set_valid_choices(0xb,0xb);\n              key = wait_for_input();\n              clear_valid_choices();\n              if (((short)key < (short)(last_row + 0x109)) || ((short)(last_row + 0x10e) < (short)key)\n                 ) {\n                drink = 0;\n                while ((drink < nDrinks && ((short)(char)g_tavern_keys[drink] != key))) {\n                  drink++;\n                }\n              }\n              else {\n                drink = (key - INPUT_MENU_1) - first_row;\n              }\n              if (drink < nDrinks) {\n                clear_requester();\n                if (g_characters[g_party_slot_to_char[(short)menu_row]].dwGold <\n                    (uint)(short)(char)g_tavern_rows[drink]) {\n                  pcMsg = "~\\nNot enough gold.   ";\n                  goto LAB_00022208;\n                }\n                g_characters[g_party_slot_to_char[(short)menu_row]].dwGold =\n                     g_characters[g_party_slot_to_char[(short)menu_row]].dwGold -\n                     (long)(short)(char)g_tavern_rows[drink];\n                if (drink == 3) {\n                    /* drink 3, \'F\' -- Foul spirits.  "You don\'t feel too well."  No effect timer\n                       and no song refill: the gold is simply gone. */\n                  print_string("You don\\\'t feel too well.");\n                }\n                else {\n                  if (drink == 4) {\n                    /* drink 4, \'G\' -- Ginger Ale.  "The girls in the tavern are not impressed."\n                       Also does nothing but cost. */\n                    pcMsg = "The girls in the tavern are not impressed.";\n                    goto LAB_00022208;\n                  }\n                  if (drink == 5) {\n                    /* drink 5, \'W\' -- Wine, and the way into the sewers.  "Go down to the cellar\n                       and pick out a bottle", then g_dungeon_number 1, PICSET_SEWERS and return 3.\n                       \n                       The Wine line is only printed when (29 - row) is 5 and the column is 28 --\n                       the Scarlet Bard, and nowhere else.  Every other tavern offers five drinks.\n                        */\n                    print_string(\n                                "The barkeep says, \\"Go down to the cellar and pick out a bottle.\\""\n                                );\n                    prompt_continue();\n                    g_dungeon_number = 1;\n                    g_picture_set = PICSET_SEWERS;\n                    return CITY_DUNGEON;\n                  }\n                    /* drinks 0 to 2, \'A\' \'B\' \'M\' -- Ale, Beer, Mead.  "Not bad!!", and\n                       dwEffect_timer goes up by 10.  A bard past 20 gets "You\'ve had a few too\n                       many" and, if he is the one playing, music_set_deep_vibrato -- the drink\n                       audibly changes the tune.\n                       \n                       Any drink at all refills a bard\'s wSongs_left to his level, this one\n                       included. */\n                  print_string("Not bad!!");\n                  g_characters[g_party_slot_to_char[(short)menu_row]].dwEffect_timer =\n                       g_characters[g_party_slot_to_char[(short)menu_row]].\n                       dwEffect_timer + 10;\n                  if ((g_characters[g_party_slot_to_char[(short)menu_row]].cls ==\n                       CLASS_BARD) &&\n                     (0x14 < (long)g_characters[g_party_slot_to_char[(short)menu_row]].\n                                  dwEffect_timer)) {\n                    print_string("\\nYou\\\'ve had a few too many.");\n                    print_string("  Hope it doesn\\\'t affect your playing.");\n                    if ((g_song_active != false) && (menu_row == g_song_bard_slot)) {\n                      music_set_deep_vibrato();\n                    }\n                  }\n                }\n                if (g_characters[g_party_slot_to_char[(short)menu_row]].cls ==\n                    CLASS_BARD) {\n                  g_characters[g_party_slot_to_char[(short)menu_row]].wSongs_left =\n                       g_characters[g_party_slot_to_char[(short)menu_row]].wLevel;\n                }\n                goto LAB_00022210;\n              }\n            }\n            goto LAB_00021efe;\n          }\n          if ((key == INPUT_T) || ((BT_INPUT)(menu_row + INPUT_MENU_1) == key)) break;\n          if ((key == 0x45) || (key == INPUT_MENU_12)) {\n            return CITY_STAY;\n          }\n        }\n        clear_requester();\n        print_string("Who will talk to the barkeep?");\n        slot = prompt_cancel();\n      } while ((slot == 0) ||\n              ((g_characters[g_party_slot_to_char[slot]].status &\n               (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0));\n      clear_requester();\n      print_string("\\"Talk ain\\\'t cheap,\\" the barkeep says.\\n\\nHow much will you tip him?\\n");\n      amount = input_number();\n    } while (amount == 0);\n    if (g_characters[g_party_slot_to_char[slot]].dwGold < amount) {\n      pcMsg = "\\nYou don\'t have that much gold.";\nLAB_00022208:\n      print_string(pcMsg);\nLAB_00022210:\n      scroll_delay(5);\n      goto LAB_00021efe;\n    }\n    g_characters[g_party_slot_to_char[slot]].dwGold =\n         g_characters[g_party_slot_to_char[slot]].dwGold - amount;\n    if (amount == 0) {\n      pcMsg = "\\"Money talks, buddy,\\" he says.";\n      goto LAB_00022208;\n    }\n                    /* The tip decides which of g_apszBarkeep_hints he gives: under 200 hint 0,\n                       under 300 hint 1, under 400 hint 2, under 500 hint 3, under 600 hint 4, under\n                       700 hint 5.\n                       \n                       700 or more falls back to hint 3, the same as 400 to 499 -- so tipping more\n                       than 699 buys nothing extra, and hint 5 is reachable only with a tip between\n                       600 and 699. */\n    if ((long)amount < 200) {\n      drink = 0;\n    }\n    else if ((long)amount < 300) {\n      drink = 1;\n    }\n    else if ((long)amount < 400) {\n      drink = 2;\n    }\n    else if ((long)amount < 500) {\nLAB_0002247e:\n      drink = 3;\n    }\n    else if ((long)amount < 600) {\n      drink = 4;\n    }\n    else {\n      if (699 < (long)amount) goto LAB_0002247e;\n      drink = 5;\n    }\n    clear_requester();\n    print_line_delay(g_apszBarkeep_hints[drink]);\n  } while( true );\n}',
     '{\n  short key;\n  short slot;\n  short nDrinks;\n  short drink;\n  /* menu_row is the original\'s scratch slot: the menu\'s text row while\n     the drink is chosen, then the first drink\'s row. */\n  short menu_row;\n  uint amount;\n  \n  row = 29 - row;\nLAB_00021ee6:\n  load_bpics(BPIC_TAVERN);\n  get_tavern_name(row);\nLAB_00021efe:\n  do {\n    do {\n      do {\n        clear_requester();\n        print_string("Hail, travelers! Step to the bar and I\\\'ll draw you a tankard.");\n        print_string("\\n\\nYou can:\\nOrder a drink\\nTalk to barkeep");\n        menu_row = g_text_row;\n        while( true ) {\n          while( true ) {\n            set_valid_choices(menu_row - 1,menu_row);\n            g_text_row = 10;\n            print_string("~\\n     (EXIT)   ");\n            set_valid_choices(0xb,0xb);\n            key = wait_for_input();\n            clear_valid_choices();\n            if (((short)key < 0x31) || (0x36 < (short)key)) break;\n            if ((g_characters[g_party_slot_to_char[(short)(key - 0x30)]].status &\n                ST_EMPTY) == 0) {\n              view_character(key - 0x30);\n              goto LAB_00021ee6;\n            }\n          }\n          if ((key != 0x4f) && ((short)(menu_row + INPUT_ENCOUNTER_ALT) != key)) {\n            if ((key == INPUT_T) || ((short)(menu_row + INPUT_MENU_1) == key)) break;\n            if ((key == 0x45) || (key == INPUT_MENU_12)) {\n              return CITY_STAY;\n            }\n            goto LAB_00021efe;\n          }\n          {\n            clear_requester();\n            print_string("Who will drink?");\n            if (((slot = prompt_cancel()) != 0) &&\n               ((g_characters[g_party_slot_to_char[slot]].status &\n                (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0)) {\n              clear_requester();\n              print_string("Seat thyself, ");\n              pick_party_member(slot);\n              print_string(". We\\\'ve got...\\nAle\\nBeer\\nMead\\nFoul spirits\\nGinger Ale\\n");\n              if ((row == 5) && (col == 28)) {\n                nDrinks = 6;\n                print_string("Wine");\n              }\n              else {\n                nDrinks = 5;\n              }\n              menu_row = g_text_row - 5;\n              print_string("\\n\\nWhat\\\'ll it be?");\n              set_valid_choices(menu_row,(menu_row + nDrinks) - 1);\n              g_text_row = 10;\n              print_string("~\\n    (CANCEL)");\n              set_valid_choices(0xb,0xb);\n              key = wait_for_input();\n              clear_valid_choices();\n              if (((short)(menu_row + 0x10e) <= key) && (key <= (short)(menu_row + 0x113))) {\n                drink = (key - INPUT_MENU_1) - menu_row;\n              }\n              else {\n                drink = 0;\n                while ((drink < nDrinks && (((char *)g_tavern_keys)[drink] != key))) {\n                  drink++;\n                }\n              }\n              if (drink < nDrinks) {\n                clear_requester();\n                if (g_characters[g_party_slot_to_char[slot]].dwGold <\n                    (uint)((char *)g_tavern_rows)[drink]) {\n                  print_string("~\\nNot enough gold.   ");\n                  goto LAB_00022210;\n                }\n                g_characters[g_party_slot_to_char[slot]].dwGold -=\n                     ((char *)g_tavern_rows)[drink];\n                if (drink == 3) {\n                    /* drink 3, \'F\' -- Foul spirits.  "You don\'t feel too well."  No effect timer\n                       and no song refill: the gold is simply gone. */\n                  print_string("You don\\\'t feel too well.");\n                }\n                else {\n                  if (drink == 4) {\n                    /* drink 4, \'G\' -- Ginger Ale.  "The girls in the tavern are not impressed."\n                       Also does nothing but cost. */\n                    print_string("The girls in the tavern are not impressed.");\n                    goto LAB_00022210;\n                  }\n                  if (drink == 5) {\n                    /* drink 5, \'W\' -- Wine, and the way into the sewers.  "Go down to the cellar\n                       and pick out a bottle", then g_dungeon_number 1, PICSET_SEWERS and return 3.\n                       \n                       The Wine line is only printed when (29 - row) is 5 and the column is 28 --\n                       the Scarlet Bard, and nowhere else.  Every other tavern offers five drinks.\n                        */\n                    print_string(\n                                "The barkeep says, \\"Go down to the cellar and pick out a bottle.\\""\n                                );\n                    prompt_continue();\n                    g_dungeon_number = 1;\n                    g_picture_set = PICSET_SEWERS;\n                    return CITY_DUNGEON;\n                  }\n                    /* drinks 0 to 2, \'A\' \'B\' \'M\' -- Ale, Beer, Mead.  "Not bad!!", and\n                       dwEffect_timer goes up by 10.  A bard past 20 gets "You\'ve had a few too\n                       many" and, if he is the one playing, music_set_deep_vibrato -- the drink\n                       audibly changes the tune.\n                       \n                       Any drink at all refills a bard\'s wSongs_left to his level, this one\n                       included. */\n                  print_string("Not bad!!");\n                  g_characters[g_party_slot_to_char[slot]].dwEffect_timer += 10;\n                  if ((g_characters[g_party_slot_to_char[slot]].cls ==\n                       CLASS_BARD) &&\n                     (0x14 < (long)g_characters[g_party_slot_to_char[slot]].\n                                  dwEffect_timer)) {\n                    print_string("\\nYou\\\'ve had a few too many.");\n                    print_string("  Hope it doesn\\\'t affect your playing.");\n                    if ((g_song_active != false) && (slot == g_song_bard_slot)) {\n                      music_set_deep_vibrato();\n                    }\n                  }\n                }\n                if (g_characters[g_party_slot_to_char[slot]].cls ==\n                    CLASS_BARD) {\n                  g_characters[g_party_slot_to_char[slot]].wSongs_left =\n                       g_characters[g_party_slot_to_char[slot]].wLevel;\n                }\n                goto LAB_00022210;\n              }\n            }\n            goto LAB_00021efe;\n          }\n        }\n        clear_requester();\n        print_string("Who will talk to the barkeep?");\n      } while (((slot = prompt_cancel()) == 0) ||\n              ((g_characters[g_party_slot_to_char[slot]].status &\n               (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0));\n      clear_requester();\n      print_string("\\"Talk ain\\\'t cheap,\\" the barkeep says.\\n\\nHow much will you tip him?\\n");\n    } while ((amount = input_number()) == 0);\n    if (g_characters[g_party_slot_to_char[slot]].dwGold < amount) {\n      print_string("\\nYou don\'t have that much gold.");\nLAB_00022210:\n      scroll_delay(5);\n      goto LAB_00021efe;\n    }\n    g_characters[g_party_slot_to_char[slot]].dwGold -= amount;\n    if (amount == 0) {\n      print_string("\\"Money talks, buddy,\\" he says.");\n      goto LAB_00022210;\n    }\n                    /* The tip decides which of g_apszBarkeep_hints he gives: under 200 hint 0,\n                       under 300 hint 1, under 400 hint 2, under 500 hint 3, under 600 hint 4, under\n                       700 hint 5.\n                       \n                       700 or more falls back to hint 3, the same as 400 to 499 -- so tipping more\n                       than 699 buys nothing extra, and hint 5 is reachable only with a tip between\n                       600 and 699. */\n    if ((long)amount < 200) {\n      drink = 0;\n    }\n    else if ((long)amount < 300) {\n      drink = 1;\n    }\n    else if ((long)amount < 400) {\n      drink = 2;\n    }\n    else if ((long)amount < 500) {\nLAB_0002247e:\n      drink = 3;\n    }\n    else if ((long)amount < 600) {\n      drink = 4;\n    }\n    else {\n      if (699 < (long)amount) goto LAB_0002247e;\n      drink = 5;\n    }\n    clear_requester();\n    print_line_delay(g_apszBarkeep_hints[drink]);\n  } while( true );\n}'),

    # create_character: the character record is declared first, so it
    # takes the top hundred bytes of the frame and the four survivors --
    # the key, the loop index, the class count and the pick list -- sit
    # below it with the name pointer last. The directory entry, the gold
    # roll and the spell-point roll were never locals: each is used once,
    # where it is produced. Both menu loops count with addq to memory,
    # and the menu key range is the leading arm with the digit range as
    # its else.
    ('{\n  char *name;\n  BT_DIRENT *pFound;\n  short roll;\n  long rand;\n  uint picked [8];\n  short nPicked;\n  BT_RACE race_at;\n  BT_RACE key;\n  BT_CHARACTER ch;\n  \nLAB_0001ae36:\n  clear_requester();\n  print_string("Select a race for your new character:");\n  g_text_row = 3;\n  for (race_at = RACE_HUMAN; (short)race_at < 7; race_at = race_at + RACE_ELF) {\n    print_string("\\n");\n    print_number((long)(short)(race_at + RACE_ELF),1);\n    print_string(") ");\n    print_race_name(race_at);\n  }\n  print_string("~\\n    (CANCEL)");\n  set_valid_choices(4,0xb);\n  key = wait_for_input();\n  clear_valid_choices();\n  if (((short)key < 0x112) || (0x118 < (short)key)) {\n    if ((short)key < 0x31) {\n      return 0;\n    }\n    if (0x37 < (short)key) {\n      return 0;\n    }\n    key -= 0x31;\n  }\n  else {\n    key -= 0x112;\n  }\n  ch.race = key;\n  ch.wSt = roll_attribute(key,0);\n  ch.wSt_base = ch.wSt;\n  ch.wIq = roll_attribute(key,1);\n  ch.wIq_base = ch.wIq;\n  ch.wDx = roll_attribute(key,2);\n  ch.wDx_base = ch.wDx;\n  ch.wCn = roll_attribute(key,3);\n  ch.wCn_base = ch.wCn;\n  ch.wLk = roll_attribute(key,4);\n  ch.wLk_base = ch.wLk;\n  ch.nHp_max = roll_dice(0xf,2,1);\n  ch.nHp_max += 0xe;\n  clear_requester();\n  print_char_attributes(&ch);\n  nPicked = 0;\n  for (race_at = CLASS_WARRIOR; (short)race_at < 8; race_at = race_at + CLASS_PALADIN) {\n    picked[(short)race_at] = 0xff;\n    if ((ushort)((short)(char)g_race_class_mask[ch.race] & 1 << (race_at & 0x3f)) != 0) {\n      picked[nPicked] = (long)(short)race_at;\n      nPicked++;\n      print_string("\\n");\n      print_number((long)nPicked,1);\n      print_string(") ");\n      print_class_name(race_at);\n    }\n  }\n  g_text_row = 10;\n  print_string("~\\n    (REROLL)");\n  set_valid_choices(0xb,0xb);\n  set_valid_choices(3,0xb);\n  key = wait_for_input();\n  clear_valid_choices();\n  if (((short)key < 0x111) || (0x118 < (short)key)) goto LAB_0001b094;\n  key -= INPUT_MENU_4;\n  goto LAB_0001b0ae;\nLAB_0001b094:\n  if ((0x30 < (short)key) && ((short)key < 0x39)) {\n    key -= INPUT_PARTY_1;\nLAB_0001b0ae:\n    if (picked[(short)key] != 0xff) {\n      clear_requester();\n      ch.cls = (BT_CLASS)picked[(short)key];\n      if (g_nMax_drive != 0) {\n        show_class_picture(ch.cls);\n        draw_picture_by_name(g_class_name_ptrs[ch.cls]);\n      }\n      while( true ) {\n        clear_requester();\n        print_string("Enter the new member\\\'s name.\\n");\n        print_char(10);\n        name = input_string();\n        if ((name == (char *)0x0) ||\n           (pFound = find_dir_entry_by_name(name), pFound == (BT_DIRENT *)0x0)) break;\n        clear_requester();\n        print_string("\\n\\nThere is already a person by that name on the disk.");\n        prompt_continue2(1);\n      }\n      if (name != (char *)0x0) {\n        ch.status = 0;\n        ch.nHp = ch.nHp_max;\n        for (race_at = 0; (short)race_at < 8; race_at++) {\n          ch.pItems[(short)race_at] = 0;\n        }\n        ch.dwExperience = 0;\n        roll = roll_dice(0x3c,2,1);\n        ch.dwGold = (uint)(short)(roll + 0x6e);\n        ch.wLevel = 1;\n        ch.wLevel_base = 1;\n        ch.nAc = 10;\n        ch.wSp = 0;\n        ch.wSp_max = 0;\n        ch.pSpell_level[1] = 0;\n        ch.pSpell_level[2] = 0;\n        ch.pSpell_level[0] = 0;\n        ch.pSpell_level[3] = 0;\n        ch.wUnused_48 = 0;\n        ch.wUnused_4a = 0;\n        ch.wErraticChance = 0;\n        ch.wCriticalChance = 0;\n        ch.wSongs_left = 0;\n        ch.wUnused_52 = 0;\n        ch.wIsDoppleganger = 0;\n        ch.wIsHostile = 0;\n        ch.wPossessed_flag = 0;\n        ch.wUnused_5a = 0;\n        ch.wBattles = 0;\n        ch.wUnused_5e = 0;\n        if ((ch.cls == CLASS_CONJURER) || (ch.cls == CLASS_MAGICIAN)) {\n          ch.pSpell_level[2] = (ushort)(ch.cls != CLASS_CONJURER);\n          ch.pSpell_level[1] = (ushort)(ch.cls == CLASS_CONJURER);\n                    /* long Random(void)   [XBIOS $11] */\n          rand = Random();\n          ch.wSp_max = ((ushort)rand & 7) + 10;\n          if (0xf < ch.wIq) {\n            ch.wSp_max = (ch.wIq + ch.wSp_max) - 0xf;\n          }\n        }\n        else if (ch.cls == CLASS_BARD) {\n          ch.wSongs_left = 1;\n        }\n        ch.wSp = ch.wSp_max;\n        save_member_wrapper(name,&ch);\n        if (g_nMax_drive != 0) {\n          show_guild_title();\n        }\n        return 0;\n      }\n      if (g_nMax_drive != 0) {\n        show_guild_title();\n      }\n    }\n  }\n  goto LAB_0001ae36;\n}',
     '{\n  BT_CHARACTER ch;\n  BT_RACE key;\n  BT_RACE race_at;\n  short nPicked;\n  uint picked [8];\n  char *name;\n  \nLAB_0001ae36:\n  clear_requester();\n  print_string("Select a race for your new character:");\n  g_text_row = 3;\n  for (race_at = RACE_HUMAN; (short)race_at < 7; race_at++) {\n    print_string("\\n");\n    print_number((long)((short)race_at + 1),1);\n    print_string(") ");\n    print_race_name(race_at);\n  }\n  print_string("~\\n    (CANCEL)");\n  set_valid_choices(4,0xb);\n  key = wait_for_input();\n  clear_valid_choices();\n  if (((short)key < 0x112) || (0x118 < (short)key)) goto LAB_0001aecc;\n  key -= 0x112;\nLAB_0001aede:\n  ch.race = key;\n  ch.wSt_base = ch.wSt = roll_attribute(key,0);\n  ch.wIq_base = ch.wIq = roll_attribute(key,1);\n  ch.wDx_base = ch.wDx = roll_attribute(key,2);\n  ch.wCn_base = ch.wCn = roll_attribute(key,3);\n  ch.wLk_base = ch.wLk = roll_attribute(key,4);\n  ch.nHp_max = (roll_dice(0xf,2,1)) + 0xe;\n  clear_requester();\n  print_char_attributes(&ch);\n  nPicked = 0;\n  for (race_at = CLASS_WARRIOR; (short)race_at < 8; race_at++) {\n    picked[(short)race_at] = 0xff;\n    if ((((char *)g_race_class_mask)[ch.race] & 1 << race_at) != 0) {\n      picked[nPicked++] = (long)(short)race_at;\n      print_string("\\n");\n      print_number((long)nPicked,1);\n      print_string(") ");\n      print_class_name(race_at);\n    }\n  }\n  g_text_row = 10;\n  print_string("~\\n    (REROLL)");\n  set_valid_choices(0xb,0xb);\n  set_valid_choices(3,0xb);\n  key = wait_for_input();\n  clear_valid_choices();\n  if (((short)key < 0x111) || (0x118 < (short)key)) goto LAB_0001b094;\n  key -= INPUT_MENU_4;\n  goto LAB_0001b0ae;\nLAB_0001b094:\n  if ((0x31 <= (short)key) && ((short)key <= 0x38)) {\n    key -= INPUT_PARTY_1;\nLAB_0001b0ae:\n    if (picked[(short)key] != 0xff) {\n      clear_requester();\n      ch.cls = (BT_CLASS)picked[(short)key];\n      if (g_nMax_drive != 0) {\n        show_class_picture(ch.cls);\n        draw_picture_by_name(g_class_name_ptrs[ch.cls]);\n      }\n      while( true ) {\n        clear_requester();\n        print_string("Enter the new member\\\'s name.\\n");\n        print_char(10);\n        if ((name = input_string()) == (char *)0x0) break;\n        if ((find_dir_entry_by_name(name)) == (BT_DIRENT *)0x0) break;\n        clear_requester();\n        print_string("\\n\\nThere is already a person by that name on the disk.");\n        prompt_continue2(1);\n      }\n      if (name != (char *)0x0) {\n        ch.status = 0;\n        ch.nHp = ch.nHp_max;\n        for (race_at = 0; (short)race_at < 8; race_at++) {\n          ch.pItems[(short)race_at] = 0;\n        }\n        ch.dwExperience = 0;\n        ch.dwGold = (uint)(short)((roll_dice(0x3c,2,1)) + 0x6e);\n        ch.wLevel_base = ch.wLevel = 1;\n        ch.nAc = 10;\n        ch.wSp = 0;\n        ch.wSp_max = 0;\n        ch.pSpell_level[1] = 0;\n        ch.pSpell_level[2] = 0;\n        ch.pSpell_level[0] = 0;\n        ch.pSpell_level[3] = 0;\n        ch.wUnused_48 = 0;\n        ch.wUnused_4a = 0;\n        ch.wErraticChance = 0;\n        ch.wCriticalChance = 0;\n        ch.wSongs_left = 0;\n        ch.wUnused_52 = 0;\n        ch.wIsDoppleganger = 0;\n        ch.wIsHostile = 0;\n        ch.wPossessed_flag = 0;\n        ch.wUnused_5a = 0;\n        ch.wBattles = 0;\n        ch.wUnused_5e = 0;\n        if ((ch.cls == CLASS_CONJURER) || (ch.cls == CLASS_MAGICIAN)) {\n          if (ch.cls == CLASS_CONJURER) {\n            ch.pSpell_level[1] = 1;\n          }\n          else {\n            ch.pSpell_level[2] = 1;\n          }\n                    /* long Random(void)   [XBIOS $11] */\n          ch.wSp_max = ch.wSp = (Random() & 7) + 10;\n          if (0xf < ch.wIq) {\n            ch.wSp_max = ch.wSp = (ch.wSp + ch.wIq) - 0xf;\n          }\n        }\n        else if (ch.cls == CLASS_BARD) {\n          ch.wSongs_left = 1;\n        }\n        save_member_wrapper(name,&ch);\n        if (g_nMax_drive != 0) {\n          show_guild_title();\n        }\n        return 0;\n      }\n      if (g_nMax_drive != 0) {\n        show_guild_title();\n      }\n    }\n  }\n  goto LAB_0001ae36;\nLAB_0001aecc:\n  if ((short)key < 0x31) {\n    return 0;\n  }\n  if (0x37 < (short)key) {\n    return 0;\n  }\n  key -= 0x31;\n  goto LAB_0001aede;\n}'),

    # apply_status_effect: one word of frame and no saved registers. The
    # monster arm comes first, masks the parameter in place, and indexes
    # its three per-group arrays with a word multiply -- the decompiler's
    # (uint) cast makes that a call into the long-multiply routine, and
    # the parameter is a ushort, so mulu.w is what the program uses. The
    # party arm is the trailing else, and every status change in it is a
    # compound operation landing on memory.
    ("{\n  ushort at;\n  \n  if ((target & 0x80) == 0) {\n    if ((g_characters[g_party_slot_to_char[target]].status & ST_EMPTY) == 0) {\n      if ((g_characters[g_party_slot_to_char[target]].status & ST_DEAD) == 0) {\n        if ((g_characters[g_party_slot_to_char[target]].status & ST_STONED) != 0)\n        goto LAB_0001459c;\n        if ((long)g_damage_total < (long)g_characters[g_party_slot_to_char[target]].nHp\n           ) {\n          g_characters[g_party_slot_to_char[target]].nHp =\n               g_characters[g_party_slot_to_char[target]].nHp - (ushort)g_damage_total;\n          goto LAB_000140f6;\n        }\nswitchD_00014112_caseD_7:\n                    /* MATK_DEATH -- hit points to 0, wIsHostile cleared, ST_DEAD set,\n                       check_bard_interrupted.  Ordinary damage arrives here too when it is at least\n                       the target's remaining hit points, so dying of a sword and dying of a death\n                       spell are the same few lines. */\n        g_characters[g_party_slot_to_char[target]].nHp = 0;\n        g_characters[g_party_slot_to_char[target]].wIsHostile = 0;\n        g_characters[g_party_slot_to_char[target]].status =\n             g_characters[g_party_slot_to_char[target]].status | ST_DEAD;\n        check_bard_interrupted();\n        g_random_target = (byte)find_last_active_member();\n      }\n      else {\n        if (g_monster_special != MATK_POSSESS) goto LAB_0001459c;\nLAB_000140f6:\n        switch(g_monster_special) {\n        case 0:\n          return 0;\n        case 1:\n                    /* MATK_POISON -- sets ST_POISONED. */\n          g_characters[g_party_slot_to_char[target]].status =\n               g_characters[g_party_slot_to_char[target]].status | ST_POISONED;\n          break;\n        case 2:\n                    /* MATK_DRAIN -- one level, then restore_level_xp and set_experience_from_acc to\n                       put the experience back in step with it.  Refused on slot 0 and on a level 1\n                       character, so the level never reaches zero. */\n          if ((target != 0) &&\n             (g_characters[g_party_slot_to_char[target]].wLevel != 1)) {\n            g_characters[g_party_slot_to_char[target]].wLevel =\n                 g_characters[g_party_slot_to_char[target]].wLevel - 1;\n            restore_level_xp(target);\n            set_experience_from_acc(target);\n          }\n          goto LAB_0001459c;\n        case 3:\n                    /* MATK_INSANE -- sets ST_INSANE. */\n          g_characters[g_party_slot_to_char[target]].status =\n               g_characters[g_party_slot_to_char[target]].status | ST_INSANE;\n          break;\n        case 4:\n                    /* MATK_AGE -- copies all five attributes into their _base backups and sets\n                       every one to 1, then sets ST_OLD.  It runs only when ST_OLD is not already\n                       set, target is what stops a second hit from overwriting the backups with the\n                       ruined values. */\n          if ((g_characters[g_party_slot_to_char[target]].status & ST_OLD) == 0) {\n            if (target == 0) {\n              g_monster_special = MATK_NONE;\n              return 0;\n            }\n            g_characters[g_party_slot_to_char[target]].wSt_base =\n                 g_characters[g_party_slot_to_char[target]].wSt;\n            g_characters[g_party_slot_to_char[target]].wSt = 1;\n            g_characters[g_party_slot_to_char[target]].wIq_base =\n                 g_characters[g_party_slot_to_char[target]].wIq;\n            g_characters[g_party_slot_to_char[target]].wIq = 1;\n            g_characters[g_party_slot_to_char[target]].wDx_base =\n                 g_characters[g_party_slot_to_char[target]].wDx;\n            g_characters[g_party_slot_to_char[target]].wDx = 1;\n            g_characters[g_party_slot_to_char[target]].wCn_base =\n                 g_characters[g_party_slot_to_char[target]].wCn;\n            g_characters[g_party_slot_to_char[target]].wCn = 1;\n            g_characters[g_party_slot_to_char[target]].wLk_base =\n                 g_characters[g_party_slot_to_char[target]].wLk;\n            g_characters[g_party_slot_to_char[target]].wLk = 1;\n            g_characters[g_party_slot_to_char[target]].status =\n                 g_characters[g_party_slot_to_char[target]].status | ST_OLD;\n          }\n          break;\n        case 5:\n                    /* MATK_POSSESS -- hit points to 100, ST_POSSESSED set and ST_DEAD cleared, so a\n                       dead character can be possessed back onto their feet.  When the caster is a\n                       monster (bit 7 of g_caster_slot) it also sets wIsHostile, target is what makes\n                       party_can_act refuse and takes the Run option away. */\n          g_characters[g_party_slot_to_char[target]].nHp = 100;\n          if ((g_caster_slot & 0x80) != 0) {\n            g_characters[g_party_slot_to_char[target]].wIsHostile = 1;\n          }\n          g_characters[g_party_slot_to_char[target]].status =\n               g_characters[g_party_slot_to_char[target]].status | ST_POSSESSED;\n          g_characters[g_party_slot_to_char[target]].status =\n               g_characters[g_party_slot_to_char[target]].status & ~ST_DEAD;\n          break;\n        case 6:\n                    /* MATK_STONE -- hit points to 0 and ST_STONED, with check_bard_interrupted in\n                       case the victim was the one playing. */\n          g_characters[g_party_slot_to_char[target]].nHp = 0;\n          check_bard_interrupted();\n          g_characters[g_party_slot_to_char[target]].status =\n               g_characters[g_party_slot_to_char[target]].status | ST_STONED;\n          break;\n        case 7:\n          goto switchD_00014112_caseD_7;\n        default:\n          goto switchD_00014112_default;\n        }\n        g_random_target = (byte)find_last_active_member();\n      }\n      if (g_random_target == 0) {\n        party_wiped_out();\n        return 0xff;\n      }\n    }\n  }\n  else {\n    target &= 0x7f;\n    if (g_monster_group_count[target] == 0) {\n      return 0;\n    }\n    at = 0;\n    while ((at < g_monster_group_count[target] &&\n           ((g_monster_init[(long)(short)at + (uint)target * 100] & 1) == 0))) {\n      at++;\n    }\n    g_monster_init[(long)(short)at + (uint)target * 100] =\n         g_monster_init[(long)(short)at + (uint)target * 100] & 0xfe;\n    if ((g_monster_special < MATK_STONE) &&\n       (g_monster_special = MATK_NONE,\n       g_damage_total < g_monster_hp[(long)(short)at + (uint)target * 100])) {\n      g_monster_hp[(long)(short)at + (uint)target * 100] =\n           g_monster_hp[(long)(short)at + (uint)target * 100] - (char)g_damage_total;\n      return 0;\n                    /* MATK_NONE -- nothing to apply; returns 0.  MATK_AGE also lands here when the\n                       target is slot 0, after clearing g_monster_special. */\n    }\n    for (; at < g_monster_group_count[target]; at++) {\n      g_monster_hp[(long)(short)at + (uint)target * 100] =\n           g_monster_hp[(long)(short)(at + 1) + (uint)target * 100];\n      g_monster_init[(long)(short)at + (uint)target * 100] =\n           g_monster_init[(long)(short)(at + 1) + (uint)target * 100];\n    }\n    if (--g_monster_group_count[target] == 0) {\n      g_group_summoned[target] = 0;\n    }\n    for (at = 0; (short)at < 0x10; at++) {\n      if ((g_kill_type[(short)at] == 0) ||\n         (g_kill_type[(short)at] == g_monster_group_type[target])) {\n        g_kill_type[(short)at] = g_monster_group_type[target];\n        g_kill_count[(short)at] = g_kill_count[(short)at] + 1;\n        break;\n      }\n    }\n  }\nLAB_0001459c:\n  target = 1;\nswitchD_00014112_default:\n  return target;\n}",
     "{\n  ushort at;\n  \n  if ((target & 0x80) != 0) {\n    target &= 0x7f;\n    if (g_monster_group_count[target] == 0) {\n      return 0;\n    }\n    at = 0;\n    while ((at < g_monster_group_count[target] &&\n           ((((byte (*)[100])g_monster_init)[target][(short)at] & 1) == 0))) {\n      at++;\n    }\n    ((byte (*)[100])g_monster_init)[target][(short)at] &= 0xfe;\n    if ((g_monster_special <= 5) &&\n       (g_monster_special = MATK_NONE,\n       g_damage_total < ((byte (*)[100])g_monster_hp)[target][(short)at])) {\n      ((byte (*)[100])g_monster_hp)[target][(short)at] -= g_damage_total;\n      return 0;\n                    /* MATK_NONE -- nothing to apply; returns 0.  MATK_AGE also lands here when the\n                       target is slot 0, after clearing g_monster_special. */\n    }\n    for (; at < g_monster_group_count[target]; at++) {\n      ((byte (*)[100])g_monster_hp)[target][(short)at] =\n           ((byte (*)[100])g_monster_hp)[target][(short)at + 1];\n      ((byte (*)[100])g_monster_init)[target][(short)at] =\n           ((byte (*)[100])g_monster_init)[target][(short)at + 1];\n    }\n    if (--g_monster_group_count[target] == 0) {\n      g_group_summoned[target] = 0;\n    }\n    for (at = 0; (short)at < 0x10; at++) {\n      if ((g_kill_type[(short)at] == 0) ||\n         (g_kill_type[(short)at] == g_monster_group_type[target])) {\n        g_kill_type[(short)at] = g_monster_group_type[target];\n        g_kill_count[(short)at]++;\n        break;\n      }\n    }\n  }\n  else {\n    if ((g_characters[g_party_slot_to_char[target]].status & ST_EMPTY) == 0) {\n      if ((g_characters[g_party_slot_to_char[target]].status & ST_DEAD) == 0) {\n        if ((g_characters[g_party_slot_to_char[target]].status & ST_STONED) != 0)\n        goto LAB_0001459c;\n        if ((long)(short)g_characters[g_party_slot_to_char[target]].nHp > g_damage_total) {\n          g_characters[g_party_slot_to_char[target]].nHp -= g_damage_total;\n          goto LAB_000140f6;\n        }\nswitchD_00014112_caseD_7:\n                    /* MATK_DEATH -- hit points to 0, wIsHostile cleared, ST_DEAD set,\n                       check_bard_interrupted.  Ordinary damage arrives here too when it is at least\n                       the target's remaining hit points, so dying of a sword and dying of a death\n                       spell are the same few lines. */\n        g_characters[g_party_slot_to_char[target]].nHp = 0;\n        g_characters[g_party_slot_to_char[target]].wIsHostile = 0;\n        g_characters[g_party_slot_to_char[target]].status |= ST_DEAD;\n        check_bard_interrupted();\n        g_random_target = (byte)find_last_active_member();\n      }\n      else {\n        if (g_monster_special != MATK_POSSESS) goto LAB_0001459c;\nLAB_000140f6:\n        switch(g_monster_special) {\n        case 0:\n          return 0;\n        case 1:\n                    /* MATK_POISON -- sets ST_POISONED. */\n          g_characters[g_party_slot_to_char[target]].status |= ST_POISONED;\n          break;\n        case 2:\n                    /* MATK_DRAIN -- one level, then restore_level_xp and set_experience_from_acc to\n                       put the experience back in step with it.  Refused on slot 0 and on a level 1\n                       character, so the level never reaches zero. */\n          if ((target != 0) &&\n             (g_characters[g_party_slot_to_char[target]].wLevel != 1)) {\n            g_characters[g_party_slot_to_char[target]].wLevel--;\n            restore_level_xp(target);\n            set_experience_from_acc(target);\n          }\n          goto LAB_0001459c;\n        case 3:\n                    /* MATK_INSANE -- sets ST_INSANE. */\n          g_characters[g_party_slot_to_char[target]].status |= ST_INSANE;\n          break;\n        case 4:\n                    /* MATK_AGE -- copies all five attributes into their _base backups and sets\n                       every one to 1, then sets ST_OLD.  It runs only when ST_OLD is not already\n                       set, target is what stops a second hit from overwriting the backups with the\n                       ruined values. */\n          if ((g_characters[g_party_slot_to_char[target]].status & ST_OLD) == 0) {\n            if (target == 0) {\n              g_monster_special = MATK_NONE;\n              return 0;\n            }\n            g_characters[g_party_slot_to_char[target]].wSt_base =\n                 g_characters[g_party_slot_to_char[target]].wSt;\n            g_characters[g_party_slot_to_char[target]].wSt = 1;\n            g_characters[g_party_slot_to_char[target]].wIq_base =\n                 g_characters[g_party_slot_to_char[target]].wIq;\n            g_characters[g_party_slot_to_char[target]].wIq = 1;\n            g_characters[g_party_slot_to_char[target]].wDx_base =\n                 g_characters[g_party_slot_to_char[target]].wDx;\n            g_characters[g_party_slot_to_char[target]].wDx = 1;\n            g_characters[g_party_slot_to_char[target]].wCn_base =\n                 g_characters[g_party_slot_to_char[target]].wCn;\n            g_characters[g_party_slot_to_char[target]].wCn = 1;\n            g_characters[g_party_slot_to_char[target]].wLk_base =\n                 g_characters[g_party_slot_to_char[target]].wLk;\n            g_characters[g_party_slot_to_char[target]].wLk = 1;\n            g_characters[g_party_slot_to_char[target]].status |= ST_OLD;\n          }\n          break;\n        case 5:\n                    /* MATK_POSSESS -- hit points to 100, ST_POSSESSED set and ST_DEAD cleared, so a\n                       dead character can be possessed back onto their feet.  When the caster is a\n                       monster (bit 7 of g_caster_slot) it also sets wIsHostile, target is what makes\n                       party_can_act refuse and takes the Run option away. */\n          g_characters[g_party_slot_to_char[target]].nHp = 100;\n          if ((g_caster_slot & 0x80) != 0) {\n            g_characters[g_party_slot_to_char[target]].wIsHostile = 1;\n          }\n          g_characters[g_party_slot_to_char[target]].status |= ST_POSSESSED;\n          g_characters[g_party_slot_to_char[target]].status &= ~ST_DEAD;\n          break;\n        case 6:\n                    /* MATK_STONE -- hit points to 0 and ST_STONED, with check_bard_interrupted in\n                       case the victim was the one playing. */\n          g_characters[g_party_slot_to_char[target]].nHp = 0;\n          check_bard_interrupted();\n          g_characters[g_party_slot_to_char[target]].status |= ST_STONED;\n          break;\n        case 7:\n          goto switchD_00014112_caseD_7;\n        default:\n          goto switchD_00014112_default;\n        }\n        g_random_target = (byte)find_last_active_member();\n      }\n      if (g_random_target == 0) {\n        party_wiped_out();\n        return 0xff;\n      }\n    }\n  }\nLAB_0001459c:\n  target = 1;\nswitchD_00014112_default:\n  return target;\n}"),

    # spell_summon_special: five slots, and the spell parameter's own byte
    # holds first the summon index and then the monster it names. The
    # group path comes first and the party path is the trailing block, so
    # the exhausted-groups test and the party path share the closing
    # redraw, which the function falls off the end of. The name copy walks
    # one post-incremented pointer, the hit-point roll masks with the
    # random byte and adds the base one, and the loop counter doubles as
    # the rolled total. Residue: the program keeps the base byte in a long
    # D4 and adds it directly; every spelling tried here (plain, (long),
    # (ulong)(long), a long local, operands swapped) puts it in a word
    # register and adds through the stack, four instructions.
    ('{\n  const BT_SUMMON_NPC *pNpc;\n  byte monster_id;\n  byte hpRandom;\n  long roll;\n  ushort ch;\n  ushort hp;\n  byte hpBase;\n  ushort hpRoll;\n  ushort at;\n  char *pRow;\n  byte which;\n  \n  which = g_spell_param[(short)g_spell_index] & 0x3f;\n  if ((g_spell_param[(short)g_spell_index] & 0x40) != 0) {\n                    /* long Random(void)   [XBIOS $11] */\n    roll = Random();\n    which += (roll & 1);\n  }\n  if (g_caster_slot == 0) {\n    redraw_status_area2();\n    return 0;\n  }\n    if (0x7f < g_caster_slot) goto LAB_summon_group;\n      monster_id = g_summon_monster_id[(short)which];\n      if (monster_id < 6) {\n        pNpc = g_summon_npc_ptrs[monster_id >> 1];\n        pRow = g_cast_rows[g_party_slot_to_char[0]].pText;\n        for (at = 0; (short)at < 0x10; at++) {\n          *pRow = pNpc->pName[(short)at];\n          pRow++;\n        }\n        pRow[0x12] = \'-\';\n        pRow[0x13] = \'-\';\n        if (pNpc->fHostile == 0) {\n          g_characters[g_party_slot_to_char[0]].status = 0;\n        }\n        else {\n          g_characters[g_party_slot_to_char[0]].status = 0x8000;\n        }\n        for (at = 0; (short)at < 4; at++) {\n          g_characters[g_party_slot_to_char[0]].pItems[(short)at] =\n               (ushort)pNpc->pItems[(short)at];\n        }\n        g_characters[g_party_slot_to_char[0]].wSt =\n             (ushort)pNpc->bSt;\n        g_characters[g_party_slot_to_char[0]].race =\n             (ushort)pNpc->race;\n        g_characters[g_party_slot_to_char[0]].nAc =\n             10 - (ushort)pNpc->bAc_bonus;\n        hpBase = pNpc->bHp_base;\n        hpRandom = pNpc->bHp_random;\n                    /* long Random(void)   [XBIOS $11] */\n        roll = Random();\n        hpRoll = (ushort)hpBase + ((ushort)hpRandom & (ushort)roll);\n        if (0xff < hpRoll) {\n          hpRoll = 0xff;\n        }\n        g_characters[g_party_slot_to_char[0]].nHp = hpRoll;\n        g_characters[g_party_slot_to_char[0]].nHp_max = hpRoll;\n      }\n      else {\n        ch = g_party_slot_to_char[0];\n        hp = roll_monster_hp((ushort)monster_id);\n        g_characters[(short)ch].nHp_max = hp;\n        g_characters[(short)ch].nHp = hp;\n        roll_attributes_for_race((ushort)monster_id);\n      }\n      if (g_spell_param[(short)g_spell_index] < 0x80) {\n        g_characters[g_party_slot_to_char[0]].cls = CLASS_SORCERER|CLASS_ROGUE;\n      }\n      else {\n        g_characters[g_party_slot_to_char[0]].cls = CLASS_SORCERER|CLASS_BARD;\n        g_characters[g_party_slot_to_char[0]].status =\n             g_characters[g_party_slot_to_char[0]].status | 0x4000;\n      }\n      for (at = 1; (short)at < 7; at++) {\n        if ((g_party_action[(short)at] == ACT_ATTACK_FOES) &&\n           (g_party_spell[(short)at] == 0)) {\n          g_party_action[(short)at] = ACT_DEFEND;\n        }\n      }\n      return redraw_status_area2();\n    for (at = 0; ((short)at < 4 && (g_monster_group_count[(short)at] != 0));\n        at = at + 1) {\n    }\n    if ((short)at < 4) {\n      monster_id = g_summon_monster_id[(short)which];\n      add_monster_to_group(monster_id,at);\n      if (0x7f < g_spell_param[(short)g_spell_index]) {\n        g_group_summoned[(short)at] = 1;\n      }\n      print_string(" and a ");\n      g_fPlural = 0;\n      print_string(g_monster_name_ptrs[(ushort)(monster_id - 1)]);\n      print_string(" appears!\\n\\n");\n      refresh_after_message();\n      return 0;\n    }\nLAB_summon_group:\n  redraw_status_area2();\n  return 0;\n}',
     '{\n  byte which;\n  const BT_SUMMON_NPC *pNpc;\n  char *pRow;\n  byte monster_id;\n  ushort at;\n  \n  which = g_spell_param[(short)g_spell_index] & 0x3f;\n  if ((g_spell_param[(short)g_spell_index] & 0x40) != 0) {\n                    /* long Random(void)   [XBIOS $11] */\n    which += Random() & 1;\n  }\n  if (g_caster_slot == 0) {\n    redraw_status_area2();\n    return 0;\n  }\n  if (g_caster_slot <= 0x7f) goto LAB_party;\n  for (at = 0; ((short)at <= 3 && (g_monster_group_count[(short)at] != 0)); at++) {\n  }\n  if (3 < (short)at) goto LAB_done;\n  monster_id = g_summon_monster_id[which];\n  add_monster_to_group(monster_id,at);\n  if (127 < ((byte *)g_spell_param)[(short)g_spell_index]) {\n    g_group_summoned[(short)at] = 1;\n  }\n  print_string(" and a ");\n  g_fPlural = 0;\n  print_string(g_monster_name_ptrs[(ushort)(monster_id + -1)]);\n  print_string(" appears!\\n\\n");\n  refresh_after_message();\n  return 0;\nLAB_party:\n  which = g_summon_monster_id[which];\n  if (which <= 5) goto LAB_npc;\n  g_characters[g_party_slot_to_char[0]].nHp = g_characters[g_party_slot_to_char[0]].nHp_max = roll_monster_hp(which);\n  roll_attributes_for_race(which);\n  goto LAB_class;\nLAB_npc:\n  pNpc = g_summon_npc_ptrs[(ushort)(which >> 1)];\n  pRow = g_cast_rows[g_party_slot_to_char[0]].pText;\n  for (at = 0; (short)at < 0x10; at++) {\n    *pRow++ = pNpc->pName[(short)at];\n  }\n  pRow[0x12] = \'-\';\n  pRow[0x13] = \'-\';\n  if (pNpc->fHostile != 0) {\n    g_characters[g_party_slot_to_char[0]].status = 0x8000;\n  }\n  else {\n    g_characters[g_party_slot_to_char[0]].status = 0;\n  }\n  for (at = 0; (short)at <= 3; at++) {\n    g_characters[g_party_slot_to_char[0]].pItems[(short)at] = ((byte *)pNpc)[(short)at + 0x11];\n  }\n  g_characters[g_party_slot_to_char[0]].wSt = pNpc->bSt;\n  g_characters[g_party_slot_to_char[0]].race = pNpc->race;\n  g_characters[g_party_slot_to_char[0]].nAc = 10 - pNpc->bAc_bonus;\n                    /* long Random(void)   [XBIOS $11] */\n  at = (Random() & (ulong)pNpc->bHp_random) + (ulong)pNpc->bHp_base;\n  if (0xff < (short)at) {\n    at = 0xff;\n  }\n  g_characters[g_party_slot_to_char[0]].nHp = at;\n  g_characters[g_party_slot_to_char[0]].nHp_max = at;\nLAB_class:\n  if (127 < ((byte *)g_spell_param)[(short)g_spell_index]) {\n    g_characters[g_party_slot_to_char[0]].cls = CLASS_SORCERER|CLASS_BARD;\n    g_characters[g_party_slot_to_char[0]].status |= 0x4000;\n  }\n  else {\n    g_characters[g_party_slot_to_char[0]].cls = CLASS_SORCERER|CLASS_ROGUE;\n  }\n  for (at = 1; (short)at <= 6; at++) {\n    if ((g_party_action[(short)at] == ACT_ATTACK_FOES) &&\n       (g_party_spell[(short)at] == 0)) {\n      g_party_action[(short)at] = ACT_DEFEND;\n    }\n  }\nLAB_done:\n  redraw_status_area2();\n}'),

    # choose_spell_class: the mask and the count lead the frame, then the
    # menu row, the key, the four key letters, and the four class levels
    # in the order conjurer, magician, sorcerer, wizard -- which is the
    # order the later menu reads them, not the order the four tests run.
    # Each level is read into its own byte inside its test, so the store's
    # flags are the test, and the mask bits are compound ORs on memory
    # with the chosen level copied before the count rises.
    ('{\n  char nSorcerer;\n  char nConjurer;\n  char nMagician;\n  char nWizard;\n  ushort nSpell;\n  BOOL8 fSorcerer;\n  char nLevel;\n  char keys [4];\n  BT_INPUT key;\n  short nFirstRow;\n  ushort nCount;\n  ushort nMask;\n  \n  if (!g_bInput_was_mouse) {\n    return prompt_spell_code();\n  }\n  clear_requester();\n  nSorcerer = g_characters\n                [g_party_slot_to_char[g_spell_caster_slot]].\n                pSpell_level[0];\n  nCount = 0;\n  nMask = 0;\n  if (nSorcerer != \'\\0\') {\n    nMask = nMask | 1;\n    g_magic_class = 0;\n    nCount++;\n    nLevel = nSorcerer;\n  }\n  nConjurer = g_characters\n                [g_party_slot_to_char[g_spell_caster_slot]].\n                pSpell_level[1];\n  if (nConjurer != \'\\0\') {\n    nMask = nMask | 2;\n    g_magic_class = 1;\n    nCount++;\n    nLevel = nConjurer;\n  }\n  nMagician = g_characters\n                [g_party_slot_to_char[g_spell_caster_slot]].\n                pSpell_level[2];\n  if (nMagician != \'\\0\') {\n    nMask = nMask | 4;\n    g_magic_class = 2;\n    nCount++;\n    nLevel = nMagician;\n  }\n  nWizard = g_characters\n                [g_party_slot_to_char[g_spell_caster_slot]].\n                pSpell_level[3];\n  if (nWizard != \'\\0\') {\n    nMask = nMask | 8;\n    g_magic_class = 3;\n    nCount++;\n    nLevel = nWizard;\n  }\n  if (nCount == 0) {\n    print_string("He has no magic powers!!");\n    scroll_delay(3);\n    clear_requester();\n  }\n  else {\n    if (1 < nCount) {\n      print_string("\\n\\nWhat type of spell:\\n");\n      nFirstRow = g_text_row + 1;\n      nCount = 0;\n      if ((nMask & 2) != 0) {\n        print_string("\\nConjurer");\n        keys[nCount++] = \'C\';\n      }\n      if ((nMask & 4) != 0) {\n        print_string("\\nMagician");\n        keys[nCount++] = \'M\';\n      }\n      if ((nMask & 1) != 0) {\n        print_string("\\nSorcerer");\n        keys[nCount++] = \'S\';\n      }\n      if ((nMask & 8) != 0) {\n        print_string("\\nWizard");\n        keys[nCount++] = \'W\';\n      }\n      set_valid_choices((g_text_row - nCount) + 1,g_text_row);\n      key = wait_for_input();\n      clear_valid_choices();\n      clear_requester();\n      if (((short)(nFirstRow + 0x10e) <= key) &&\n         (key < (short)(nCount + nFirstRow + 0x10e))) {\n        key = keys[(short)((key - INPUT_MENU_1) - nFirstRow)];\n      }\n      if ((key == INPUT_S) && ((nMask & 1) != 0)) {\n        g_magic_class = 0;\n        nLevel = nSorcerer;\n      }\n      else if ((key == \'C\') && ((nMask & 2) != 0)) {\n        g_magic_class = 1;\n        nLevel = nConjurer;\n      }\n      else if ((key == \'M\') && ((nMask & 4) != 0)) {\n        g_magic_class = 2;\n        nLevel = nMagician;\n      }\n      else {\n        if (key != 0x57) {\n          return 0;\n        }\n        if ((nMask & 8) == 0) {\n          return 0;\n        }\n        g_magic_class = 3;\n        nLevel = nWizard;\n      }\n    }\n    clear_input_flag();\n    nMask = g_abSpells_thru_level[(long)(short)(nLevel + -1) + (g_magic_class / 3) * 7];\n    g_spell_index = prompt_cancel_only(nMask,print_spell_name_padded,(long)g_magic_class,0L);\n    clear_requester();\n    if (g_spell_index != ~SPELL_C_MAFL) {\n      nSpell = g_spell_index;\n      g_spell_index += g_class_spell_base[g_magic_class] * 22;\n      g_bSpell_level_req = g_spell_menu_level[(long)(short)nSpell + (g_magic_class / 3) * 0x16] + 1;\n      return 1;\n    }\n  }\n  return 0;\n}',
     '{\n  ushort nMask;\n  short nCount;\n  short nFirstRow;\n  short key;\n  char keys [4];\n  char nConjurer;\n  char nMagician;\n  char nSorcerer;\n  char nWizard;\n  char nLevel;\n  \n  if (!g_bInput_was_mouse) {\n    return prompt_spell_code();\n  }\n  clear_requester();\n  nMask = 0;\n  nCount = 0;\n  if ((nSorcerer = g_characters[g_party_slot_to_char[g_spell_caster_slot]].pSpell_level[0]) != \'\\0\') {\n    nMask |= 1;\n    g_magic_class = 0;\n    nLevel = nSorcerer;\n    nCount++;\n  }\n  if ((nConjurer = g_characters[g_party_slot_to_char[g_spell_caster_slot]].pSpell_level[1]) != \'\\0\') {\n    nMask |= 2;\n    g_magic_class = 1;\n    nLevel = nConjurer;\n    nCount++;\n  }\n  if ((nMagician = g_characters[g_party_slot_to_char[g_spell_caster_slot]].pSpell_level[2]) != \'\\0\') {\n    nMask |= 4;\n    g_magic_class = 2;\n    nLevel = nMagician;\n    nCount++;\n  }\n  if ((nWizard = g_characters[g_party_slot_to_char[g_spell_caster_slot]].pSpell_level[3]) != \'\\0\') {\n    nMask |= 8;\n    g_magic_class = 3;\n    nLevel = nWizard;\n    nCount++;\n  }\n  if (nCount == 0) {\n    print_string("He has no magic powers!!");\n    scroll_delay(3);\n    clear_requester();\n  }\n  else {\n    if (nCount > 1) {\n      print_string("\\n\\nWhat type of spell:\\n");\n      nFirstRow = g_text_row + 1;\n      nCount = 0;\n      if ((nMask & 2) != 0) {\n        print_string("\\nConjurer");\n        keys[nCount++] = \'C\';\n      }\n      if ((nMask & 4) != 0) {\n        print_string("\\nMagician");\n        keys[nCount++] = \'M\';\n      }\n      if ((nMask & 1) != 0) {\n        print_string("\\nSorcerer");\n        keys[nCount++] = \'S\';\n      }\n      if ((nMask & 8) != 0) {\n        print_string("\\nWizard");\n        keys[nCount++] = \'W\';\n      }\n      set_valid_choices((g_text_row - nCount) + 1,g_text_row);\n      key = wait_for_input();\n      clear_valid_choices();\n      clear_requester();\n      if (((short)(nFirstRow + 0x10e) <= key) &&\n         (key < (short)(nCount + nFirstRow + 0x10e))) {\n        key = keys[(short)((key - INPUT_MENU_1) - nFirstRow)];\n      }\n      if ((key == INPUT_S) && ((nMask & 1) != 0)) {\n        g_magic_class = 0;\n        nLevel = nSorcerer;\n      }\n      else if ((key == \'C\') && ((nMask & 2) != 0)) {\n        g_magic_class = 1;\n        nLevel = nConjurer;\n      }\n      else if ((key == \'M\') && ((nMask & 4) != 0)) {\n        g_magic_class = 2;\n        nLevel = nMagician;\n      }\n      else {\n        if (key != 0x57) {\n          return 0;\n        }\n        if ((nMask & 8) == 0) {\n          return 0;\n        }\n        g_magic_class = 3;\n        nLevel = nWizard;\n      }\n    }\n    clear_input_flag();\n    nMask = g_abSpells_thru_level[(g_magic_class / 3) * 7 + (long)(short)(nLevel + -1)];\n    g_spell_index = prompt_cancel_only(nMask,print_spell_name_padded,(long)g_magic_class,0L);\n    clear_requester();\n    if (g_spell_index != 0xff) {\n      g_bSpell_level_req =\n           g_spell_menu_level[(g_magic_class / 3) * 0x16 + (long)(short)g_spell_index] + 1;\n      g_spell_index = ((char *)g_class_spell_base)[g_magic_class] * 22 + g_spell_index;\n      return 1;\n    }\n  }\n  return 0;\n}'),

    # award_treasure_and_xp: eleven slots and two saved registers, with
    # three of the slots doing double duty -- the totals become the
    # per-head shares when they are divided, the kill counter becomes the
    # payout slot, and the tally index becomes the retry count. The gold
    # and item masks are long registers ANDed with Random directly, the
    # zero item is bumped with addq rather than assigned, and the two
    # name tables share one store into the string pointer. Residue: the
    # item base sits in a long D4 in the program and a word one here,
    # and the trap arm's scroll_delay is cross-jumped into the treasure
    # arm's -- the program keeps both, its trap path clearing D0 first.
    ('{\n  byte from_level;\n  byte type_mask;\n  long roll;\n  long xp_each;\n  ushort n;\n  short tries;\n  uint chance;\n  short nAlive;\n  long gold_each;\n  long item_slot;\n  char **pName;\n  short target;\n  ushort xp;\n  ushort slot;\n  short at;\n  BT_ITEM item;\n  ushort nItems;\n  long xp_total;\n  long gold_total;\n  \n  restore_scroll_speed();\n  g_trap_type = CHEST_TRAP_NONE;\n  if (g_picture_set != PICSET_CITY) {\n    chest_encounter();\n  }\n  load_bpics(BPIC_TREASURE);\n  draw_picture_by_name("Treasure!");\n  for (at = 0; at < 7; at++) {\n    *(byte *)((long)vdi_ptsin + at + 0x100) = 0;\n  }\n  gold_total = 0;\n  xp_total = 0;\n  nItems = 0;\n  for (at = 0; at < 0x10; at++) {\n    if ((g_kill_type[at] != 0) && (g_kill_count[at] != 0)) {\n      xp = g_monster_xp[g_kill_type[at]];\n      if (0xf < g_kill_type[at]) {\n        xp = xp << 8;\n      }\n      from_level = g_level_gold_mask[g_dungeon_level];\n                    /* long Random(void)   [XBIOS $11] */\n      roll = Random();\n      for (n = 1; n <= g_kill_count[at]; n++) {\n                    /* long Random(void)   [XBIOS $11] */\n        chance = Random();\n        if ((chance & 7) == 0) {\n          nItems++;\n        }\n        xp_total += (short)xp;\n        if (g_trap_type == CHEST_TRAP_NONE) {\n          gold_total += (short)((ushort)from_level & (ushort)roll);\n        }\n      }\n    }\n  }\n  clear_requester();\n  nAlive = find_last_active_member();\n  print_string("Each character receives ");\n  xp_each = xp_total / (long)nAlive;\n  print_number(xp_each,0);\n  print_string(" experience points for valor and battle knowledge, and ");\n  gold_each = gold_total / (long)nAlive;\n  for (slot = 1; (short)slot < 7; slot++) {\n    if ((g_characters[g_party_slot_to_char[(short)slot]].status &\n        (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0) {\n      add_experience(slot,xp_each);\n      add_gold(slot,gold_each);\n      if (g_characters[g_party_slot_to_char[(short)slot]].wBattles != 0xffff) {\n        g_characters[g_party_slot_to_char[(short)slot]].wBattles =\n             g_characters[g_party_slot_to_char[(short)slot]].wBattles + 1;\n      }\n    }\n  }\n  print_number(gold_each,0);\n  print_string(" pieces of gold.\\n\\n");\n  if (g_trap_type == CHEST_TRAP_NONE) {\n    if ((nItems == 0) && (3 < g_dungeon_level)) {\n      nItems = 1;\n    }\n    if (g_level_max_items[g_dungeon_level] < nItems) {\n      nItems = g_level_max_items[g_dungeon_level];\n    }\n    for (; nItems != 0; nItems--) {\n      scroll_delay(5);\n      from_level = g_level_type_base[g_dungeon_level];\n      type_mask = g_level_type_mask[g_dungeon_level];\n                    /* long Random(void)   [XBIOS $11] */\n      roll = Random();\n      item = (ushort)from_level + ((ushort)type_mask & (ushort)roll);\n      if (item == ITEMID_NONE) {\n        item = ITEMID_TORCH;\n      }\n                    /* long Random(void)   [XBIOS $11] */\n      chance = Random();\n      if ((chance & 7) == 7) {\n        item = item | 0x4000;\n      }\n      do {\n        target = pick_random_party_target();\n      } while (target == 0);\n      tries = 1;\n      while (((g_characters[g_party_slot_to_char[target]].status &\n              (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0 ||\n             (item_slot = find_item_slot(target,item), (short)item_slot == 0))) {\n        target--;\n        if (target == 0) {\n          target = 6;\n        }\n        if (tries == 6) {\n          return;\n        }\n        tries++;\n      }\n      print_string("\\n");\n      pick_party_member(target);\n      print_string(" found a ");\n      if ((item & 0x4000) == ITEMID_NONE) {\n        pName = g_item_name_ptrs + (short)(item & 0xff);\n      }\n      else {\n        pName = g_item_type_name_ptrs + (g_item_type_by_id[(short)(item & 0xff)] & 0xf);\n      }\n      print_string(*pName);\n    }\n    scroll_delay(8);\n  }\n  else {\n    scroll_delay(10);\n  }\n}',
     '{\n  long gold_total;\n  long xp_total;\n  ushort nItems;\n  BT_ITEM item;\n  short at;\n  ushort slot;\n  ushort xp;\n  ushort goldRoll;\n  short target;\n  short nAlive;\n  char *pName;\n  \n  restore_scroll_speed();\n  g_trap_type = CHEST_TRAP_NONE;\n  if (g_picture_set != PICSET_CITY) {\n    chest_encounter();\n  }\n  load_bpics(BPIC_TREASURE);\n  draw_picture_by_name("Treasure!");\n  for (at = 0; at <= 6; at++) {\n    ((char (*)[0x100])vdi_ptsin)[1][at] = 0;\n  }\n  gold_total = 0;\n  xp_total = 0;\n  nItems = 0;\n  for (at = 0; at <= 15; at++) {\n    if ((g_kill_type[at] != 0) && (g_kill_count[at] != 0)) {\n      xp = g_monster_xp[g_kill_type[at]];\n      if (16 <= g_kill_type[at]) {\n        xp = xp << 8;\n      }\n                    /* long Random(void)   [XBIOS $11] */\n      goldRoll = Random() & (ulong)g_level_gold_mask[g_dungeon_level];\n      for (slot = 1; slot <= g_kill_count[at]; slot++) {\n                    /* long Random(void)   [XBIOS $11] */\n        if ((Random() & 7) == 0) {\n          nItems++;\n        }\n        xp_total += (short)xp;\n        if (g_trap_type == CHEST_TRAP_NONE) {\n          gold_total += (short)goldRoll;\n        }\n      }\n    }\n  }\n  clear_requester();\n  nAlive = find_last_active_member();\n  print_string("Each character receives ");\n  xp_total /= (long)nAlive;\n  print_number(xp_total,0);\n  print_string(" experience points for valor and battle knowledge, and ");\n  gold_total /= (long)nAlive;\n  for (slot = 1; (short)slot < 7; slot++) {\n    if ((g_characters[g_party_slot_to_char[(short)slot]].status &\n        (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0) {\n      add_experience(slot,xp_total);\n      add_gold(slot,gold_total);\n      if (g_characters[g_party_slot_to_char[(short)slot]].wBattles < 0xffff) {\n        g_characters[g_party_slot_to_char[(short)slot]].wBattles++;\n      }\n    }\n  }\n  print_number(gold_total,0);\n  print_string(" pieces of gold.\\n\\n");\n  if (g_trap_type != CHEST_TRAP_NONE) {\n    scroll_delay(10);\n    return;\n  }\n  if ((nItems == 0) && (4 <= g_dungeon_level)) {\n    nItems++;\n  }\n  if (nItems > g_level_max_items[g_dungeon_level]) {\n    nItems = g_level_max_items[g_dungeon_level];\n  }\n  for (; nItems != 0; nItems--) {\n    scroll_delay(5);\n                    /* long Random(void)   [XBIOS $11] */\n    item = (Random() & (ulong)g_level_type_mask[g_dungeon_level]) +\n           (ulong)g_level_type_base[g_dungeon_level];\n    if (item == ITEMID_NONE) {\n      item++;\n    }\n                    /* long Random(void)   [XBIOS $11] */\n    if ((Random() & 7) == 7) {\n      item |= 0x4000;\n    }\n    while ((target = pick_random_party_target()) == 0) {\n    }\n    at = 1;\n    while (((g_characters[g_party_slot_to_char[target]].status &\n            (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0 ||\n           ((find_item_slot(target,item)) == 0))) {\n      if (--target == 0) {\n        target = 6;\n      }\n      if (at == 6) {\n        return;\n      }\n      at++;\n    }\n    print_string("\\n");\n    pick_party_member(target);\n    print_string(" found a ");\n    if ((item & 0x4000) != ITEMID_NONE) {\n      pName = g_item_type_name_ptrs[(ushort)(g_item_type_by_id[item & 0xff] & 0xf)];\n    }\n    else {\n      pName = g_item_name_ptrs[(short)(item & 0xff)];\n    }\n    print_string(pName);\n  }\n  scroll_delay(8);\n}'),

    # cast_spell: eight framed words and one saved register. The item
    # local never existed -- find_item_of_class stores into the byte
    # global and every lookup indexes by it -- and the to-hit number is
    # the armour class slot itself, built by three compound operations
    # and clamped by two arms sharing one store. The spell effect is
    # split once into a dice index and a side count, both bytes, and the
    # damage loop adds each term to the long total in turn rather than
    # summing into a temporary.
    ('{\n  ushort item;\n  short roll;\n  short casterAc;\n  ushort chance;\n  uint rand;\n  byte *pEffect;\n  short toHit;\n  short targetAc;\n  ushort effect;\n  short stBonus;\n  short bonus;\n  ushort blow;\n  \n  g_monster_special = MATK_NONE;\n  bonus = 0;\n  if (g_current_actor < 0x80) {\n    targetAc = g_characters[g_party_slot_to_char[g_current_actor]].nAc;\n  }\n  else {\n    targetAc = (g_monster_stats[g_monster_group_type[g_current_actor & 0x7f]] & 0x1f)\n              - g_actor_effect[g_current_actor & 0x7f];\n    if (targetAc < 0) {\n      targetAc = 0;\n    }\n    targetAc = 10 - targetAc;\n  }\n  casterAc = g_characters[g_party_slot_to_char[g_spell_caster_slot]].nAc;\n  if (g_spell_caster_slot != 0) {\n    stBonus = g_characters[g_party_slot_to_char[g_spell_caster_slot]].\n              wSt - 0xf;\n    if (stBonus < 0) {\n      stBonus = 0;\n    }\n    bonus = stBonus;\n    item = find_item_of_class(1,g_spell_caster_slot);\n    g_random_target = (byte)item;\n    if (g_random_target != 0) {\n      g_monster_special = g_item_type_by_id[(short)(item & 0xff)] >> 4;\n      bonus = (ushort)(g_level_bonus2[(short)(item & 0xff)] >> 4) + stBonus;\n    }\n  }\n  toHit = (ushort)(byte)g_eff_fear +\n             ((casterAc - g_class_spell_cost\n                               [g_class_row\n                                               [g_characters\n                                                [g_party_slot_to_char\n                                                                [g_spell_caster_slot]\n                                                ].cls]]) - (ushort)(byte)g_eff_song_misc);\n  if (toHit < 0xb) {\n    if (toHit < -10) {\n      toHit = -10;\n    }\n  }\n  else {\n    toHit = 10;\n  }\n  if (targetAc < toHit) {\n    return FALSE;\n  }\n  if (g_spell_caster_slot == 0) {\n    g_monster_special =\n         (BT_MONSTER_ATTACK)(g_characters[g_party_slot_to_char[0]].wSt >> 5);\n    effect = g_characters[g_party_slot_to_char[0]].wSt & 0x1f | 0x20;\n  }\n  else {\n    item = find_item_of_class(1,g_spell_caster_slot);\n    g_random_target = (byte)item;\n    if (g_random_target == 0) {\n      if (g_characters[g_party_slot_to_char[g_spell_caster_slot]].cls\n          != CLASS_MONK) {\n        effect = 0;\n        goto LAB_00016b14;\n      }\n      effect = g_characters\n                [g_party_slot_to_char[g_spell_caster_slot]].wLevel >>\n                1;\n      if (0x1f < effect) {\n        effect = 0x1f;\n      }\n      pEffect = g_monster_spell_effect + (short)effect;\n    }\n    else {\n      pEffect = g_spell_effect + (short)(item & 0xff);\n    }\n    effect = (ushort)*pEffect;\n  }\nLAB_00016b14:\n  g_damage_total = 0;\n  for (blow = 0;\n      blow <=\n      g_characters[g_party_slot_to_char[g_spell_caster_slot]].\n      wPossessed_flag; blow++) {\n    roll = roll_dice(g_dice_mask[(short)effect >> 5] + 1,((byte)effect & 0x1f) + 1,0);\n    g_damage_total =\n         (long)(short)(g_slot_attr_bonus[g_spell_caster_slot] +\n                     (ushort)(byte)g_eff_song_spell + bonus) + (long)roll + g_damage_total;\n    roll = roll_dice(8,g_slot_weapon_bonus[g_spell_caster_slot],0);\n    g_damage_total = ((long)roll + g_damage_total) - (uint)(byte)g_eff_fear;\n  }\n                    /* long Random(void)   [XBIOS $11] */\n  if ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].cls ==\n       CLASS_HUNTER) &&\n     (chance = g_characters[g_party_slot_to_char[g_spell_caster_slot]].\n              wCriticalChance, rand = Random(), (rand & 0xff) < (uint)chance)) {\n    g_monster_special = MATK_DEATH;\n  }\n  return TRUE;\n}',
     '{\n  ushort blow;\n  short bonus;\n  short stBonus;\n  short effect;\n  short targetAc;\n  short casterAc;\n  byte diceIdx;\n  byte sides;\n  \n  g_monster_special = MATK_NONE;\n  bonus = 0;\n  if (g_current_actor < 0x80) {\n    targetAc = g_characters[g_party_slot_to_char[g_current_actor]].nAc;\n  }\n  else {\n    targetAc = (g_monster_stats[g_monster_group_type[(uint)(g_current_actor & 0x7f)]] & 0x1f)\n              - g_actor_effect[(uint)(g_current_actor & 0x7f)];\n    if (targetAc < 0) {\n      targetAc = 0;\n    }\n    targetAc = 10 - targetAc;\n  }\n  casterAc = g_characters[g_party_slot_to_char[g_spell_caster_slot]].nAc;\n  if (g_spell_caster_slot != 0) {\n    stBonus = g_characters[g_party_slot_to_char[g_spell_caster_slot]].wSt - 0xf;\n    if (stBonus < 0) {\n      stBonus = 0;\n    }\n    bonus = stBonus;\n    g_random_target = find_item_of_class(1,g_spell_caster_slot);\n    if (g_random_target != 0) {\n      g_monster_special = g_item_type_by_id[g_random_target] >> 4;\n      bonus += g_level_bonus2[g_random_target] >> 4;\n    }\n  }\n  casterAc -= g_class_spell_cost[g_class_row[g_characters[g_party_slot_to_char[g_spell_caster_slot]].cls]];\n  casterAc -= g_eff_song_misc;\n  casterAc += g_eff_fear;\n  if (10 < casterAc) {\n    casterAc = 10;\n  }\n  else if (casterAc < -10) {\n    casterAc = -10;\n  }\n  if (casterAc > targetAc) {\n    return FALSE;\n  }\n  if (g_spell_caster_slot == 0) {\n    g_monster_special = g_characters[g_party_slot_to_char[0]].wSt >> 5;\n    effect = g_characters[g_party_slot_to_char[0]].wSt & 0x1f | 0x20;\n  }\n  else {\n    g_random_target = find_item_of_class(1,g_spell_caster_slot);\n    if (g_random_target == 0) {\n      if (g_characters[g_party_slot_to_char[g_spell_caster_slot]].cls == CLASS_MONK) {\n        effect = g_characters[g_party_slot_to_char[g_spell_caster_slot]].wLevel >> 1;\n        if (0x1f < effect) {\n          effect = 0x1f;\n        }\n        effect = g_monster_spell_effect[effect];\n      }\n      else {\n        effect = 0;\n      }\n    }\n    else {\n      effect = g_spell_effect[g_random_target];\n    }\n  }\n  diceIdx = effect >> 5;\n  sides = effect & 0x1f;\n  g_damage_total = 0;\n  for (blow = 0; blow <= g_characters[g_party_slot_to_char[g_spell_caster_slot]].wPossessed_flag; blow++) {\n    g_damage_total += roll_dice(g_dice_mask[diceIdx] + 1,sides + 1,0);\n    g_damage_total += bonus + g_eff_song_spell + g_slot_attr_bonus[g_spell_caster_slot];\n    g_damage_total += roll_dice(8,g_slot_weapon_bonus[g_spell_caster_slot],0);\n    g_damage_total -= g_eff_fear;\n  }\n                    /* long Random(void)   [XBIOS $11] */\n  if ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].cls == CLASS_HUNTER) &&\n     ((Random() & 0xff) < (ulong)g_characters[g_party_slot_to_char[g_spell_caster_slot]].wCriticalChance)) {\n    g_monster_special = MATK_DEATH;\n  }\n  return TRUE;\n}'),

    # sound_driver_tick: one framed word, the score-loop's done flag.
    # The channel walks A5 and the two PSG ports sit in A4 and A3; the
    # score byte is D7, the channel index D6, and D5 is the octave inside
    # the loop and the mixer byte after it -- the same register, which is
    # why the mixer is written through the octave local. Every envelope
    # step is a compound assignment on the channel struct, the vibrato
    # rising arm comes first with the zero case as the trailing else, the
    # note-timer test puts the envelope chain first and the score reader
    # in its else, the note number is masked in place, and both divisions
    # are signed -- an unsigned one calls a library routine instead.
    ('{\n  SND_CHANNEL *pCh;\n  byte *psgWrite;\n  byte *psgSelect;\n  ushort cmd;\n  short ch;\n  ushort octave;\n  BOOL8 done;\n  short phase;\n  \n  psgSelect = (byte *)0x00FF8800L;\n  psgWrite = (byte *)0x00FF8802L;\n  for (ch = 0; ch < 3; ch++) {\n    pCh = g_snd_channels + ch;\n    if (pCh->pInstrument->nVibrato_rate == 0) {\n      pCh->nVibrato_pos = 0;\n    }\n    else if (pCh->nVibrato_up == 0) {\n      pCh->nVibrato_pos =\n           pCh->nVibrato_pos - pCh->pInstrument->nVibrato_rate;\n      if (pCh->nVibrato_pos <= -pCh->pInstrument->nVibrato_depth) {\n        pCh->nVibrato_pos = -pCh->pInstrument->nVibrato_depth;\n        pCh->nVibrato_up = 1;\n      }\n    }\n    else {\n      pCh->nVibrato_pos =\n           pCh->pInstrument->nVibrato_rate + pCh->nVibrato_pos;\n      if (pCh->pInstrument->nVibrato_depth <= pCh->nVibrato_pos) {\n        pCh->nVibrato_pos = pCh->pInstrument->nVibrato_depth;\n        pCh->nVibrato_up = 0;\n      }\n    }\n    if (0 < pCh->nNote_timer) {\n      pCh->nNote_timer--;\n    }\n    if (pCh->nNote_timer == pCh->pInstrument->nRelease_at) {\n      pCh->nPhase = 3;\n    }\n    if (pCh->nNote_timer < 1) {\n      if (pCh->pScore != (byte *)0x0) {\n        done = false;\n        while (!done) {\n          cmd = *pCh->pScore++;\n          if ((cmd & 0x80) == 0) {\n            if (cmd == 1) {\n              pCh->pScore = pCh->pScore_start;\n            }\n            else if (cmd == 2) {\n              pCh->pScore = (byte *)0x0;\n              pCh->nNote_timer = 0;\n              done = true;\n            }\n          }\n          else if ((cmd & 0x40) == 0) {\n            pCh->nNote_timer = pCh->nNote_len;\n            pCh->nVolume = 0;\n            done = true;\n            if ((cmd & 0x3f) == 0) {\n              phase = 3;\n            }\n            else {\n              octave = pCh->pInstrument->nOctave_shift +\n                      (short)((uint)(short)(cmd & 0x3f) / 0xc);\n              if ((short)octave < 0) {\n                octave = 0;\n              }\n              pCh->nBase_period =\n                   g_anNote_periods[(short)((uint)(short)(cmd & 0x3f) % 0xc)] >>\n                   (octave & 0x3f);\n              phase = 1;\n            }\n            pCh->nPhase = phase;\n          }\n          else {\n            pCh->nNote_len = (cmd & 0x3f) * g_nTempo;\n          }\n        }\n      }\n    }\n    else if (pCh->nPhase == 1) {\n      pCh->nVolume += pCh->pInstrument->nAttack_rate;\n      if (pCh->pInstrument->nPeak_volume < pCh->nVolume) {\n        pCh->nVolume = pCh->pInstrument->nPeak_volume;\n        pCh->nPhase++;\n      }\n    }\n    else if (pCh->nPhase == 2) {\n      pCh->nVolume -= pCh->pInstrument->nDecay_rate;\n      if (pCh->nVolume < pCh->pInstrument->nSustain_level) {\n        pCh->nVolume = pCh->pInstrument->nSustain_level;\n      }\n    }\n    else if ((pCh->nPhase == 3) &&\n            (pCh->nVolume = pCh->nVolume - pCh->pInstrument->nRelease_rate,\n            pCh->nVolume < 0)) {\n      pCh->nVolume = 0;\n    }\n    pCh->nPeriod =\n         (short)*(char *)&pCh->nVibrato_pos + pCh->nBase_period;\n    if (pCh->nPeriod < 0) {\n      pCh->nPeriod = 0;\n    }\n    else if (0xfff < pCh->nPeriod) {\n      pCh->nPeriod = 0xfff;\n    }\n  }\n  *psgSelect = 7;\n  cmd = *psgSelect;\n  cmd = cmd | 0x3f;\n  if (((g_snd_channels[0].pInstrument)->nTone_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    cmd = cmd & 0xfe;\n  }\n  if (((g_snd_channels[1].pInstrument)->nTone_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    cmd = cmd & 0xfd;\n  }\n  if (((g_snd_channels[2].pInstrument)->nTone_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    cmd = cmd & 0xfb;\n  }\n  if (((g_snd_channels[0].pInstrument)->nNoise_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    cmd = cmd & 0xf7;\n  }\n  if (((g_snd_channels[1].pInstrument)->nNoise_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    cmd = cmd & 0xef;\n  }\n  if (((g_snd_channels[2].pInstrument)->nNoise_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    cmd = cmd & 0xdf;\n  }\n  *psgSelect = 7;\n  *psgWrite = cmd;\n  *psgSelect = 0;\n  *psgWrite = (byte)g_snd_channels[0].nPeriod;\n  *psgSelect = 1;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[0].nPeriod + 0));\n  *psgSelect = 2;\n  *psgWrite = (byte)g_snd_channels[1].nPeriod;\n  *psgSelect = 3;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[1].nPeriod + 0));\n  *psgSelect = 4;\n  *psgWrite = (byte)g_snd_channels[2].nPeriod;\n  *psgSelect = 5;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[2].nPeriod + 0));\n  *psgSelect = 8;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[0].nVolume + 0));\n  *psgSelect = 9;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[1].nVolume + 0));\n  *psgSelect = 10;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[2].nVolume + 0));\n}',
     '{\n  SND_CHANNEL *pCh;\n  byte *psgWrite;\n  byte *psgSelect;\n  short cmd;\n  short ch;\n  ushort octave;\n  short done;\n  \n  psgSelect = (byte *)0x00FF8800L;\n  psgWrite = (byte *)0x00FF8802L;\n  for (ch = 0; ch < 3; ch++) {\n    pCh = g_snd_channels + ch;\n    if (pCh->pInstrument->nVibrato_rate != 0) {\n      if (pCh->nVibrato_up != 0) {\n        pCh->nVibrato_pos += pCh->pInstrument->nVibrato_rate;\n        if (pCh->nVibrato_pos >= pCh->pInstrument->nVibrato_depth) {\n          pCh->nVibrato_pos = pCh->pInstrument->nVibrato_depth;\n          pCh->nVibrato_up = 0;\n        }\n      }\n      else {\n        pCh->nVibrato_pos -= pCh->pInstrument->nVibrato_rate;\n        if (pCh->nVibrato_pos <= -pCh->pInstrument->nVibrato_depth) {\n          pCh->nVibrato_pos = -pCh->pInstrument->nVibrato_depth;\n          pCh->nVibrato_up = 1;\n        }\n      }\n    }\n    else {\n      pCh->nVibrato_pos = 0;\n    }\n    if (0 < pCh->nNote_timer) {\n      pCh->nNote_timer--;\n    }\n    if (pCh->nNote_timer == pCh->pInstrument->nRelease_at) {\n      pCh->nPhase = 3;\n    }\n    if (0 < pCh->nNote_timer) {\n      if (pCh->nPhase == 1) {\n        pCh->nVolume += pCh->pInstrument->nAttack_rate;\n        if (pCh->nVolume > pCh->pInstrument->nPeak_volume) {\n          pCh->nVolume = pCh->pInstrument->nPeak_volume;\n          pCh->nPhase++;\n        }\n      }\n      else if (pCh->nPhase == 2) {\n        pCh->nVolume -= pCh->pInstrument->nDecay_rate;\n        if (pCh->nVolume < pCh->pInstrument->nSustain_level) {\n          pCh->nVolume = pCh->pInstrument->nSustain_level;\n        }\n      }\n      else if (pCh->nPhase == 3) {\n        pCh->nVolume -= pCh->pInstrument->nRelease_rate;\n        if (pCh->nVolume < 0) {\n          pCh->nVolume = 0;\n        }\n      }\n    }\n    else if (pCh->pScore != (byte *)0x0) {\n      done = 0;\n      while (done == 0) {\n        cmd = *pCh->pScore++;\n        if ((cmd & 0x80) != 0) {\n          if ((cmd & 0x40) != 0) {\n            cmd &= 0x3f;\n            pCh->nNote_len = cmd * g_nTempo;\n          }\n          else {\n            cmd &= 0x3f;\n            pCh->nNote_timer = pCh->nNote_len;\n            pCh->nVolume = 0;\n            done = 1;\n            if (cmd != 0) {\n              octave = cmd / 12 + pCh->pInstrument->nOctave_shift;\n              if ((short)octave < 0) {\n                octave = 0;\n              }\n              pCh->nBase_period = g_anNote_periods[cmd % 12] >> octave;\n              pCh->nPhase = 1;\n            }\n            else {\n              pCh->nPhase = 3;\n            }\n          }\n        }\n        else {\n          switch (cmd) {\n          case 1:\n            pCh->pScore = pCh->pScore_start;\n            break;\n          case 2:\n            pCh->pScore = (byte *)0x0;\n            pCh->nNote_timer = 0;\n            done = 1;\n          }\n        }\n      }\n    }\n    pCh->nPeriod = pCh->nBase_period + (short)*(char *)&pCh->nVibrato_pos;\n    if (pCh->nPeriod < 0) {\n      pCh->nPeriod = 0;\n    }\n    else if (0xfff < pCh->nPeriod) {\n      pCh->nPeriod = 0xfff;\n    }\n  }\n  *psgSelect = 7;\n  octave = *psgSelect;\n  octave |= 0x3f;\n  if (((g_snd_channels[0].pInstrument)->nTone_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    octave &= 0xfe;\n  }\n  if (((g_snd_channels[1].pInstrument)->nTone_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    octave &= 0xfd;\n  }\n  if (((g_snd_channels[2].pInstrument)->nTone_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    octave &= 0xfb;\n  }\n  if (((g_snd_channels[0].pInstrument)->nNoise_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    octave &= 0xf7;\n  }\n  if (((g_snd_channels[1].pInstrument)->nNoise_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    octave &= 0xef;\n  }\n  if (((g_snd_channels[2].pInstrument)->nNoise_enable != 0) &&\n     (g_snd_channels[0].pScore != (byte *)0x0)) {\n    octave &= 0xdf;\n  }\n  *psgSelect = 7;\n  *psgWrite = octave;\n  *psgSelect = 0;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[0].nPeriod + 1));\n  *psgSelect = 1;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[0].nPeriod + 0));\n  *psgSelect = 2;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[1].nPeriod + 1));\n  *psgSelect = 3;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[1].nPeriod + 0));\n  *psgSelect = 4;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[2].nPeriod + 1));\n  *psgSelect = 5;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[2].nPeriod + 0));\n  *psgSelect = 8;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[0].nVolume + 0));\n  *psgSelect = 9;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[1].nVolume + 0));\n  *psgSelect = 10;\n  *psgWrite = (*(byte *)((char *)&g_snd_channels[2].nVolume + 0));\n}'),

    # chest_encounter: three framed words -- the damage total, a length
    # that doubles as the dice counter, and the input key. The party slot
    # is never a local: prompt_cancel stores straight into the byte global
    # and the store's own flags are the zero test, and every character
    # lookup indexes by that byte. The examined-mask shift carries no
    # 0x3f, both message tails are written in full, and each of the four
    # menu arms names the caller-visible global directly.
    ('{\n  char *pcMsg2;\n  char *pcMsg;\n  long rand;\n  BT_INPUT key;\n  ushort slot;\n  BOOL16 paid;\n  short len;\n  uint roll;\n  long hit;\n  short n;\n  short damage;\n  \n  load_bpics(BPIC_CHEST);\n  draw_picture_by_name("Chest");\n                    /* long Random(void)   [XBIOS $11] */\n  damage = (ushort)g_dungeon_level * 4 + (Random() & 3);\n  g_trap_type = g_level_trap[damage];\n  g_party_spell[0] = 0;\nLAB_0001f854:\n  clear_requester();\n  print_string("There is a chest here. Will you:\\n\\nExamine it\\nOpen chest\\nDisarm it\\nTrap Zap\\nLeave it");\nLAB_0001f868:\n  set_valid_choices(3,7);\n  key = wait_for_input();\n  clear_valid_choices();\n  if ((key == 0x45) || (key == INPUT_MENU_4)) goto LAB_0001f994;\n  if ((key == 0x4f) || (key == INPUT_MENU_5)) goto LAB_0001fbc6;\n  if ((key == 0x44) || (key == INPUT_MENU_6)) goto LAB_0001fa92;\n  if ((key == INPUT_T) || (key == INPUT_MENU_7)) goto LAB_0001f8ee;\n  if ((key != 0x4c) && (key != INPUT_MENU_8)) goto LAB_0001f868;\n  g_trap_type += CHEST_POISON_NEEDLE;\n  goto LAB_0001fd6e;\nLAB_0001f8ee:\n  clear_requester();\n  print_string("\\n\\nWho will cast it?");\n  slot = prompt_cancel();\n  g_spell_caster_slot = (byte)slot;\n  if ((g_spell_caster_slot == 0) ||\n     (((g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].status &\n       (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0 ||\n      (g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].pSpell_level\n       [1] == 0)))) goto LAB_0001f854;\n  g_spell_index = SPELL_C_TRZP;\n  g_caster_slot = g_spell_caster_slot;\n  paid = deduct_spell_points();\n  if (paid != FALSE) goto LAB_0001fbae;\n  clear_requester();\n  pcMsg2 = "\\n\\nNot enough spell points.";\n  goto LAB_0001fa86;\nLAB_0001f994:\n  clear_requester();\n  print_string("\\n\\nWho will examine it?");\n  slot = prompt_cancel();\n  g_spell_caster_slot = (byte)slot;\n  if (g_spell_caster_slot == 0) goto LAB_0001f854;\n  if ((ushort)(g_party_spell[0] & 1 << (g_spell_caster_slot & 0x3f)) != 0)\n  goto LAB_0001fa7a;\n  g_party_spell[0] = (byte)(1 << (g_spell_caster_slot & 0x3f)) | g_party_spell[0];\n  if ((g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].status &\n      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto LAB_0001f854;\n                    /* long Random(void)   [XBIOS $11] */\n  roll = Random();\n  if (((roll & 3) == 0) && (g_trap_type != CHEST_TRAP_NONE)) {\n    clear_requester();\n    print_string("\\n\\nIt looks like a ");\n    pcMsg = g_apszTrap_names[(short)g_trap_type];\n  }\n  else {\n    clear_requester();\n    pcMsg = "\\n\\nYou found nothing.";\n  }\n  print_string(pcMsg);\n  scroll_delay(6);\n  goto LAB_0001f854;\nLAB_0001fa7a:\n  clear_requester();\n  pcMsg2 = "\\n\\nHe already checked.";\nLAB_0001fa86:\n  print_line_delay(pcMsg2);\n  goto LAB_0001f854;\nLAB_0001fa92:\n  clear_requester();\n  print_string("\\n\\nWho will disarm it?");\n  slot = prompt_cancel();\n  g_spell_caster_slot = (byte)slot;\n  if ((g_spell_caster_slot == 0) ||\n     ((g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].status &\n      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0)) goto LAB_0001f854;\n  clear_requester();\n  print_string("\\n\\nEnter trap name:\\n\\n");\n  len = prompt_name_input();\n  if (len == 0) goto LAB_0001f854;\n  print_string("\\n\\n");\n  if ((g_trap_type != CHEST_TRAP_NONE) &&\n     (rand = strcmp(g_pInput_text,g_apszTrap_names[(short)g_trap_type]),\n     (short)rand != 0)) {\n    g_current_actor = g_spell_caster_slot;\n    slot = g_characters\n            [g_party_slot_to_char[g_spell_caster_slot]].wLk;\n                    /* long Random(void)   [XBIOS $11] */\n    roll = Random();\n    if ((uint)slot < (roll & 0xff)) {\n                    /* long Random(void)   [XBIOS $11] */\n      roll = Random();\n      if ((roll & 3) == 0) goto LAB_0001fc26;\n      clear_requester();\n      pcMsg2 = "Disarm failed!";\n      goto LAB_0001fa86;\n    }\n  }\nLAB_0001fbae:\n  clear_requester();\n  print_line_delay("\\n\\nYou disarmed it!");\n  goto LAB_0001fd68;\nLAB_0001fbc6:\n  print_string("\\n\\nWho will open it?");\n  slot = prompt_cancel();\n  g_spell_caster_slot = (byte)slot;\n  if ((g_spell_caster_slot == 0) ||\n     ((g_characters[g_party_slot_to_char[(short)(slot & 0xff)]].status &\n      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0)) goto LAB_0001f854;\n  g_current_actor = g_spell_caster_slot;\n  if (g_trap_type == CHEST_TRAP_NONE) goto LAB_0001fd6e;\nLAB_0001fc26:\n  clear_requester();\n  print_string("\\n\\nYou set off a ");\n  print_line_delay(g_apszTrap_names[(short)g_trap_type]);\n  damage = 0;\n  for (n = g_dungeon_level + 1; n != 0; n--) {\n    damage += g_trap_damage[(short)g_trap_type];\n  }\n  g_damage_total = 0;\n  for (; damage != 0; damage--) {\n                    /* long Random(void)   [XBIOS $11] */\n    roll = Random();\n    g_damage_total += (roll & 3) + 1;\n  }\n  if (CHEST_BLADES < g_trap_type) {\n    g_current_actor = 0;\n  }\n  do {\n    g_monster_special = g_trap_effect[(short)g_trap_type];\n    g_caster_slot = 0x80;\n    g_monster_group_type[0] = g_dungeon_level * \'\\x10\' + 0x10;\n    hit = resolve_hit_check();\n    if ((short)hit == 0) {\n      if (g_close_call == 0) {\n        g_monster_special = MATK_NONE;\n        g_damage_total = 0;\n      }\n      else {\n        g_damage_total = (long)g_damage_total >> 1;\n      }\n    }\n    apply_status_effect(g_current_actor);\n  } while ((CHEST_BLADES < g_trap_type) &&\n          (g_current_actor = g_current_actor + 1, g_current_actor < 7));\n  redraw_status_area();\nLAB_0001fd68:\n  g_trap_type = CHEST_TRAP_NONE;\nLAB_0001fd6e:\n  return 0;\n}',
     '{\n  short damage;\n  short len;\n  BT_INPUT key;\n  \n  load_bpics(BPIC_CHEST);\n  draw_picture_by_name("Chest");\n                    /* long Random(void)   [XBIOS $11] */\n  damage = (Random() & 3) + (ushort)g_dungeon_level * 4;\n  g_trap_type = g_level_trap[damage];\n  g_party_spell[0] = 0;\nLAB_0001f854:\n  clear_requester();\n  print_string("There is a chest here. Will you:\\n\\nExamine it\\nOpen chest\\nDisarm it\\nTrap Zap\\nLeave it");\nLAB_0001f868:\n  set_valid_choices(3,7);\n  key = wait_for_input();\n  clear_valid_choices();\n  if ((key == 0x45) || (key == INPUT_MENU_4)) goto LAB_0001f994;\n  if ((key == 0x4f) || (key == INPUT_MENU_5)) goto LAB_0001fbc6;\n  if ((key == 0x44) || (key == INPUT_MENU_6)) goto LAB_0001fa92;\n  if ((key == INPUT_T) || (key == INPUT_MENU_7)) goto LAB_0001f8ee;\n  if ((key != 0x4c) && (key != INPUT_MENU_8)) goto LAB_0001f868;\n  g_trap_type += CHEST_POISON_NEEDLE;\n  return 0;\nLAB_0001f8ee:\n  clear_requester();\n  print_string("\\n\\nWho will cast it?");\n  if ((g_spell_caster_slot = prompt_cancel()) == 0) goto LAB_0001f854;\n  if (((g_characters[g_party_slot_to_char[g_spell_caster_slot]].status &\n       (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) ||\n     (g_characters[g_party_slot_to_char[g_spell_caster_slot]].pSpell_level[1] == 0)) goto LAB_0001f854;\n  g_spell_index = SPELL_C_TRZP;\n  g_caster_slot = g_spell_caster_slot;\n  if ((deduct_spell_points()) != FALSE) goto LAB_0001fbae;\n  clear_requester();\n  print_line_delay("\\n\\nNot enough spell points.");\n  goto LAB_0001f854;\nLAB_0001f994:\n  clear_requester();\n  print_string("\\n\\nWho will examine it?");\n  if ((g_spell_caster_slot = prompt_cancel()) == 0) goto LAB_0001f854;\n  if ((1 << g_spell_caster_slot & g_party_spell[0]) == 0) goto LAB_0001fa8e;\n  clear_requester();\n  print_line_delay("\\n\\nHe already checked.");\n  goto LAB_0001f854;\nLAB_0001fa8e:\n  g_party_spell[0] |= 1 << g_spell_caster_slot;\n  if ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].status &\n      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto LAB_0001f854;\n                    /* long Random(void)   [XBIOS $11] */\n  if (((Random() & 3) == 0) && (g_trap_type != CHEST_TRAP_NONE)) {\n    clear_requester();\n    print_string("\\n\\nIt looks like a ");\n    print_string(g_apszTrap_names[(short)g_trap_type]);\n  }\n  else {\n    clear_requester();\n    print_string("\\n\\nYou found nothing.");\n  }\n  scroll_delay(6);\n  goto LAB_0001f854;\nLAB_0001fa92:\n  clear_requester();\n  print_string("\\n\\nWho will disarm it?");\n  if ((g_spell_caster_slot = prompt_cancel()) == 0) goto LAB_0001f854;\n  if ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].status &\n      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto LAB_0001f854;\n  clear_requester();\n  print_string("\\n\\nEnter trap name:\\n\\n");\n  if ((prompt_name_input()) == 0) goto LAB_0001f854;\n  print_string("\\n\\n");\n  if ((g_trap_type != CHEST_TRAP_NONE) &&\n     ((short)(strcmp(g_pInput_text,g_apszTrap_names[(short)g_trap_type])) != 0)) {\n    g_current_actor = g_spell_caster_slot;\n                    /* long Random(void)   [XBIOS $11] */\n    if ((uint)g_characters[g_party_slot_to_char[g_spell_caster_slot]].wLk < (Random() & 0xff)) {\n                    /* long Random(void)   [XBIOS $11] */\n      if ((Random() & 3) == 0) goto LAB_0001fc26;\n      clear_requester();\n      print_line_delay("Disarm failed!");\n      goto LAB_0001f854;\n    }\n  }\nLAB_0001fbae:\n  clear_requester();\n  print_line_delay("\\n\\nYou disarmed it!");\n  goto LAB_0001fd68;\nLAB_0001fbc6:\n  print_string("\\n\\nWho will open it?");\n  if ((g_spell_caster_slot = prompt_cancel()) == 0) goto LAB_0001f854;\n  if ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].status &\n      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto LAB_0001f854;\n  g_current_actor = g_spell_caster_slot;\n  if (g_trap_type == CHEST_TRAP_NONE) {\n    return 0;\n  }\nLAB_0001fc26:\n  clear_requester();\n  print_string("\\n\\nYou set off a ");\n  print_line_delay(g_apszTrap_names[(short)g_trap_type]);\n  damage = 0;\n  for (len = g_dungeon_level + 1; len != 0; len--) {\n    damage += g_trap_damage[(short)g_trap_type];\n  }\n  g_damage_total = 0;\n  for (; damage != 0; damage--) {\n                    /* long Random(void)   [XBIOS $11] */\n    g_damage_total += (Random() & 3) + 1;\n  }\n  if (CHEST_BLADES + 1 <= g_trap_type) {\n    g_current_actor = 0;\n  }\n  do {\n    g_monster_special = g_trap_effect[(short)g_trap_type];\n    g_caster_slot = 0x80;\n    g_monster_group_type[0] = g_dungeon_level * 0x10 + 0x10;\n    if ((resolve_hit_check()) == 0) {\n      if (g_close_call != 0) {\n        g_damage_total = (long)g_damage_total >> 1;\n      }\n      else {\n        g_monster_special = MATK_NONE;\n        g_damage_total = (short)MATK_NONE;\n      }\n    }\n    apply_status_effect(g_current_actor);\n  } while ((CHEST_BLADES + 1 <= g_trap_type) &&\n          (g_current_actor++, g_current_actor < 7));\n  redraw_status_area();\nLAB_0001fd68:\n  g_trap_type = CHEST_TRAP_NONE;\n  return 0;\n}'),

    # prepare_dungeon_view: four framed words in the order the program
    # allocates them -- the far limit, the column, the depth, the cell.
    # The centre column reads fold their +3 into the symbol through a
    # char[.][7] cast, every cell is a signed char whose store flags
    # serve as the non-zero test, the loops count down against tst.w,
    # and the light comparison puts the radius in d1 by naming it on the
    # right. The side arm comes first so the ahead arm owns the break.
    ('{\n  ushort cell;\n  ushort depth;\n  short col;\n  ushort far;\n  \n  g_view_flag = FALSE;\n  reset_dungeon_view();\n  if (g_light_radius != 0) {\n    far = 0;\n    while (((short)far < 4 && (((short)(char)g_view_cells[(short)far * 7 + 3] & 0x9fU) == 0)\n           )) {\n      far++;\n    }\n    if (g_light_radius <= far) {\n      far = g_light_radius - 1;\n    }\n    for (depth = far; -1 < (short)depth; depth--) {\n      for (col = 2; -1 < col; col--) {\n        cell = (ushort)(char)g_view_cells[(long)col + (short)depth * 7];\n        if (cell != 0) {\n          if ((cell & 0x60) != 0) {\n            draw_wall_feature(depth,col,cell);\n          }\n          if ((cell & 0x9f) != 0) {\n            if ((cell & 0x80) == 0) {\n              draw_wall_ahead(depth,col,(ushort)(cell == 2));\n              break;\n            }\n            draw_wall_side(depth,col,(ushort)((cell & 0xf) == 2));\n          }\n        }\n      }\n      for (col = 4; col < 7; col++) {\n        cell = (ushort)(char)g_view_cells[(long)col + (short)depth * 7];\n        if (cell != 0) {\n          if ((cell & 0x60) != 0) {\n            draw_wall_feature(depth,col,cell);\n          }\n          if ((cell & 0x80) == 0) {\n            draw_wall_ahead(depth,col,(ushort)(cell == 2));\n            break;\n          }\n          draw_wall_side(depth,col,(ushort)((cell & 0xf) == 2));\n        }\n      }\n    }\n    mirror_view_rows();\n    for (depth = far; -1 < (short)depth; depth--) {\n      cell = (ushort)(char)g_view_cells[(short)depth * 7 + 3];\n      if (cell != 0) {\n        if ((cell & 0x60) != 0) {\n          draw_wall_feature(depth,3,cell);\n        }\n        if ((cell & 0x9f) != 0) {\n          draw_wall_side(depth,3,(ushort)((cell & 0xf) == 2));\n        }\n      }\n    }\n  }\n  mouse_visibility(FALSE);\n  clear_view_on_screen();\n  apply_dungeon_palette();\n  blit_view_to_screen();\n  mouse_visibility(TRUE);\n}',
     '{\n  ushort far;\n  short col;\n  ushort depth;\n  ushort cell;\n  \n  g_view_flag = FALSE;\n  reset_dungeon_view();\n  if (g_light_radius != 0) {\n    far = 0;\n    while (((short)far < 4 &&\n           ((((char (*)[7])g_view_cells)[(short)far][3] & 0x9f) == 0))) {\n      far++;\n    }\n    if (far >= g_light_radius) {\n      far = g_light_radius - 1;\n    }\n    for (depth = far; 0 <= (short)depth; depth--) {\n      for (col = 2; 0 <= col; col--) {\n        if ((cell = ((char (*)[7])g_view_cells)[(short)depth][col]) != 0) {\n          if ((cell & 0x60) != 0) {\n            draw_wall_feature(depth,col,cell);\n          }\n          if ((cell & 0x9f) != 0) {\n            if ((cell & 0x80) != 0) {\n              draw_wall_side(depth,col,(ushort)((cell & 0xf) == 2));\n            }\n            else {\n              draw_wall_ahead(depth,col,(ushort)(cell == 2));\n              break;\n            }\n          }\n        }\n      }\n      for (col = 4; col <= 6; col++) {\n        if ((cell = ((char (*)[7])g_view_cells)[(short)depth][col]) != 0) {\n          if ((cell & 0x60) != 0) {\n            draw_wall_feature(depth,col,cell);\n          }\n          if ((cell & 0x80) != 0) {\n            draw_wall_side(depth,col,(ushort)((cell & 0xf) == 2));\n          }\n          else {\n            draw_wall_ahead(depth,col,(ushort)(cell == 2));\n            break;\n          }\n        }\n      }\n    }\n    mirror_view_rows();\n    for (depth = far; 0 <= (short)depth; depth--) {\n      if ((cell = ((char (*)[7])g_view_cells)[(short)depth][3]) != 0) {\n        if ((cell & 0x60) != 0) {\n          draw_wall_feature(depth,3,cell);\n        }\n        if ((cell & 0x9f) != 0) {\n          draw_wall_side(depth,3,(ushort)((cell & 0xf) == 2));\n        }\n      }\n    }\n  }\n  mouse_visibility(FALSE);\n  clear_view_on_screen();\n  apply_dungeon_palette();\n  blit_view_to_screen();\n  mouse_visibility(TRUE);\n}'),

    # load_dungeon_pics: the slot in d7, the bytes-per-row in d6 and the
    # running offset in d5, with only the tileset digit and the file
    # handle on the frame. Each wdwidth is assigned inside the expression
    # that scales it by 8, exactly as load_citypics does; the first and
    # third loops set the height on its own line and multiply it as the
    # right-hand EA, while the middle loop assigns it inside the multiply.
    ("{\n  short wall_words;\n  short feature_words;\n  long offset;\n  short i;\n  char fname_char;\n  short fh;\n  \n  g_pDpics_base = g_pDpics_data;\n  g_dungeon_palette_ptr = g_anDpics_header;\n  switch(g_picture_set) {\n  case PICSET_SEWERS:\n  case PICSET_CATACOMBS:\n  case PICSET_HARKYN:\n  case PICSET_KYLEARAN:\n                    /* PICSET_SEWERS, PICSET_CATACOMBS, PICSET_HARKYN, PICSET_KYLEARAN -- tileset\n                       '2'.  Four of the six dungeons share one file, which is why walking between\n                       them costs no disk access. */\n    fname_char = '2';\n    break;\n  case PICSET_MAD_GOD:\n                    /* PICSET_MAD_GOD -- tileset '1'. */\n    fname_char = '1';\n    break;\n  case PICSET_MANGAR:\n                    /* PICSET_MANGAR -- tileset '3'. */\n    fname_char = '3';\n  }\n                    /* Where the chosen digit is compared against the one already in\n                       g_dpics_filename[5].\n                       \n                       Also where PICSET_CITY would arrive.  The index is g_picture_set - 1 tested\n                       against 5, so 0 underflows to 0xFFFF, fails the check, and jumps straight\n                       here -- past the store, leaving the local digit uninitialised and compared as\n                       whatever was on the stack.  There is no default case.  It is unreachable in\n                       practice: the only caller is dungeon_loop, which never runs with PICSET_CITY.\n                        */\n  if (fname_char != g_dpics_filename[5]) {\n    g_dpics_filename[5] = fname_char;\n    fh = open_file_with_disk_prompt(g_dpics_filename,DISK_PROGRAM);\n    open_compressed_file(fh);\n    huffman_decompress(g_anDpics_header,0x14);\n    huffman_decompress(g_pDpics_data,0x57c0);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n    Fclose(fh);\n  }\n  g_view_mfdb.pFd_addr = g_pView_buf;\n  offset = 2520;\n  for (i = 0; i < 11; i++) {\n    wall_words = (short)(g_side_wall_src_dx[i] + g_side_wall_src[i].nX2 + 0xf) / 0x10;\n    g_pic_mfdb[i].nFd_wdwidth = wall_words;\n    g_pic_mfdb[i].nFd_w = wall_words << 4;\n    g_pic_mfdb[i].nFd_nplanes = 4;\n    g_pic_mfdb[i].nFd_stand = 1;\n    g_pic_mfdb[i].nFd_r1 = 0;\n    g_pic_mfdb[i].nFd_r2 = 0;\n    g_pic_mfdb[i].nFd_r3 = 0;\n    g_pic_mfdb[i].nFd_h = g_side_wall_src[i].nY2 + 1;\n    if (i < 4) {\n      g_pic_mfdb[(short)(i + 4)].pFd_addr = g_pDpics_base + offset;\n      g_pic_mfdb[i].pFd_addr = g_pDpics_base + offset;\n      offset += (short)(wall_words * 8 * g_pic_mfdb[i].nFd_h);\n    }\n  }\n  g_pic_mfdb[8].pFd_addr = g_pic_mfdb[2].pFd_addr;\n  g_pic_mfdb[9].pFd_addr = g_pic_mfdb[3].pFd_addr;\n  g_pic_mfdb[10].pFd_addr = g_pic_mfdb[3].pFd_addr;\n  for (i = 0; i < 6; i++) {\n    feature_words = (short)(g_feature_src_dx[i] + g_feature_src[i].nX2 + 0xf) / 0x10;\n    g_pic_mfdb2[i].nFd_wdwidth = feature_words;\n    g_pic_mfdb2[i].nFd_w = feature_words << 4;\n    g_pic_mfdb2[i].nFd_nplanes = 4;\n    g_pic_mfdb2[i].nFd_stand = 1;\n    g_pic_mfdb2[i].nFd_r1 = 0;\n    g_pic_mfdb2[i].nFd_r2 = 0;\n    g_pic_mfdb2[i].nFd_r3 = 0;\n    g_pic_mfdb2[i].pFd_addr = g_pDpics_base + offset;\n    wall_words = g_feature_src[i].nY2 + 1;\n    g_pic_mfdb2[i].nFd_h = wall_words;\n    offset += (short)(feature_words * 8 * wall_words);\n  }\n  for (i = 0; i < 10; i++) {\n    wall_words = (short)(g_ahead_wall_src_dx[i] + g_ahead_wall_src[i].nX2 + 0xf) / 0x10;\n    g_pic_mfdb3[i].nFd_wdwidth = wall_words;\n    g_pic_mfdb3[i].nFd_w = wall_words << 4;\n    g_pic_mfdb3[i].nFd_nplanes = 4;\n    g_pic_mfdb3[i].nFd_stand = 1;\n    g_pic_mfdb3[i].nFd_r1 = 0;\n    g_pic_mfdb3[i].nFd_r2 = 0;\n    g_pic_mfdb3[i].nFd_r3 = 0;\n    g_pic_mfdb3[i].nFd_h = g_ahead_wall_src[i].nY2 + 1;\n    if (i < 8) {\n      g_pic_mfdb3[i].pFd_addr = g_pDpics_base + offset;\n      offset += (short)(wall_words * 8 * g_pic_mfdb3[i].nFd_h);\n    }\n  }\n  g_pic_mfdb3[8].pFd_addr = g_pic_mfdb3[5].pFd_addr;\n  g_pic_mfdb3[9].pFd_addr = g_pic_mfdb3[6].pFd_addr;\n}",
     "{\n  short i;\n  short bytes;\n  long dpOffset;\n  short fh;\n  char fname_char;\n  \n  g_pDpics_base = g_pDpics_data;\n  g_dungeon_palette_ptr = g_anDpics_header;\n  switch(g_picture_set) {\n  case PICSET_SEWERS:\n  case PICSET_CATACOMBS:\n  case PICSET_HARKYN:\n  case PICSET_KYLEARAN:\n                    /* PICSET_SEWERS, PICSET_CATACOMBS, PICSET_HARKYN, PICSET_KYLEARAN -- tileset\n                       '2'.  Four of the six dungeons share one file, which is why walking between\n                       them costs no disk access. */\n    fname_char = '2';\n    break;\n  case PICSET_MAD_GOD:\n                    /* PICSET_MAD_GOD -- tileset '1'. */\n    fname_char = '1';\n    break;\n  case PICSET_MANGAR:\n                    /* PICSET_MANGAR -- tileset '3'. */\n    fname_char = '3';\n  }\n                    /* Where the chosen digit is compared against the one already in\n                       g_dpics_filename[5].\n                       \n                       Also where PICSET_CITY would arrive.  The index is g_picture_set - 1 tested\n                       against 5, so 0 underflows to 0xFFFF, fails the check, and jumps straight\n                       here -- past the store, leaving the local digit uninitialised and compared as\n                       whatever was on the stack.  There is no default case.  It is unreachable in\n                       practice: the only caller is dungeon_loop, which never runs with PICSET_CITY.\n                        */\n  if (fname_char != g_dpics_filename[5]) {\n    g_dpics_filename[5] = fname_char;\n    fh = open_file_with_disk_prompt(g_dpics_filename,DISK_PROGRAM);\n    open_compressed_file(fh);\n    huffman_decompress(g_anDpics_header,0x14);\n    huffman_decompress(g_pDpics_data,0x57c0);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n    Fclose(fh);\n  }\n  g_view_mfdb.pFd_addr = g_pView_buf;\n  dpOffset = 2520;\n  for (i = 0; i < 11; i++) {\n    bytes = (g_pic_mfdb[i].nFd_wdwidth =\n                  (short)(g_side_wall_src[i].nX2 + g_side_wall_src_dx[i] + 0xf) / 0x10) * 8;\n    g_pic_mfdb[i].nFd_w = bytes << 1;\n    g_pic_mfdb[i].nFd_nplanes = 4;\n    g_pic_mfdb[i].nFd_stand = 1;\n    g_pic_mfdb[i].nFd_r1 = 0;\n    g_pic_mfdb[i].nFd_r2 = 0;\n    g_pic_mfdb[i].nFd_r3 = 0;\n    g_pic_mfdb[i].nFd_h = g_side_wall_src[i].nY2 + 1;\n    if (i < 4) {\n      g_pic_mfdb[i + 4].pFd_addr = g_pDpics_base + dpOffset;\n      g_pic_mfdb[i].pFd_addr = g_pDpics_base + dpOffset;\n      dpOffset += bytes * g_pic_mfdb[i].nFd_h;\n    }\n  }\n  g_pic_mfdb[8].pFd_addr = g_pic_mfdb[2].pFd_addr;\n  g_pic_mfdb[9].pFd_addr = g_pic_mfdb[3].pFd_addr;\n  g_pic_mfdb[10].pFd_addr = g_pic_mfdb[3].pFd_addr;\n  for (i = 0; i < 6; i++) {\n    bytes = (g_pic_mfdb2[i].nFd_wdwidth =\n                  (short)(g_feature_src[i].nX2 + g_feature_src_dx[i] + 0xf) / 0x10) * 8;\n    g_pic_mfdb2[i].nFd_w = bytes << 1;\n    g_pic_mfdb2[i].nFd_nplanes = 4;\n    g_pic_mfdb2[i].nFd_stand = 1;\n    g_pic_mfdb2[i].nFd_r1 = 0;\n    g_pic_mfdb2[i].nFd_r2 = 0;\n    g_pic_mfdb2[i].nFd_r3 = 0;\n    g_pic_mfdb2[i].pFd_addr = g_pDpics_base + dpOffset;\n    dpOffset += (g_pic_mfdb2[i].nFd_h = g_feature_src[i].nY2 + 1) * bytes;\n  }\n  for (i = 0; i < 10; i++) {\n    bytes = (g_pic_mfdb3[i].nFd_wdwidth =\n                  (short)(g_ahead_wall_src[i].nX2 + g_ahead_wall_src_dx[i] + 0xf) / 0x10) * 8;\n    g_pic_mfdb3[i].nFd_w = bytes << 1;\n    g_pic_mfdb3[i].nFd_nplanes = 4;\n    g_pic_mfdb3[i].nFd_stand = 1;\n    g_pic_mfdb3[i].nFd_r1 = 0;\n    g_pic_mfdb3[i].nFd_r2 = 0;\n    g_pic_mfdb3[i].nFd_r3 = 0;\n    g_pic_mfdb3[i].nFd_h = g_ahead_wall_src[i].nY2 + 1;\n    if (i < 8) {\n      g_pic_mfdb3[i].pFd_addr = g_pDpics_base + dpOffset;\n      dpOffset += bytes * g_pic_mfdb3[i].nFd_h;\n    }\n  }\n  g_pic_mfdb3[8].pFd_addr = g_pic_mfdb3[5].pFd_addr;\n  g_pic_mfdb3[9].pFd_addr = g_pic_mfdb3[6].pFd_addr;\n}"),

    # dungeon_move: three words -- the trigger index that the input key
    # later reuses, the obfuscated message's offset, and the action code.
    # Every find_maze_trigger result is assigned inside its own test, the
    # maze bytes are read at absolute offsets through a byte pointer with
    # unsigned indices, the message-shown bits are byte compound ORs, and
    # both spidergod calls are written out so the trap path's constant
    # cross-jumps into the special path's push. The two feature-bit reads
    # the program computes and discards are kept as bare expressions.
    ('{\n  char *pcMsg;\n  short res;\n  ushort a1;\n  uint rand;\n  BT_INPUT key;\n  short action;\n  \n  action = 0;\n  if ((cell & MC_ENCOUNTER) != 0) {\n    g_scripted_fight = 0;\n    g_fixed_encounter = 0;\n    res = combat_round();\n    if (res == 0xff) {\n      return 0xff;\n    }\n    set_maze_cell(row,col,0x7f);\n    action = 1;\n  }\n  if (((cell & MC_DARKNESS) != 0) && ((g_bSquare_msg_shown & 1) == 0)) {\n    g_bSquare_msg_shown = g_bSquare_msg_shown | 1;\n    g_fDarkness = true;\n    close_panel(PANEL_LIGHT);\n    print_string("\\nDarkness!\\n\\n");\n    refresh_dungeon_view();\n  }\n  if ((cell & MC_SPECIAL) != 0) {\n    res = find_maze_trigger(0x20,8);\n    if (res != 0xff) {\n      a1 = (ushort)*((byte *)g_maze_data + (uint)(ushort)(res + 0x410));\n      goto LAB_000273fa;\n    }\n    res = find_maze_trigger(0x40,0x10);\n    if (res != 0xff) {\n      g_bAntimagic++;\n      if (g_cLevitation_turns != \'\\0\') {\n        g_cLevitation_turns = \'\\0\';\n        redraw_panel(PANEL_LEVITATION);\n      }\n      if (g_cCompass_turns != \'\\0\') {\n        g_cCompass_turns = \'\\0\';\n        redraw_panel(PANEL_COMPASS);\n      }\n      if (g_cDetect_turns != \'\\0\') {\n        g_cDetect_turns = \'\\0\';\n        redraw_panel(PANEL_DETECT);\n      }\n      if (g_cArmor_turns != \'\\0\') {\n        g_cArmor_turns = \'\\0\';\n        redraw_panel(PANEL_ARMOR);\n        g_nArmor_bonus = 0;\n        redraw_status_area();\n      }\n    }\n    res = find_maze_trigger(0x90,8);\n    if ((res != 0xff) && ((g_bSquare_msg_shown & 2) == 0)) {\n      g_bSquare_msg_shown = g_bSquare_msg_shown | 2;\n      if (g_light_radius != 0) {\n        g_light_radius = 1;\n      }\n      print_string("\\nSmoke in your eyes!");\n      refresh_dungeon_view();\n    }\n    res = find_maze_trigger(0x60,8);\n    if (res != 0xff) {\n      g_party_row = (ushort)*((byte *)g_maze_data + (uint)(ushort)(res + 0x410));\n      g_party_col = (ushort)*((byte *)g_maze_data + (uint)(ushort)(res + 0x411));\n      return 1;\n    }\n    res = find_maze_trigger(0x80,8);\n    if (res != 0xff) {\n      g_fSpinner = true;\n    }\n    res = find_maze_trigger(0xa0,0x10);\n    if (res != 0xff) {\n      res = damage_party_by_level();\n      if (res == 0xff) {\n        return 0xff;\n      }\n      g_fDamage_square = true;\n    }\n    res = find_maze_trigger(0xc0,8);\n    if (res != 0xff) {\n      g_fSp_regen_square = true;\n    }\n    res = find_maze_trigger(0xd0,8);\n    if (res != 0xff) {\n      g_fApport_square = true;\n    }\n    res = find_maze_trigger(0xe0,8);\n    if ((res != 0xff) && ((g_bSquare_msg_shown & 4) == 0)) {\n      g_bSquare_msg_shown = g_bSquare_msg_shown | 4;\n      print_obfuscated_message\n                (((byte *)g_maze_data + (uint)(ushort)((g_maze_data->level[(ushort)(res + 0x31)] - 0xf8) * 0x100 +\n                                        (ushort)g_maze_data->level[(ushort)(res + 0x30)])));\n    }\n    res = find_maze_trigger(0xf0,8);\n    if (res != 0xff) {\n      g_monster_group_type[0] = g_maze_data->level[(ushort)(res + 0x10)];\n      g_monster_group_count[0] = g_maze_data->level[(ushort)(res + 0x11)];\n      g_group_count = 0;\n      g_fixed_encounter = 1;\n      res = combat_round();\n      if (res == 0xff) {\n        return 0xff;\n      }\n      set_maze_cell(row,col,0xfb);\n      action = 1;\n    }\n  }\n                    /* long Random(void)   [XBIOS $11] */\n  if (((cell & MC_TRAP) == 0) ||\n     ((g_cLevitation_turns != \'\\0\' && (rand = Random(), (rand & 3) != 0)))) {\n    if ((cell & MC_STAIRS_MASK) == 0) {\n      return action;\n    }\n    if ((g_bSquare_msg_shown & 8) == 0) {\n      g_bSquare_msg_shown = g_bSquare_msg_shown | 8;\n      print_string("\\nThere are stairs here, going ");\n      if ((g_maze_data->level[0x15] & 1) == (cell >> 1 & 1)) {\n        pcMsg = "up";\n      }\n      else {\n        pcMsg = "down";\n      }\n      print_string(pcMsg);\n      print_string(". Do you wish to take them?\\nYes\\nNo");\n      do {\n        set_valid_choices(g_text_row - 1,g_text_row);\n        key = wait_for_input();\n        clear_valid_choices();\n        if ((key == INPUT_N) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key)) {\n          clear_requester();\n          return action;\n        }\n      } while ((key != INPUT_Y) && ((BT_INPUT)(g_text_row + INPUT_ENCOUNTER_ALT) != key));\n      return (cell & 1) + 2;\n    }\n    return action;\n  }\n  set_maze_cell(row,col,0xef);\n  if (action == 1) {\n    refresh_dungeon_view();\n  }\n  a1 = 10;\nLAB_000273fa:\n  res = spidergod_statue_special(a1);\n  if (res != 0) {\n    action = res;\n  }\n  return action;\n}',
     '{\n  ushort res;\n  ushort at;\n  short action;\n  ushort a1;\n  \n  action = 0;\n  if ((cell & MC_ENCOUNTER) != 0) {\n    g_scripted_fight = 0;\n    g_fixed_encounter = 0;\n    if ((combat_round()) == 0xff) {\n      return 0xff;\n    }\n    set_maze_cell(row,col,0x7f);\n    action = 1;\n  }\n  if (((cell & MC_DARKNESS) != 0) && ((g_bSquare_msg_shown & 1) == 0)) {\n    g_bSquare_msg_shown |= 1;\n    g_fDarkness = true;\n    close_panel(PANEL_LIGHT);\n    print_string("\\nDarkness!\\n\\n");\n    refresh_dungeon_view();\n  }\n                    /* Two reads of the cell whose results are thrown away: the\n                       low and high feature bits are examined here and acted on\n                       nowhere, so the compiler kept the loads and dropped the\n                       rest. */\n  cell & MC_FEATURE_LOW;\n  cell & MC_FEATURE_HIGH;\n  if ((cell & MC_SPECIAL) != 0) {\n    if ((res = find_maze_trigger(0x20,8)) != 0xff) {\n      a1 = *((byte *)g_maze_data + (res + 0x410));\nLAB_000273fa:\n      res = spidergod_statue_special(a1);\n      if (res != 0) {\n        return res;\n      }\n      return action;\n    }\n    if ((res = find_maze_trigger(0x40,0x10)) != 0xff) {\n      g_bAntimagic++;\n      if (g_cLevitation_turns != \'\\0\') {\n        g_cLevitation_turns = \'\\0\';\n        redraw_panel(PANEL_LEVITATION);\n      }\n      if (g_cCompass_turns != \'\\0\') {\n        g_cCompass_turns = \'\\0\';\n        redraw_panel(PANEL_COMPASS);\n      }\n      if (g_cDetect_turns != \'\\0\') {\n        g_cDetect_turns = \'\\0\';\n        redraw_panel(PANEL_DETECT);\n      }\n      if (g_cArmor_turns != \'\\0\') {\n        g_cArmor_turns = \'\\0\';\n        redraw_panel(PANEL_ARMOR);\n        g_nArmor_bonus = 0;\n        redraw_status_area();\n      }\n    }\n    if (((res = find_maze_trigger(0x90,8)) != 0xff) && ((g_bSquare_msg_shown & 2) == 0)) {\n      g_bSquare_msg_shown |= 2;\n      if (g_light_radius != 0) {\n        g_light_radius = 1;\n      }\n      print_string("\\nSmoke in your eyes!");\n      refresh_dungeon_view();\n    }\n    if ((res = find_maze_trigger(0x60,8)) != 0xff) {\n      g_party_row = *((byte *)g_maze_data + (res + 0x410));\n      g_party_col = *((byte *)g_maze_data + (res + 0x411));\n      return 1;\n    }\n    if ((res = find_maze_trigger(0x80,8)) != 0xff) {\n      g_fSpinner = true;\n    }\n    if ((res = find_maze_trigger(0xa0,0x10)) != 0xff) {\n      if ((damage_party_by_level()) == 0xff) {\n        return 0xff;\n      }\n      g_fDamage_square = true;\n    }\n    if ((res = find_maze_trigger(0xc0,8)) != 0xff) {\n      g_fSp_regen_square = true;\n    }\n    if ((res = find_maze_trigger(0xd0,8)) != 0xff) {\n      g_fApport_square = true;\n    }\n    if (((res = find_maze_trigger(0xe0,8)) != 0xff) && ((g_bSquare_msg_shown & 4) == 0)) {\n      g_bSquare_msg_shown |= 4;\n      res += 0x42f;\n      at = *((byte *)g_maze_data + (res + 1));\n      at += (*((byte *)g_maze_data + (res + 2)) - 0xf8) * 0x100;\n      print_obfuscated_message((byte *)g_maze_data + at);\n    }\n    if ((res = find_maze_trigger(0xf0,8)) != 0xff) {\n      g_monster_group_type[0] = *((byte *)g_maze_data + (res + 0x410));\n      g_monster_group_count[0] = *((byte *)g_maze_data + (res + 0x411));\n      g_group_count = 0;\n      g_fixed_encounter = 1;\n      if ((combat_round()) == 0xff) {\n        return 0xff;\n      }\n      set_maze_cell(row,col,0xfb);\n      action = 1;\n    }\n  }\n                    /* long Random(void)   [XBIOS $11] */\n  if (((cell & MC_TRAP) != 0) &&\n     ((g_cLevitation_turns == \'\\0\' || ((Random() & 3) == 0)))) {\n    set_maze_cell(row,col,0xef);\n    if (action == 1) {\n      refresh_dungeon_view();\n    }\n    a1 = 10;\n    goto LAB_000273fa;\n  }\n  if ((cell & MC_STAIRS_MASK) == 0) {\n    return action;\n  }\n  if ((g_bSquare_msg_shown & 8) == 0) {\n    g_bSquare_msg_shown |= 8;\n    print_string("\\nThere are stairs here, going ");\n    if ((g_maze_data->level[0x15] & 1 ^ (ushort)cell >> 1 & 1) != 0) {\n      print_string("down");\n    }\n    else {\n      print_string("up");\n    }\n    print_string(". Do you wish to take them?\\nYes\\nNo");\n    do {\n      set_valid_choices(g_text_row - 1,g_text_row);\n      res = wait_for_input();\n      clear_valid_choices();\n      if ((res == INPUT_N) || (g_text_row + 0x10e == res)) {\n        clear_requester();\n        return action;\n      }\n    } while ((res != INPUT_Y) && (g_text_row + 0x10d != res));\n    return (cell & 1) + 2;\n  }\n  return action;\n}'),

    # dungeon_loop: six locals -- the key that every call result reuses,
    # the two counters of the picture-name copy, the name itself, and the
    # row and column to fall back to. The name is read straight out of
    # g_maze_data at 0x416 by one assignment-in-condition; every call
    # result is assigned inside its own test; the step arms cross-jump
    # onto one store per axis; the turns fold the mask into the facing
    # expression; and the wandering monster's type, hit points and
    # maximum are all chained assignments, which is what puts the two
    # character addresses in A3 and A4 across the roll.
    ('{\n  byte b;\n  byte mask;\n  uint at;\n  long rand;\n  BT_FACING turned;\n  BT_MAZE_CELL cell;\n  ushort who_hp;\n  ushort who_max;\n  ushort hp;\n  short result;\n  short saved_col;\n  short saved_row;\n  byte pic_name [30];\n  ushort src_at;\n  ushort n;\n  short key;\n  \n  g_view_flag = FALSE;\n  load_dungeon_pics();\n  if ((g_picture_set == PICSET_SEWERS) && (g_dungeon_number == 4)) {\n    g_party_row = 16;\n    g_party_col = 17;\n  }\n  else {\n    g_party_col = 0;\n    g_party_row = 0;\n  }\n  g_facing = FACE_NORTH;\nLAB_00025e90:\n  clear_requester();\n  load_dungeon_level();\n  g_bSquare_msg_shown = 8;\n  g_fEnter_level = true;\nLAB_00025eac:\n  g_fWalls_swapped = false;\n  g_fDamage_square = false;\n  g_bPhase_door = false;\n  g_dungeon_level = g_maze_data->level[0x10];\n  g_fDarkness = false;\n  n = 0;\n  src_at = 0x16;\n  do {\n    at = (uint)n;\n    b = g_maze_data->level[(uint)src_at] & 0x7f;\n    src_at++;\n    n++;\n    pic_name[at] = b;\n  } while (b != 0x5c);\n  pic_name[(ushort)(n - 1)] = 0;\n  draw_picture_by_name((char *)pic_name);\ndungeon_loop_top:\n                    /* default -- the table\'s last entry, reached by exhausting the search,\n                       dungeon_loop_top\n                       The top of the input loop, and the table\'s default: every command that\n                       finishes\n                       comes back here, and so does any key not in the table. */\n  if (g_fEnter_level != false) {\n    g_fEnter_level = false;\n    saved_row = g_party_row;\n    saved_col = g_party_col;\n    goto LAB_00026146;\n  }\n  if ((g_fDarkness != false) && (g_light_radius != 0)) {\n    g_light_radius = 0;\n    redraw_panel(PANEL_LIGHT);\n    refresh_dungeon_view();\n  }\n  g_fExploring = 1;\n  key = wait_for_input();\n  g_fExploring = 0;\n  if (key == INPUT_PARTY_WIPED) {\nLAB_00025fa0:\n    return 0xff;\n  }\n  switch (key) {\n  default:\n    goto dungeon_loop_top;\n  case 49:\n  case 50:\n  case 51:\n  case 52:\n  case 53:\n  case 54:\n    if ((g_characters[g_party_slot_to_char[(ushort)(key - 0x30)]].status &\n        ST_EMPTY) != 0) goto dungeon_loop_top;\n    view_character(key - 0x30);\n    draw_picture_by_name((char *)pic_name);\n    refresh_dungeon_view();\n    goto LAB_0002601c;\n  case 4168:\n    clear_requester();\n    if (g_fApport_square != false) goto dungeon_loop_top;\n    g_step_row = g_party_row;\n    saved_row = g_party_row;\n    g_step_col = g_party_col;\n    saved_col = g_party_col;\n    if ((g_view_cells[3] & 3) == 1) {\n      print_string("\\n\\nOuch!!");\n      goto dungeon_loop_top;\n    }\n    if (g_facing == FACE_NORTH) {\n      g_step_row = g_party_row + 1;\n    }\n    else if (g_facing == FACE_SOUTH) {\n      g_step_row = g_party_row + -1;\n    }\n    else if (g_facing == FACE_EAST) {\n      g_step_col = g_party_col + 1;\n    }\n    else if (g_facing == FACE_WEST) {\n      g_step_col = g_party_col + -1;\n    }\n    if (g_step_row < 0x16) {\n      if (g_step_row < 0) {\n        g_step_row = 0x15;\n      }\n      else if (g_step_col < 0x16) {\n        if (g_step_col < 0) {\n          g_step_col = 0x15;\n        }\n      }\n      else {\n        g_step_col = 0;\n      }\n    }\n    else {\n      g_step_row = 0;\n    }\n    g_party_row = g_step_row;\n    g_party_col = g_step_col;\n    g_bAntimagic = 0;\n    g_fSp_regen_square = false;\n    g_fSpinner = false;\n    g_fDarkness = false;\n    g_fDamage_square = false;\n    g_bSquare_msg_shown = 0;\n    g_bPhase_door = false;\nLAB_00026146:\n    while( true ) {\n      refresh_dungeon_view();\n      key = get_maze_cell(g_party_row,g_party_col);\n      if (key == 0) break;\n      key = dungeon_move(g_party_row,g_party_col,key);\n      if (key == 0xff) goto LAB_00025fa0;\n      if (key != 1) {\n        if ((key == 2) || (key == 3)) {\n          if (key != 2) goto LAB_00026392;\nLAB_000261bc:\n          g_dungeon_number++;\n          if (g_dungeon_number != 0) goto LAB_00025e90;\nLAB_000261cc:\n          return 0;\n        }\n        if (key == 4) goto LAB_00025e90;\n        if (key == 5) goto LAB_000261cc;\n        if (key == 6) {\n          g_party_row = saved_row;\n          g_party_col = saved_col;\n          draw_picture_by_name((char *)pic_name);\n          refresh_dungeon_view();\n        }\n        if (g_fSpinner != false) {\n                    /* long Random(void)   [XBIOS $11] */\n          rand = Random();\n          g_facing = (BT_FACING)rand & FACE_WEST;\n          goto LAB_00026230;\n        }\n        break;\n      }\n      draw_picture_by_name((char *)pic_name);\n    }\n    goto dungeon_loop_top;\nLAB_00026230:\n  refresh_dungeon_view();\n  goto dungeon_loop_top;\n  case 4176:\n    turned = g_facing + FACE_SOUTH;\nLAB_00026252:\n    g_facing = turned & FACE_WEST;\n    g_bPhase_door = false;\n    clear_requester();\n    if (g_fSpinner != false) {\n                    /* long Random(void)   [XBIOS $11] */\n      rand = Random();\n      g_facing = (BT_FACING)rand & FACE_WEST;\n    }\n    if (g_fDamage_square != false) {\n      result = damage_party_by_level();\nLAB_00026296:\n      if (result == 0xff) goto LAB_00025fa0;\n    }\n    goto LAB_00026230;\n  case 4173:\n    turned = g_facing + FACE_EAST;\n    goto LAB_00026252;\n  case 4171:\n    turned = g_facing + FACE_WEST;\n    goto LAB_00026252;\n  case 67:\n    result = prompt_spell_target();\n    if (result == 0xff) goto LAB_00025fa0;\njoined_r0x000262c2:\n    if (g_fEnter_level == 0) goto LAB_00026146;\ncode_r0x000262cc:\n    g_bSquare_msg_shown = 0;\n    goto LAB_00025eac;\n  case 4155:\n  case 4156:\n  case 4157:\n  case 4158:\n  case 4159:\n  case 4160:\n    result = do_class_action((char)key - 0x3a);\n    if (result != 0xff) goto joined_r0x000262c2;\n    goto LAB_00025fa0;\n  case 80:\n                    /* case \'P\'   -- dungeon_cmd_attack_group\n                       \'P\' -- fight what is already standing there.  It sets g_scripted_fight before\n                       entering combat_round, so bard_song_effect leaves the monster groups exactly\n                       as\n                       they are instead of rolling a fresh encounter. */\n    g_scripted_fight = 1;\n    goto LAB_00026426;\n  case 78:\n                    /* case \'N\'   -- dungeon_cmd_reorder\n                       \'N\' -- change the marching order. */\n    reorder_marching_order();\n    goto dungeon_loop_top;\n  case 66:\n                    /* case \'B\'   -- dungeon_cmd_bard_song\n                       \'B\' -- ask which bard plays, and which tune. */\n    result = bard_prompt_who_plays();\n    goto LAB_00026296;\n  case 65:\n                    /* case \'A\'   -- dungeon_cmd_ascend\n                       \'A\' -- go up.  Needs MC_FEATURE_HIGH on the square and levitation running;\n                       without both it does nothing.  Bit 0 of g_maze_data->level[0x15] decides whether\n                       the\n                       dungeon number goes up or down, so a level can be built either way round. */\n    cell = get_maze_cell(g_party_row,g_party_col);\n    if (((cell & MC_FEATURE_HIGH) == 0) || (g_cLevitation_turns == \'\\0\')) goto dungeon_loop_top;\n    if ((g_maze_data->level[0x15] & 1) != 0) goto LAB_000261bc;\n    goto LAB_00026392;\n  case 68:\n    cell = get_maze_cell(g_party_row,g_party_col);\n    if ((cell & MC_FEATURE_LOW) == 0) goto dungeon_loop_top;\n    if ((g_cLevitation_turns == \'\\0\') && (result = damage_party_by_level(), result == 0xff))\n    goto LAB_00025fa0;\n    if ((g_maze_data->level[0x15] & 1) == 0) goto LAB_000261bc;\nLAB_00026392:\n    g_dungeon_number--;\n    if (g_dungeon_number != 0) goto LAB_00025e90;\n    goto LAB_000261cc;\n  case 85:\n    use_item();\n    goto LAB_00026230;\n  case 84:\n    clear_requester();\n    print_string("\\n\\nPausing ! ! !");\n    g_fPause_upkeep = 1;\n    prompt_continue();\n    g_fPause_upkeep = 0;\nLAB_0002601c:\n    clear_requester();\n    goto dungeon_loop_top;\n  case 86:\n    if (g_sound_enabled == false) {\n      g_sound_enabled = true;\n      if (g_song_active != false) {\n        play_song_tune((ushort)g_song_tune,g_song_arg);\n      }\n    }\n    else {\n      wait_for_sound_driver();\n      g_sound_enabled = false;\n    }\n    goto dungeon_loop_top;\n  case 268:\n    g_scripted_fight = 0;\n    g_fixed_encounter = 0;\nLAB_00026426:\n    result = combat_round();\n    if (result == 0xff) goto LAB_00025fa0;\nLAB_00026434:\n    draw_picture_by_name((char *)pic_name);\n    goto LAB_00026230;\n  case 269:\n                    /* case INPUT_ENCOUNTER_ALT   -- dungeon_cmd_wandering_offer\n                       INPUT_ENCOUNTER_ALT -- "A wandering creature offers to join you".  Rolls one\n                       monster of the level\'s type range, then: (E) or menu 12 sends it away, (F) or\n                       the last menu line fights it with g_fixed_encounter set, and (A) or the line\n                       above accepts -- which rolls its hit points and race attributes into party\n                       slot\n                       0\'s character record. */\n    b = g_level_type_base[g_dungeon_level];\n    mask = g_level_type_mask[g_dungeon_level];\n                    /* long Random(void)   [XBIOS $11] */\n    rand = Random();\n    g_monster_group_type[0] = b + (mask & (byte)rand);\n    if (g_monster_group_type[0] == 0) {\n      g_monster_group_type[0] = 1;\n    }\n    g_monster_group_count[0] = 1;\n    clear_requester();\n    g_combat_picture = 0;\n    show_party_picture();\n    print_string("A wandering creature offers to join your party. You can:\\n\\nAllow it to join\\nFight it");\n    n = g_text_row;\n    g_text_row = 10;\n    print_string("~\\n     (EXIT)   ");\n    do {\n      set_valid_choices(n - 1,n);\n      set_valid_choices(0xb,0xb);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key == 0x45) || (key == 0x119)) {\n        clear_requester();\n        g_monster_group_type[0] = 0;\n        g_monster_group_count[0] = 0;\n        goto LAB_00026434;\n      }\n      if ((key == 0x46) || ((ushort)(n + 0x10e) == key)) {\n        g_group_count = 0;\n        g_fixed_encounter = 1;\n        goto LAB_00026426;\n      }\n    } while ((key != 0x41) && ((ushort)(n + 0x10d) != key));\n    who_hp = g_party_slot_to_char[0];\n    who_max = g_party_slot_to_char[0];\n    hp = roll_monster_hp(g_monster_group_type[0]);\n    g_characters[(short)who_max].nHp_max = hp;\n    g_characters[(short)who_hp].nHp = hp;\n    roll_attributes_for_race(g_monster_group_type[0]);\n    redraw_status_area();\n    clear_requester();\n    goto LAB_00026434;\n  }\n}',
     '{\n  ushort key;\n  ushort n;\n  ushort src_at;\n  byte pic_name [30];\n  short saved_row;\n  short saved_col;\n  \n  g_view_flag = FALSE;\n  load_dungeon_pics();\n  if ((g_picture_set == PICSET_SEWERS) && (g_dungeon_number == 4)) {\n    g_party_row = 16;\n    g_party_col = 17;\n  }\n  else {\n    g_party_col = 0;\n    g_party_row = 0;\n  }\n  g_facing = FACE_NORTH;\nLAB_00025e90:\n  clear_requester();\n  load_dungeon_level();\n  g_bSquare_msg_shown = 8;\n  g_fEnter_level = true;\nLAB_00025eac:\n  g_fWalls_swapped = false;\n  g_fDamage_square = false;\n  g_bPhase_door = false;\n  g_dungeon_level = g_maze_data->level[0x10];\n  g_fDarkness = false;\n  n = 0;\n  src_at = 0x416;\n  while ((pic_name[n++] = ((byte *)g_maze_data)[src_at++] & 0x7f) != 0x5c) {\n  }\n  pic_name[(ushort)(n - 1)] = 0;\n  draw_picture_by_name((char *)pic_name);\ndungeon_loop_top:\n                    /* default -- the table\'s last entry, reached by exhausting the search,\n                       dungeon_loop_top\n                       The top of the input loop, and the table\'s default: every command that\n                       finishes\n                       comes back here, and so does any key not in the table. */\n  if (g_fEnter_level != false) {\n    g_fEnter_level = false;\n    saved_row = g_party_row;\n    saved_col = g_party_col;\n    goto LAB_00026146;\n  }\n  if ((g_fDarkness != false) && (g_light_radius != 0)) {\n    g_light_radius = 0;\n    redraw_panel(PANEL_LIGHT);\n    refresh_dungeon_view();\n  }\n  g_fExploring = 1;\n  key = wait_for_input();\n  g_fExploring = 0;\n  if (key == INPUT_PARTY_WIPED) {\nLAB_00025fa0:\n    return 0xff;\n  }\n  switch (key) {\n  default:\n    goto dungeon_loop_top;\n  case 49:\n  case 50:\n  case 51:\n  case 52:\n  case 53:\n  case 54:\n    if ((g_characters[g_party_slot_to_char[(ushort)(key + -0x30)]].status &\n        ST_EMPTY) != 0) goto dungeon_loop_top;\n    view_character(key + -0x30);\n    draw_picture_by_name((char *)pic_name);\n    refresh_dungeon_view();\n    clear_requester();\n    goto dungeon_loop_top;\n  case 4168:\n    clear_requester();\n    if (g_fApport_square != false) goto dungeon_loop_top;\n    saved_row = g_step_row = g_party_row;\n    saved_col = g_step_col = g_party_col;\n    if ((((char *)g_view_cells)[3] & 3) == 1) goto ouch;\n    if (g_facing == FACE_NORTH) {\n      g_step_row = g_party_row + 1;\n    }\n    else if (g_facing == FACE_SOUTH) {\n      g_step_row = g_party_row + -1;\n    }\n    else if (g_facing == FACE_EAST) {\n      g_step_col = g_party_col + 1;\n    }\n    else if (g_facing == FACE_WEST) {\n      g_step_col = g_party_col + -1;\n    }\n    if (21 < g_step_row) {\n      g_step_row = 0;\n    }\n    else if (g_step_row < 0) {\n      g_step_row = 0x15;\n    }\n    if (21 < g_step_col) {\n      g_step_col = 0;\n    }\n    else if (g_step_col < 0) {\n      g_step_col = 0x15;\n    }\n    g_party_row = g_step_row;\n    g_party_col = g_step_col;\n    g_bAntimagic = 0;\n    g_fSp_regen_square = false;\n    g_fSpinner = false;\n    g_fDarkness = false;\n    g_fDamage_square = false;\n    g_bSquare_msg_shown = 0;\n    g_bPhase_door = false;\nLAB_00026146:\n    while( true ) {\n      refresh_dungeon_view();\n      if ((key = get_maze_cell(g_party_row,g_party_col)) == 0) break;\n      if ((key = dungeon_move(g_party_row,g_party_col,key)) == 0xff) goto LAB_00025fa0;\n      if (key == 1) {\n        draw_picture_by_name((char *)pic_name);\n      }\n      else {\n        if ((key == 2) || (key == 3)) {\n          if (key != 2) goto LAB_00026392;\nLAB_000261bc:\n          g_dungeon_number++;\n          if (g_dungeon_number != 0) goto LAB_00025e90;\nLAB_000261cc:\n          return 0;\n        }\n        if (key == 4) goto LAB_00025e90;\n        if (key == 5) goto LAB_000261cc;\n        if (key == 6) {\n          g_party_row = saved_row;\n          g_party_col = saved_col;\n          draw_picture_by_name((char *)pic_name);\n          refresh_dungeon_view();\n        }\n        if (g_fSpinner != false) {\n                    /* long Random(void)   [XBIOS $11] */\n          g_facing = Random() & FACE_WEST;\n          goto LAB_00026230;\n        }\n        break;\n      }\n    }\n    goto dungeon_loop_top;\nLAB_00026230:\n  refresh_dungeon_view();\n  goto dungeon_loop_top;\nouch:\n  print_string("\\n\\nOuch!!");\n  goto dungeon_loop_top;\n  case 4176:\n    g_facing = g_facing + FACE_SOUTH & FACE_WEST;\nLAB_00026252:\n    g_bPhase_door = false;\n    clear_requester();\n    if (g_fSpinner != false) {\n                    /* long Random(void)   [XBIOS $11] */\n      g_facing = Random() & FACE_WEST;\n    }\n    if (g_fDamage_square != false) {\n      if ((damage_party_by_level()) != 0xff) goto LAB_00026230;\n      goto LAB_00025fa0;\n    }\n    goto LAB_00026230;\n  case 4173:\n    g_facing = g_facing + FACE_EAST & FACE_WEST;\n    goto LAB_00026252;\n  case 4171:\n    g_facing = g_facing + FACE_WEST & FACE_WEST;\n    goto LAB_00026252;\n  case 67:\n    if ((prompt_spell_target()) == 0xff) goto LAB_00025fa0;\njoined_r0x000262c2:\n    if (g_fEnter_level == 0) goto LAB_00026146;\ncode_r0x000262cc:\n    g_bSquare_msg_shown = 0;\n    goto LAB_00025eac;\n  case 4155:\n  case 4156:\n  case 4157:\n  case 4158:\n  case 4159:\n  case 4160:\n    if ((do_class_action(key + -0x103a)) != 0xff) goto joined_r0x000262c2;\n    goto LAB_00025fa0;\n  case 80:\n                    /* case \'P\'   -- dungeon_cmd_attack_group\n                       \'P\' -- fight what is already standing there.  It sets g_scripted_fight before\n                       entering combat_round, so bard_song_effect leaves the monster groups exactly\n                       as\n                       they are instead of rolling a fresh encounter. */\n    g_scripted_fight = 1;\n    goto LAB_00026426;\n  case 78:\n                    /* case \'N\'   -- dungeon_cmd_reorder\n                       \'N\' -- change the marching order. */\n    reorder_marching_order();\n    goto dungeon_loop_top;\n  case 66:\n                    /* case \'B\'   -- dungeon_cmd_bard_song\n                       \'B\' -- ask which bard plays, and which tune. */\n    if ((bard_prompt_who_plays()) != 0xff) goto LAB_00026230;\n    goto LAB_00025fa0;\n  case 65:\n                    /* case \'A\'   -- dungeon_cmd_ascend\n                       \'A\' -- go up.  Needs MC_FEATURE_HIGH on the square and levitation running;\n                       without both it does nothing.  Bit 0 of g_maze_data->level[0x15] decides whether\n                       the\n                       dungeon number goes up or down, so a level can be built either way round. */\n    if (((get_maze_cell(g_party_row,g_party_col)) & MC_FEATURE_HIGH) == 0)\n    goto dungeon_loop_top;\n    if (g_cLevitation_turns == \'\\0\') goto dungeon_loop_top;\n    if ((g_maze_data->level[0x15] & 1) != 0) goto LAB_000261bc;\n    goto LAB_00026392;\n  case 68:\n    if (((get_maze_cell(g_party_row,g_party_col)) & MC_FEATURE_LOW) == 0)\n    goto dungeon_loop_top;\n    if (g_cLevitation_turns == \'\\0\') {\n      if ((damage_party_by_level()) == 0xff) goto LAB_00025fa0;\n    }\n    if ((g_maze_data->level[0x15] & 1) == 0) goto LAB_000261bc;\nLAB_00026392:\n    g_dungeon_number--;\n    if (g_dungeon_number != 0) goto LAB_00025e90;\n    goto LAB_000261cc;\n  case 85:\n    use_item();\n    goto LAB_00026230;\n  case 84:\n    clear_requester();\n    print_string("\\n\\nPausing ! ! !");\n    g_fPause_upkeep = 1;\n    prompt_continue();\n    g_fPause_upkeep = 0;\n    clear_requester();\n    goto dungeon_loop_top;\n  case 86:\n    if (g_sound_enabled != false) {\n      wait_for_sound_driver();\n      g_sound_enabled = false;\n    }\n    else {\n      g_sound_enabled = true;\n      if (g_song_active != false) {\n        play_song_tune((ushort)g_song_tune,g_song_arg);\n      }\n    }\n    goto dungeon_loop_top;\n  case 268:\n    g_scripted_fight = 0;\n    g_fixed_encounter = 0;\nLAB_00026426:\n    if ((combat_round()) == 0xff) goto LAB_00025fa0;\nLAB_00026434:\n    draw_picture_by_name((char *)pic_name);\n    goto LAB_00026230;\n  case 269:\n                    /* case INPUT_ENCOUNTER_ALT   -- dungeon_cmd_wandering_offer\n                       INPUT_ENCOUNTER_ALT -- "A wandering creature offers to join you".  Rolls one\n                       monster of the level\'s type range, then: (E) or menu 12 sends it away, (F) or\n                       the last menu line fights it with g_fixed_encounter set, and (A) or the line\n                       above accepts -- which rolls its hit points and race attributes into party\n                       slot\n                       0\'s character record. */\n                    /* long Random(void)   [XBIOS $11] */\n    if ((g_monster_group_type[0] =\n         (g_level_type_mask[g_dungeon_level] & Random()) +\n         g_level_type_base[g_dungeon_level]) == 0) {\n      g_monster_group_type[0] = 1;\n    }\n    g_monster_group_count[0] = 1;\n    clear_requester();\n    g_combat_picture = 0;\n    show_party_picture();\n    print_string("A wandering creature offers to join your party. You can:\\n\\nAllow it to join\\nFight it");\n    n = g_text_row;\n    g_text_row = 10;\n    print_string("~\\n     (EXIT)   ");\n    do {\n      set_valid_choices(n - 1,n);\n      set_valid_choices(0xb,0xb);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key == 0x45) || (key == 0x119)) {\n        clear_requester();\n        g_monster_group_type[0] = 0;\n        g_monster_group_count[0] = 0;\n        goto LAB_00026434;\n      }\n      if ((key == 0x46) || ((ushort)(n + 0x10e) == key)) {\n        g_group_count = 0;\n        g_fixed_encounter = 1;\n        goto LAB_00026426;\n      }\n    } while ((key != 0x41) && ((ushort)(n + 0x10d) != key));\n    g_characters[g_party_slot_to_char[0]].nHp =\n         g_characters[g_party_slot_to_char[0]].nHp_max =\n         roll_monster_hp(g_monster_group_type[0]);\n    roll_attributes_for_race(g_monster_group_type[0]);\n    redraw_status_area();\n    clear_requester();\n    goto LAB_00026434;\n  }\n}'),

    # city_main_loop: five words of frame, one of them never read --
    # the destination row and column, the input key that the building
    # dispatch then reuses, a spare, and the file handle. The party-wiped
    # test returns into the function's shared exit, the two step arms and
    # the two turn arms cross-jump onto one store each, the dispatch
    # result is compared straight out of d0, and every case ends in a
    # goto so the picture calls and the view refresh are shared tails.
    ('{\n  char *pcMsg;\n  char *pcWhere;\n  short scratch;\n  BT_INPUT key;\n  uint to_facing;\n  short to_col;\n  short to_row;\n  \n  restore_mouse_form();\n  scratch = open_file_with_disk_prompt("city.pat",DISK_PICTURE);\n  open_compressed_file(scratch);\n  huffman_decompress(g_city_map,900);\n  huffman_decompress(g_city_map2,900);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(scratch);\n  restore_mouse_form();\n  clear_requester();\n  g_view_flag = FALSE;\n  g_dungeon_level = 0;\n  g_picture_set = PICSET_CITY;\n  apply_time_of_day_color();\n  select_city_view_variant();\n  draw_picture_by_name("Skara Brae");\n  nop_func3();\ncity_loop_top:\n                    /* default -- the table\'s last entry, reached by exhausting the search,\n                       city_loop_top\n                       The top of the input loop, and the table\'s default: every command that\n                       finishes\n                       comes back here, and so does any key not in the table. */\n  clear_requester();\nLAB_000217ea:\n  g_fExploring = 1;\n  key = wait_for_input();\n  g_fExploring = 0;\n  if (key == INPUT_PARTY_WIPED) {\n    g_fExploring = 0;\n    return 0;\n  }\n  scratch = 0x19;\n  to_row = (short)g_city_row;\n  switch (key) {\n  default:\n    goto city_loop_top;\n  case INPUT_PARTY_1:\n  case INPUT_PARTY_2:\n  case INPUT_PARTY_3:\n  case INPUT_PARTY_4:\n  case INPUT_PARTY_5:\n  case INPUT_PARTY_6:\n    clear_requester();\n    if ((g_characters[g_party_slot_to_char[(short)(key - 0x30)]].status & ST_EMPTY)\n        != 0) goto city_loop_top;\n    view_character(key - 0x30);\n    pcMsg = "Skara Brae";\n    break;\n  case INPUT_KEY_UP:\n    to_col = g_city_col;\n    if (g_city_facing == 0) {\n      to_row--;\n    }\n    else if (g_city_facing == 2) {\n      to_row++;\n    }\n    else if (g_city_facing == 1) {\n      to_col = g_city_col + 1;\n    }\n    else if (g_city_facing == 3) {\n      to_col = g_city_col + -1;\n    }\n    if (g_city_map[to_row][to_col] == 0) {\n      redraw_all_city_views();\n      if ((to_row == 0x1b) && (to_col == 0x19)) {\n        g_city_row = 22;\n      }\n      else {\n        g_city_row = (long)to_row;\n        g_city_col = (long)to_col;\n      }\n      goto LAB_00021878;\n    }\n    if ((g_city_map[to_row][to_col] & 7) == 0) {\n      redraw_all_city_views();\n    }\n    scratch = city_building_dispatch(to_row,to_col);\n                    /* 3 and 0xFF are the two that leave the city view. */\n    if (CITY_ENTER < scratch) {\n      if (scratch == CITY_PARTY_LOST) {\n        return 0;\n      }\n      return 1;\n    }\n    if (scratch == CITY_ENTER) {\n      g_city_row = (long)to_row;\n      g_city_col = (long)to_col;\n    }\n    else {\n      g_city_facing += 2U & 3;\n    }\n    select_city_view_variant();\n    draw_picture_by_name("Skara Brae");\n    goto city_loop_top;\n  case INPUT_KEY_DOWN:\n    to_facing = g_city_facing + 2;\n    goto LAB_000219fa;\n  case INPUT_KEY_RIGHT:\n    to_facing = g_city_facing + 1;\n    goto LAB_000219fa;\n  case INPUT_KEY_LEFT:\n    to_facing = g_city_facing + 3;\nLAB_000219fa:\n    g_city_facing = to_facing & 3;\n    goto LAB_00021878;\n  case \'C\':\n    scratch = prompt_spell_target();\n    goto LAB_00021a24;\n  case INPUT_KEY_F1:\n  case INPUT_KEY_F2:\n  case INPUT_KEY_F3:\n  case INPUT_KEY_F4:\n  case INPUT_KEY_F5:\n  case INPUT_KEY_F6:\n    scratch = do_class_action((char)key - 0x3a);\nLAB_00021a24:\n    if (scratch == 0xff) {\n      return 0;\n    }\n    clear_requester();\n    goto city_loop_top;\n  case INPUT_P:\n    g_scripted_fight = 1;\n    scratch = combat_round();\n    if (scratch == 0xff) {\n      return 0;\n    }\n    clear_requester();\n    pcMsg = "Skara Brae";\n    break;\n  case INPUT_N:\n    reorder_marching_order();\n    goto city_loop_top;\n  case \'B\':\n    if (bard_prompt_who_plays() == 0xff) {\n      return 0;\n    }\n    goto city_loop_top;\n  case \'U\':\n    use_item();\n    goto city_loop_top;\n  case INPUT_T:\n    clear_requester();\n    print_string("\\n\\nPausing ! ! !");\n    g_fPause_upkeep = 1;\n    prompt_continue();\n    g_fPause_upkeep = 0;\n    goto city_loop_top;\n  case \'?\':\n    goto city_cmd_where_am_i;\n  case \'V\':\n    if (g_sound_enabled == false) {\n      g_sound_enabled = true;\n      if (g_song_active != false) {\n        play_song_tune((ushort)g_song_tune,g_song_arg);\n      }\n    }\n    else {\n      wait_for_sound_driver();\n      g_sound_enabled = false;\n    }\n    goto city_loop_top;\n  case INPUT_ENCOUNTER:\n    g_scripted_fight = 0;\n    g_fixed_encounter = 0;\n    scratch = combat_round();\n    if (scratch == 0xff) {\n      return 0;\n    }\n    clear_requester();\n    pcMsg = "Skara Brae";\n  }\n  draw_picture_by_name(pcMsg);\nLAB_00021878:\n  select_city_view_variant();\n  goto city_loop_top;\ncity_cmd_where_am_i:\n  if (((char)g_city_map2[g_city_row][g_city_col] < \'\\0\') ||\n     (\'\\x13\' < (char)g_city_map2[g_city_row][g_city_col])) {\n    pcWhere = "\\n\\nYou\'re in the Grand Plaz.";\n  }\n  else {\n    clear_requester();\n    print_string("\\n\\nYou are on ");\n    print_string(g_apszStreet_names[(short)(char)g_city_map2[g_city_row][g_city_col]]);\n    print_string(" facing ");\n    pcWhere = g_apszFacing_names[g_city_facing];\n  }\n  print_string(pcWhere);\n  print_string("\\n\\nIt\\\'s now ");\n  print_string(g_apszTime_of_day[(short)(char)g_hour_phrase[g_hour]]);\n  goto LAB_000217ea;\n}',
     '{\n  short to_row;\n  short to_col;\n  short key;\n  short spare;\n  short fh;\n  \n  restore_mouse_form();\n  fh = open_file_with_disk_prompt("city.pat",DISK_PICTURE);\n  open_compressed_file(fh);\n  huffman_decompress(g_city_map,900);\n  huffman_decompress(g_city_map2,900);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(fh);\n  restore_mouse_form();\n  clear_requester();\n  g_view_flag = FALSE;\n  g_dungeon_level = 0;\n  g_picture_set = PICSET_CITY;\n  apply_time_of_day_color();\n  select_city_view_variant();\n  draw_picture_by_name("Skara Brae");\n  nop_func3();\ncity_loop_top:\n                    /* default -- the table\'s last entry, reached by exhausting the search,\n                       city_loop_top\n                       The top of the input loop, and the table\'s default: every command that\n                       finishes\n                       comes back here, and so does any key not in the table. */\n  clear_requester();\nLAB_000217ea:\n  g_fExploring = 1;\n  key = wait_for_input();\n  g_fExploring = 0;\n  if (key == INPUT_PARTY_WIPED) goto ret0;\n  switch (key) {\n  default:\n    goto city_loop_top;\n  case INPUT_PARTY_1:\n  case INPUT_PARTY_2:\n  case INPUT_PARTY_3:\n  case INPUT_PARTY_4:\n  case INPUT_PARTY_5:\n  case INPUT_PARTY_6:\n    clear_requester();\n    if ((g_characters[g_party_slot_to_char[key - 0x30]].status & ST_EMPTY)\n        != 0) goto city_loop_top;\n    view_character(key - 0x30);\n    draw_picture_by_name("Skara Brae");\nLAB_00021878:\n    select_city_view_variant();\n    goto city_loop_top;\n  case INPUT_KEY_UP:\n    to_row = (short)g_city_row;\n    to_col = (short)g_city_col;\n    if (g_city_facing == 0) {\n      to_row = g_city_row - 1;\n    }\n    else if (g_city_facing == 2) {\n      to_row = g_city_row + 1;\n    }\n    else if (g_city_facing == 1) {\n      to_col = g_city_col + 1;\n    }\n    else if (g_city_facing == 3) {\n      to_col = g_city_col - 1;\n    }\n    if (g_city_map[to_row][to_col] == 0) {\n      redraw_all_city_views();\n      if ((to_row == 0x1b) && (to_col == 0x19)) {\n        g_city_row = 22;\n      }\n      else {\n        g_city_row = to_row;\n        g_city_col = to_col;\n      }\n      goto LAB_00021878;\n    }\n    if ((((char (*)[30])g_city_map)[to_row][to_col] & 7) == 0) {\n      redraw_all_city_views();\n    }\n                    /* 3 and 0xFF are the two that leave the city view. */\n    if (CITY_ENTER + 1 < (key = city_building_dispatch(to_row,to_col))) {\n      if (key == CITY_PARTY_LOST) {\n        return 0;\n      }\n      return 1;\n    }\n    if (key == CITY_ENTER) {\n      g_city_row = to_row;\n      g_city_col = to_col;\n    }\n    else {\n      g_city_facing = g_city_facing + 2 & 3;\n    }\n    select_city_view_variant();\n    draw_picture_by_name("Skara Brae");\n    goto city_loop_top;\n  case INPUT_KEY_DOWN:\n    g_city_facing = g_city_facing + 2 & 3;\n    goto LAB_00021878;\n  case INPUT_KEY_RIGHT:\n    g_city_facing = g_city_facing + 1 & 3;\n    goto LAB_00021878;\n  case INPUT_KEY_LEFT:\n    g_city_facing = g_city_facing + 3 & 3;\n    goto LAB_00021878;\n  case \'C\':\n    if ((prompt_spell_target()) == 0xff) {\n      return 0;\n    }\n    clear_requester();\n    goto city_loop_top;\n  case INPUT_KEY_F1:\n  case INPUT_KEY_F2:\n  case INPUT_KEY_F3:\n  case INPUT_KEY_F4:\n  case INPUT_KEY_F5:\n  case INPUT_KEY_F6:\n    do_class_action(key - 0x103a);\n    goto city_loop_top;\n  case INPUT_P:\n    g_scripted_fight = 1;\n    if ((combat_round()) == 0xff) {\n      return 0;\n    }\n    clear_requester();\n    draw_picture_by_name("Skara Brae");\n    goto LAB_00021878;\n  case INPUT_N:\n    reorder_marching_order();\n    goto city_loop_top;\n  case \'B\':\n    if ((bard_prompt_who_plays()) == 0xff) {\n      return 0;\n    }\n    goto city_loop_top;\n  case \'U\':\n    use_item();\n    goto city_loop_top;\n  case INPUT_T:\n    clear_requester();\n    print_string("\\n\\nPausing ! ! !");\n    g_fPause_upkeep = 1;\n    prompt_continue();\n    g_fPause_upkeep = 0;\n    goto city_loop_top;\n  case \'?\':\n    if ((\'\\0\' <= ((char *)g_city_map2)[g_city_row * 30 + g_city_col]) &&\n       (((char *)g_city_map2)[g_city_row * 30 + g_city_col] <= \'\\x13\')) {\n      clear_requester();\n      print_string("\\n\\nYou are on ");\n      print_string(g_apszStreet_names\n                   [((char *)g_city_map2)[g_city_row * 30 + g_city_col]]);\n      print_string(" facing ");\n      print_string(g_apszFacing_names[g_city_facing]);\n    }\n    else {\n      print_string("\\n\\nYou\'re in the Grand Plaz.");\n    }\n    print_string("\\n\\nIt\\\'s now ");\n    print_string(g_apszTime_of_day[((char *)g_hour_phrase)[g_hour]]);\n    goto LAB_000217ea;\n  case \'V\':\n    if (g_sound_enabled != false) {\n      wait_for_sound_driver();\n      g_sound_enabled = false;\n    }\n    else {\n      g_sound_enabled = true;\n      if (g_song_active != false) {\n        play_song_tune((ushort)g_song_tune,g_song_arg);\n      }\n    }\n    goto city_loop_top;\n  case INPUT_ENCOUNTER:\n    g_scripted_fight = 0;\n    g_fixed_encounter = 0;\n    if ((combat_round()) == 0xff) {\n      return 0;\n    }\n    clear_requester();\n    draw_picture_by_name("Skara Brae");\n    goto LAB_00021878;\n  }\nret0:\n  return 0;\n}'),

    # roll_spell_damage: one word of frame. Every status change is a
    # compound &= landing on memory, the hit points grow with += , and
    # the decompiler's 'who' never existed -- the last arm simply falls
    # off the end of the function, leaving the slot times 100 that its
    # own address arithmetic computed in d0 as the returned artefact --
    # and the variant test before it likewise returns the variant it had
    # just loaded to compare. One return 0 serves the whole function, both
    # status checks branching straight into it.
    # The 0xe0 and 0x80 arms live past the shared revive block, which is
    # where the ST_POSSESSED arm falls into it.
    ('{\n  byte who;\n  short sides;\n  uint roll;\n  \n  g_damage_total = 0;\n  sides = g_spell_param[(short)g_spell_index] & 0xf;\n  if (sides != 0) {\n    roll = (uint)roll_dice(4,sides,0);\n    g_damage_total += roll;\n  }\n  if (sides != 0xf) {\n    g_characters[g_party_slot_to_char[g_current_actor]].nHp =\n         (ushort)g_damage_total +\n         g_characters[g_party_slot_to_char[g_current_actor]].nHp;\n    if (g_characters[g_party_slot_to_char[g_current_actor]].nHp <=\n        g_characters[g_party_slot_to_char[g_current_actor]].nHp_max)\n    goto LAB_000146a2;\n  }\n  g_characters[g_party_slot_to_char[g_current_actor]].nHp =\n       g_characters[g_party_slot_to_char[g_current_actor]].nHp_max;\nLAB_000146a2:\n  g_spell_variant = g_spell_flags[(short)g_spell_index] & 0xe0;\n  if (g_spell_variant == 0xc0) {\n    if ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n        ST_POSSESSED) == 0) {\n      return 0;\n    }\n    g_characters[g_party_slot_to_char[g_current_actor]].status =\n         g_characters[g_party_slot_to_char[g_current_actor]].status &\n         ~ST_POSSESSED;\n  }\n  else {\n    if (g_spell_variant != 0xe0) {\n      if (g_spell_variant == 0x80) {\n        who = g_party_slot_to_char[g_current_actor];\n        g_characters[(short)who].status =\n             g_characters[(short)who].status & ~(ST_INSANE|ST_PARALYSED|ST_POISONED);\n        return (short)who * 100;\n      }\n      return g_spell_variant;\n    }\n    if ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n        ST_DEAD) == 0) {\n      return 0;\n    }\n    g_characters[g_party_slot_to_char[g_current_actor]].status =\n         g_characters[g_party_slot_to_char[g_current_actor]].status &\n         ~ST_DEAD;\n  }\n  g_characters[g_party_slot_to_char[g_current_actor]].nHp = 1;\n  g_party_action[g_current_actor] = ACT_NONE;\n  g_characters[g_party_slot_to_char[g_current_actor]].wIsHostile = 0;\n  return 0;\n}',
     '{\n  short sides;\n  \n  g_damage_total = 0;\n  sides = g_spell_param[(short)g_spell_index] & 0xf;\n  if (sides != 0) {\n    g_damage_total += roll_dice(4,sides,0);\n  }\n  if (sides != 0xf) {\n    g_characters[g_party_slot_to_char[g_current_actor]].nHp += g_damage_total;\n    if (g_characters[g_party_slot_to_char[g_current_actor]].nHp <=\n        g_characters[g_party_slot_to_char[g_current_actor]].nHp_max)\n    goto LAB_000146a2;\n  }\n  g_characters[g_party_slot_to_char[g_current_actor]].nHp =\n       g_characters[g_party_slot_to_char[g_current_actor]].nHp_max;\nLAB_000146a2:\n  g_spell_variant = g_spell_flags[(short)g_spell_index] & 0xe0;\n  if (g_spell_variant != 0xc0) goto LAB_00014712;\n  if ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n      ST_POSSESSED) != 0) {\n    g_characters[g_party_slot_to_char[g_current_actor]].status &= ~ST_POSSESSED;\nLAB_000146f4:\n    g_characters[g_party_slot_to_char[g_current_actor]].nHp = 1;\n    g_party_action[g_current_actor] = ACT_NONE;\n    g_characters[g_party_slot_to_char[g_current_actor]].wIsHostile = 0;\n  }\n  return 0;\nLAB_00014712:\n  if (g_spell_variant == 0xe0) {\n    if ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n        ST_DEAD) == 0) {\n      return 0;\n    }\n    g_characters[g_party_slot_to_char[g_current_actor]].status &= ~ST_DEAD;\n    goto LAB_000146f4;\n  }\n  if (g_spell_variant == 0x80) {\n    g_characters[g_party_slot_to_char[g_current_actor]].status &= ~(ST_INSANE|ST_PARALYSED|ST_POISONED);\n  }\n}'),

    # report_attack_damage: three frame bytes -- the seen flag, the
    # picture, and a message index already shifted down from the spell
    # flags. The redraw label lives inside the stoned/paralysed arm, the
    # empty-group guard, the seen flag and the no-effect print are labeled
    # tail blocks, both portrait lookups are written in full so their tails
    # cross-jump, and the message table is rows of seven pointers so the
    # pic==0 arm folds +28 into the symbol. Residue: MWC hoists those three
    # tail blocks up to their first reference instead of leaving them past
    # the him/it prints, which no source ordering tried here prevents --
    # 20 instructions of placement, every instruction itself matching.
    ('{\n  char *pcMsg;\n  BOOL8 fSeen;\n  long hit;\n  short res;\n  char **ppMsg;\n  uint type;\n  byte pic;\n  \n  if ((g_current_actor == 0) && (g_caster_slot < 0x80)) {\n    g_characters[g_party_slot_to_char[0]].status =\n         g_characters[g_party_slot_to_char[0]].status | 0x8000;\n  }\n  fSeen = false;\n  if (g_current_actor < 0x80) {\n    if (((g_characters[g_party_slot_to_char[g_current_actor]].status &\n         ST_STONED) != 0) ||\n       ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n        ST_PARALYSED) != 0)) goto LAB_00017e48;\n    if ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n        ST_DEAD) != 0) {\n      if (g_monster_special != MATK_POSSESS) goto LAB_00017e48;\n      fSeen = true;\n    }\n  }\n  else if (g_monster_group_count[g_current_actor & 0x7f] == 0) goto LAB_00017e48;\n  if (((g_monster_special == MATK_POSSESS) && (g_caster_slot < 0x7f)) && (!fSeen)) {\nLAB_00017e48:\n    redraw_status_area2();\n    return 0;\n  }\n  print_string(" at ");\n  print_actor_name();\n  hit = resolve_hit_check();\n  if ((short)hit != 0) {\n    if (g_close_call == 0) {\n      pcMsg = " but it had no effect!\\n\\n";\n      goto LAB_000180da;\n    }\n    g_damage_total = (long)g_damage_total >> 1;\n  }\n  if (g_monster_special == MATK_NONE) {\n    pic = 0;\n    if (g_current_actor == 0) {\n      type = (uint)g_characters[g_party_slot_to_char[0]].race;\nLAB_00017f66:\n      pic = g_pic_impersonal[(short)g_portrait_by_type[type]];\n    }\n    else if (0x7f < g_current_actor) {\n      type = (uint)(short)g_monster_group_type[g_current_actor & 0x7f];\n      goto LAB_00017f66;\n    }\n    if (pic == 0) {\n      ppMsg = g_damage_msg_ptrs +\n                (short)(g_spell_flags[(short)g_spell_index] >> 5) + 7;\n    }\n    else {\n      ppMsg = g_damage_msg_ptrs +\n                (short)(g_spell_flags[(short)g_spell_index] >> 5);\n    }\n    print_string(*ppMsg);\n    g_fPlural = (char)g_damage_total - 1;\n    print_number(g_damage_total,0);\n    print_string(" point^^s^ of damage");\n  }\n  res = apply_status_effect(g_current_actor);\n  if (res == 0) {\n    pcMsg = ".\\n\\n";\n  }\n  else {\n    if (g_spell_blocked != false) {\n      return 0xff;\n    }\n    print_string(g_apszAttack_effects[(short)g_monster_special]);\n    if ((g_current_actor == 0) || (0x7f < g_current_actor)) {\n      if (g_pic_impersonal\n          [(short)g_portrait_by_type\n                          [g_monster_group_type[g_current_actor & 0x7f]]] == 0) {\n        pcMsg = "him!\\n\\n";\n      }\n      else {\n        pcMsg = "it!\\n\\n";\n      }\n      print_string(pcMsg);\n      return refresh_after_message();\n    }\n    pcMsg = "him!\\n\\n";\n  }\nLAB_000180da:\n  print_string(pcMsg);\n  refresh_after_message();\n  return 0;\n}',
     '{\n  BOOL8 fSeen;\n  byte pic;\n  byte msgIdx;\n  \n  if ((g_current_actor == 0) && (g_caster_slot < 0x80)) {\n    g_characters[g_party_slot_to_char[0]].status |= 0x8000;\n  }\n  fSeen = false;\n  if (g_current_actor < 0x80) {\n    if (((g_characters[g_party_slot_to_char[g_current_actor]].status &\n         ST_STONED) != 0) ||\n       ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n        ST_PARALYSED) != 0)) {\nLAB_00017e48:\n      redraw_status_area2();\n      return 0;\n    }\n    if ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n        ST_DEAD) != 0) {\n      if (g_monster_special == MATK_POSSESS) goto LAB_00017e79;\n      goto LAB_00017e48;\n    }\n  }\n  else goto LAB_00017ee2;\nLAB_00017e56:\n  if (((g_monster_special == MATK_POSSESS) && (g_caster_slot < 0x7f)) && (!fSeen))\n  goto LAB_00017e48;\n  print_string(" at ");\n  print_actor_name();\n  if ((resolve_hit_check()) != 0) {\n    if (g_close_call == 0) goto LAB_00017edc;\n    g_damage_total = (long)g_damage_total >> 1;\n  }\n  if (g_monster_special == MATK_NONE) {\n    msgIdx = (g_spell_flags[g_spell_index] >> 4 & 0xe) >> 1;\n    pic = 0;\n    if (g_current_actor == 0) {\n      pic = g_pic_impersonal\n            [(short)g_portrait_by_type\n                    [g_characters[g_party_slot_to_char[0]].race]];\n    }\n    else if (0x7f < g_current_actor) {\n      pic = g_pic_impersonal\n            [(short)g_portrait_by_type\n                    [g_monster_group_type[(uint)(g_current_actor & 0x7f)]]];\n    }\n    if (pic == 0) {\n      print_string(((char *(*)[7])g_damage_msg_ptrs)[1][msgIdx]);\n    }\n    else {\n      print_string(g_damage_msg_ptrs[msgIdx]);\n    }\n    g_fPlural = g_damage_total - 1;\n    print_number(g_damage_total,0);\n    print_string(" point^^s^ of damage");\n  }\n  if ((apply_status_effect(g_current_actor)) == 0) {\n    print_string(".\\n\\n");\n  }\n  else {\n    if (g_spell_blocked != false) {\n      return 0xff;\n    }\n    print_string(g_apszAttack_effects[(short)g_monster_special]);\n    if ((g_current_actor != 0) && (g_current_actor < 0x80)) {\n      print_string("him!\\n\\n");\n    }\n    else {\n      pic = g_pic_impersonal\n            [(short)g_portrait_by_type\n                    [g_monster_group_type[(uint)(g_current_actor & 0x7f)]]];\n      if (pic == 0) {\n        print_string("him!\\n\\n");\n      }\n      else {\n        print_string("it!\\n\\n");\n      }\n      return refresh_after_message();\n    }\n  }\n  refresh_after_message();\n  return 0;\nLAB_00017e79:\n  fSeen = true;\n  goto LAB_00017e56;\nLAB_00017ee2:\n  if (g_monster_group_count[(uint)(g_current_actor & 0x7f)] != 0) goto LAB_00017e56;\n  goto LAB_00017e48;\nLAB_00017edc:\n  print_string(" but it had no effect!\\n\\n");\n  refresh_after_message();\n  return 0;\n}'),

    # resolve_melee_attack: four words of frame -- the pre-scaled spell
    # table base, the retry counter, one 'res' word bridging the spell
    # copy, and the pick. Every probe calls straight in its condition,
    # the doppleganger result lands in g_random_target and is simply left
    # there as the zero, the summon id folds its +0x1e through a [.][1]
    # cast, and every message is a full print whose push cross-jumps into
    # the final arm's jsr. The apply_status_effect branch is inverted so
    # the '.' arm owns that jsr, and the retry guard and the last-member
    # return travel to the tail by block move.
    ('{\n  char *pcMsg;\n  BOOL16 ok;\n  byte type;\n  uint rand;\n  short res;\n  ushort pick;\n  short tries;\n  \n  g_monster_init[(uint)a1 + g_attacker_group * 100] = 0;\n  type = g_monster_group_type[g_attacker_group];\n                    /* long Random(void)   [XBIOS $11] */\n  pick = (ushort)Random();\n  g_current_actor = pick_random_front_target();\n  tries = 4;\n  do {\n    pick = pick & 3;\n    g_random_target = g_race_attack_spell[(short)(pick + (ushort)type * 4)];\n    if (g_random_target != SPELL_C_MAFL) {\n      g_spell_index = g_random_target;\n      if (g_random_target < SPELL_ITEM_SUMMON_THOR) {\n        g_spell_index = g_summon_monster_id[g_random_target + 0x1e];\n      }\n      g_caster_slot = g_attacker_group | 0x80;\n      g_fPlural = 0;\n      if (g_spell_index < SPELL_ITEM_SUMMON_THOR) {\n        if ((g_characters[g_party_slot_to_char[g_current_actor]].\n             status & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) {\n          g_fPlural = 0;\n          return 0;\n        }\n        print_string(g_monster_name_ptrs\n                     [(ushort)(g_monster_group_type[g_attacker_group] - 1)]);\n        msg_spell_fizzles();\n        return 0;\n      }\n      if (g_spell_index != ~SPELL_C_ARFI) {\n        print_string(g_monster_name_ptrs\n                     [(ushort)(g_monster_group_type[g_attacker_group] - 1)]);\n        monster_breath_attack();\n        return 0;\n      }\n      ok = doppleganger_joins_party();\n      type = (byte)ok;\n      if (type != 0) {\n        g_random_target = type;\n        return 0;\n      }\n      g_random_target = 0;\n      if ((g_characters[g_party_slot_to_char[g_current_actor]].status\n          & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) {\n        g_random_target = type;\n        return 0;\n      }\nLAB_00019382:\n      print_string(g_monster_name_ptrs\n                   [(ushort)(g_monster_group_type[g_attacker_group] - 1)]);\n                    /* long Random(void)   [XBIOS $11] */\n      rand = Random();\n      print_string(g_apszMelee_verbs\n                   [(rand & 1) +\n                    (uint)g_race_attack_msg\n                          [g_monster_group_type[g_attacker_group]] * 2\n                   ]);\n      print_actor_name();\n      ok = resolve_monster_attack();\n      if (ok == FALSE) {\n        print_string(", but misses!\\n\\n");\n      }\n      else {\n        print_string(", and hits for ");\n        g_fPlural = (char)g_damage_total - 1;\n        print_number(g_damage_total,0);\n        print_string(" point^^s^ of damage");\n        res = apply_status_effect(g_current_actor);\n        if (res == 0) {\n          pcMsg = ".\\n\\n";\n        }\n        else {\n          if (g_spell_blocked != false) {\n            return 0xff;\n          }\n          print_string(g_apszAttack_effects[(short)g_monster_special]);\n          if (g_current_actor == 0) {\n            if (g_pic_impersonal\n                [(short)g_portrait_by_type\n                                [g_characters[g_party_slot_to_char[0]].race]] == 0) {\n              pcMsg = "him!\\n\\n";\n            }\n            else {\n              pcMsg = "it!\\n\\n";\n            }\n          }\n          else {\n            pcMsg = "him!\\n\\n";\n          }\n        }\n        print_string(pcMsg);\n        refresh_cast_row(g_current_actor);\n      }\n      if (g_spell_blocked == false) {\n        res = find_last_active_member();\n        if (res != 0) {\n          return restore_scroll_speed();\n        }\n        g_spell_blocked = true;\n      }\n      return 0xff;\n    }\n    if (g_attacker_group < 2) {\n      if ((g_characters[g_party_slot_to_char[g_current_actor]].status\n          & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) {\n        return 0;\n      }\n      print_string("A ");\n      g_fPlural = 0;\n      goto LAB_00019382;\n    }\n    pick++;\n    tries--;\n    if (tries == 0) {\n      return 0;\n    }\n  } while( true );\n}',
     '{\n  short base;\n  short tries;\n  short res;\n  ushort pick;\n  \n  ((byte (*)[100])g_monster_init)[(short)g_attacker_group][a1] = 0;\n  base = g_monster_group_type[g_attacker_group] << 2;\n                    /* long Random(void)   [XBIOS $11] */\n  pick = Random() & 3;\n  g_current_actor = pick_random_front_target();\n  tries = 4;\n  do {\n    g_random_target = g_race_attack_spell[base + pick];\n    if (g_random_target != SPELL_C_MAFL) {\n      if (g_random_target < SPELL_ITEM_SUMMON_THOR) {\n        res = ((byte (*)[1])g_summon_monster_id)[g_random_target][0x1e];\n      }\n      else {\n        res = g_random_target;\n      }\n      g_spell_index = res;\n      g_caster_slot = g_attacker_group | 0x80;\n      g_fPlural = 0;\n      if (g_spell_index < SPELL_ITEM_SUMMON_THOR) {\n        if ((g_characters[g_party_slot_to_char[g_current_actor]].\n             status & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) {\n          return 0;\n        }\n        print_string(g_monster_name_ptrs\n                     [(ushort)(g_monster_group_type[g_attacker_group] - 1)]);\n        msg_spell_fizzles();\n        return 0;\n      }\n      if (g_spell_index == 0xfe) {\n        g_random_target = doppleganger_joins_party();\n        if (g_random_target != 0) {\n          return 0;\n        }\n        if ((g_characters[g_party_slot_to_char[g_current_actor]].status\n            & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) {\n          return 0;\n        }\n        goto LAB_00019382;\n      }\n      print_string(g_monster_name_ptrs\n                   [(ushort)(g_monster_group_type[g_attacker_group] - 1)]);\n      monster_breath_attack();\n      return 0;\n    }\n    if (g_attacker_group <= 1) goto LAB_000194ec;\n    pick = pick + 1 & 3;\n    tries--;\n  } while (tries != 0);\n  return 0;\nLAB_000194ec:\n  if ((g_characters[g_party_slot_to_char[g_current_actor]].status\n      & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) {\n    return 0;\n  }\n  print_string("A ");\n  g_fPlural = 0;\nLAB_00019382:\n      print_string(g_monster_name_ptrs\n                   [(ushort)(g_monster_group_type[g_attacker_group] - 1)]);\n                    /* long Random(void)   [XBIOS $11] */\n      print_string(g_apszMelee_verbs\n                   [(uint)(g_race_attack_msg\n                           [g_monster_group_type[g_attacker_group]] * 2) +\n                    (Random() & 1)]);\n      print_actor_name();\n      if ((resolve_monster_attack()) == FALSE) {\n        print_string(", but misses!\\n\\n");\n      }\n      else {\n        print_string(", and hits for ");\n        g_fPlural = g_damage_total - 1;\n        print_number(g_damage_total,0);\n        print_string(" point^^s^ of damage");\n        if ((apply_status_effect(g_current_actor)) != 0) {\n          if (g_spell_blocked != false) {\n            return 0xff;\n          }\n          print_string(g_apszAttack_effects[(short)g_monster_special]);\n          if (g_current_actor != 0) {\n            print_string("him!\\n\\n");\n          }\n          else if (g_pic_impersonal\n                   [(short)g_portrait_by_type\n                                  [g_characters[g_party_slot_to_char[0]].race]] == 0) {\n            print_string("him!\\n\\n");\n          }\n          else {\n            print_string("it!\\n\\n");\n          }\n        }\n        else {\n          print_string(".\\n\\n");\n        }\n        refresh_cast_row(g_current_actor);\n      }\n      if (g_spell_blocked == false) {\n        if ((find_last_active_member()) != 0) goto LAB_00019536;\n        g_spell_blocked = true;\n      }\n      return 0xff;\nLAB_00019536:\n  return restore_scroll_speed();\n}'),

    # refresh_cast_list: the row pointer is set once to pText+0x10 and
    # walked -- +3 past the AC, +10 past the status word -- and every
    # status arm is a full strcpy that MWC folds backward into the DEAD
    # arm's call. The hit-point line indexes (g_text_elements + 1) so the
    # next row's offset folds into the symbol via the [.][1] cast.
    ('{\n  char *pcMsg;\n  BT_STATUS st;\n  short i;\n  char *sp;\n  \n  i = 0;\n  do {\n    if (6 < i) {\n      return;\n    }\n    st = g_characters[g_party_slot_to_char[i]].status;\n    if ((st & ST_EMPTY) == 0) {\n      sp = g_cast_rows[g_party_slot_to_char[i]].pText;\n      calc_initiative(i);\n      if (g_characters[g_party_slot_to_char[i]].nAc < -9) {\n        strcpy(sp + 0x10,"LO");\n      }\n      else {\n        format_number((long)g_characters[g_party_slot_to_char[i]].nAc,sp + 0x10,2,0);\n      }\n      if ((st & ST_DEAD) == 0) {\n        if ((st & ST_STONED) != 0) {\n          pcMsg = "STON";\n          goto LAB_0001d7c2;\n        }\n        if ((st & ST_POISONED) != 0) {\n          pcMsg = "POIS";\n          goto LAB_0001d7c2;\n        }\n        if ((st & ST_INSANE) != 0) {\n          pcMsg = "NUTS";\n          goto LAB_0001d7c2;\n        }\n        if ((st & ST_POSSESSED) != 0) {\n          pcMsg = "POSS";\n          goto LAB_0001d7c2;\n        }\n        if ((st & ST_OLD) != 0) {\n          pcMsg = " OLD";\n          goto LAB_0001d7c2;\n        }\n        if ((st & ST_PARALYSED) != 0) {\n          pcMsg = "PARA";\n          goto LAB_0001d7c2;\n        }\n        format_number((long)g_characters[g_party_slot_to_char[i]].nHp_max,sp + 19,4,0);\n      }\n      else {\n        pcMsg = "DEAD";\nLAB_0001d7c2:\n        strcpy(sp + 19,pcMsg);\n      }\n      format_number((long)g_characters[g_party_slot_to_char[i]].nHp,\n                    g_text_elements[g_party_slot_to_char[i] + 1].pText,4,0);\n      format_number((uint)g_characters[g_party_slot_to_char[i]].wSp,sp + 0x1d,4,0);\n    }\n    i++;\n  } while( true );\n}',
     '{\n  short i;\n  BT_STATUS st;\n  char *sp;\n  char *pRow;\n  \n  for (i = 0; i < 7; i++) {\n    if (((st = g_characters[g_party_slot_to_char[i]].status) & ST_EMPTY) == 0) {\n      sp = g_cast_rows[g_party_slot_to_char[i]].pText + 0x10;\n      calc_initiative(i);\n      if (g_characters[g_party_slot_to_char[i]].nAc < -9) {\n        strcpy(sp,"LO");\n      }\n      else {\n        format_number((long)g_characters[g_party_slot_to_char[i]].nAc,sp,2,0);\n      }\n      sp += 3;\n      if ((st & ST_DEAD) != 0) {\n        strcpy(sp,"DEAD");\n      }\n      else if ((st & ST_STONED) != 0) {\n        strcpy(sp,"STON");\n      }\n      else if ((st & ST_POISONED) != 0) {\n        strcpy(sp,"POIS");\n      }\n      else if ((st & ST_INSANE) != 0) {\n        strcpy(sp,"NUTS");\n      }\n      else if ((st & ST_POSSESSED) != 0) {\n        strcpy(sp,"POSS");\n      }\n      else if ((st & ST_OLD) != 0) {\n        strcpy(sp," OLD");\n      }\n      else if ((st & ST_PARALYSED) != 0) {\n        strcpy(sp,"PARA");\n      }\n      else {\n        format_number((long)g_characters[g_party_slot_to_char[i]].nHp_max,sp,4,0);\n      }\n      sp += 10;\n      pRow = ((TEXT_ELEMENT (*)[1])g_text_elements)[g_party_slot_to_char[i]][1].pText;\n      format_number((long)g_characters[g_party_slot_to_char[i]].nHp,pRow,4,0);\n      format_number((uint)g_characters[g_party_slot_to_char[i]].wSp,sp,4,0);\n    }\n  }\n}'),

    # load_citypics: the slot in d7, the bytes-per-row in d6, the running
    # total in d5, and only the file handle on the frame. wdwidth is set
    # inside the expression that scales it by 8, and the height is set
    # inside the multiply that grows the total -- three stores, no h or
    # words locals at all.
    ('{\n  short h;\n  short words;\n  long count;\n  short i;\n  short fh;\n  \n  count = 0;\n  g_view_mfdb.pFd_addr = g_pView_buf;\n  for (i = 0; i < 13; i++) {\n    g_city_tile_mfdb[i].pFd_addr = (void *)((long)g_pHeap_base + count);\n    words = (short)(g_city_tile_src[i][3].nX2 + 0x10) / 0x10;\n    g_city_tile_mfdb[i].nFd_wdwidth = words;\n    g_city_tile_mfdb[i].nFd_w = words << 4;\n    h = g_city_tile_src[i][3].nY2 + 1;\n    g_city_tile_mfdb[i].nFd_h = h;\n    count += (short)(words * 8 * h);\n    g_city_tile_mfdb[i].nFd_nplanes = 4;\n    g_city_tile_mfdb[i].nFd_stand = 1;\n    g_city_tile_mfdb[i].nFd_r1 = 0;\n    g_city_tile_mfdb[i].nFd_r2 = 0;\n    g_city_tile_mfdb[i].nFd_r3 = 0;\n  }\n  for (i = 0; i < 9; i++) {\n    g_city_thru_mfdb[i].pFd_addr = (void *)((long)g_pHeap_base + count);\n    words = (short)(g_city_thru_src[i][3].nX2 + 0x10) / 0x10;\n    g_city_thru_mfdb[i].nFd_wdwidth = words;\n    g_city_thru_mfdb[i].nFd_w = words << 4;\n    h = g_city_thru_src[i][3].nY2 + 1;\n    g_city_thru_mfdb[i].nFd_h = h;\n    count += (short)(words * 8 * h);\n    g_city_thru_mfdb[i].nFd_nplanes = 4;\n    g_city_thru_mfdb[i].nFd_stand = 1;\n    g_city_thru_mfdb[i].nFd_r1 = 0;\n    g_city_thru_mfdb[i].nFd_r2 = 0;\n    g_city_thru_mfdb[i].nFd_r3 = 0;\n  }\n  for (i = 0; i < 9; i++) {\n    g_city_ahead_mfdb[i].pFd_addr = (void *)((long)g_pHeap_base + count);\n    words = (short)(g_city_ahead_src[i][3].nX2 + 0x10) / 0x10;\n    g_city_ahead_mfdb[i].nFd_wdwidth = words;\n    g_city_ahead_mfdb[i].nFd_w = words << 4;\n    h = g_city_ahead_src[i][3].nY2 + 1;\n    g_city_ahead_mfdb[i].nFd_h = h;\n    count += (short)(words * 8 * h);\n    g_city_ahead_mfdb[i].nFd_nplanes = 4;\n    g_city_ahead_mfdb[i].nFd_stand = 1;\n    g_city_ahead_mfdb[i].nFd_r1 = 0;\n    g_city_ahead_mfdb[i].nFd_r2 = 0;\n    g_city_ahead_mfdb[i].nFd_r3 = 0;\n  }\n  fh = open_file_with_disk_prompt("citypics",DISK_PROGRAM);\n  open_compressed_file(fh);\n  huffman_decompress(g_pHeap_base,count);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(fh);\n}',
     '{\n  short i;\n  short bytes;\n  long count;\n  short fh;\n  \n  count = 0;\n  g_view_mfdb.pFd_addr = g_pView_buf;\n  for (i = 0; i < 13; i++) {\n    g_city_tile_mfdb[i].pFd_addr = (void *)((long)g_pHeap_base + count);\n    bytes = (g_city_tile_mfdb[i].nFd_wdwidth =\n                  (short)(g_city_tile_src[i][3].nX2 + 0x10) / 0x10) * 8;\n    g_city_tile_mfdb[i].nFd_w = bytes << 1;\n    count += (short)((g_city_tile_mfdb[i].nFd_h =\n                           g_city_tile_src[i][3].nY2 + 1) * bytes);\n    g_city_tile_mfdb[i].nFd_nplanes = 4;\n    g_city_tile_mfdb[i].nFd_stand = 1;\n    g_city_tile_mfdb[i].nFd_r1 = 0;\n    g_city_tile_mfdb[i].nFd_r2 = 0;\n    g_city_tile_mfdb[i].nFd_r3 = 0;\n  }\n  for (i = 0; i < 9; i++) {\n    g_city_thru_mfdb[i].pFd_addr = (void *)((long)g_pHeap_base + count);\n    bytes = (g_city_thru_mfdb[i].nFd_wdwidth =\n                  (short)(g_city_thru_src[i][3].nX2 + 0x10) / 0x10) * 8;\n    g_city_thru_mfdb[i].nFd_w = bytes << 1;\n    count += (short)((g_city_thru_mfdb[i].nFd_h =\n                           g_city_thru_src[i][3].nY2 + 1) * bytes);\n    g_city_thru_mfdb[i].nFd_nplanes = 4;\n    g_city_thru_mfdb[i].nFd_stand = 1;\n    g_city_thru_mfdb[i].nFd_r1 = 0;\n    g_city_thru_mfdb[i].nFd_r2 = 0;\n    g_city_thru_mfdb[i].nFd_r3 = 0;\n  }\n  for (i = 0; i < 9; i++) {\n    g_city_ahead_mfdb[i].pFd_addr = (void *)((long)g_pHeap_base + count);\n    bytes = (g_city_ahead_mfdb[i].nFd_wdwidth =\n                  (short)(g_city_ahead_src[i][3].nX2 + 0x10) / 0x10) * 8;\n    g_city_ahead_mfdb[i].nFd_w = bytes << 1;\n    count += (short)((g_city_ahead_mfdb[i].nFd_h =\n                           g_city_ahead_src[i][3].nY2 + 1) * bytes);\n    g_city_ahead_mfdb[i].nFd_nplanes = 4;\n    g_city_ahead_mfdb[i].nFd_stand = 1;\n    g_city_ahead_mfdb[i].nFd_r1 = 0;\n    g_city_ahead_mfdb[i].nFd_r2 = 0;\n    g_city_ahead_mfdb[i].nFd_r3 = 0;\n  }\n  fh = open_file_with_disk_prompt("citypics",DISK_PROGRAM);\n  open_compressed_file(fh);\n  huffman_decompress(g_pHeap_base,count);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(fh);\n}'),

    # roll_combat_initiative: five words of frame and no saved registers.
    # One 'bonus' short is the dexterity bonus and then the level bonus
    # (its class adjustments are compound shifts on memory, the rogue and
    # bard jumping into the casters' second halving); 'init' accumulates
    # the party score, the leader's summon score, and each group's
    # hit-dice base; 'slot' walks the party and then the groups. The
    # monster roll adds long Random to short init through the stack pun,
    # clamps signed, and lands odd via ori to memory.
    ("{\n  byte hd;\n  short dxBonus;\n  long roll;\n  ushort st;\n  byte mInit;\n  ushort n;\n  ushort slot;\n  ushort group;\n  ushort raw;\n  ushort init;\n  ushort levelBonus;\n  \n  if (g_eff_blind == '\\0') {\n    slot = 1;\n    while (((short)slot < 7 &&\n           ((g_characters[g_party_slot_to_char[(short)slot]].status & ST_EMPTY) ==\n            0))) {\n      init = g_characters[g_party_slot_to_char[(short)slot]].wBattles >> 9;\n      dxBonus = g_characters[g_party_slot_to_char[(short)slot]].wDx - 0xe;\n      if (0 < dxBonus) {\n        init += dxBonus * 8;\n      }\n                    /* long Random(void)   [XBIOS $11] */\n      roll = Random();\n      levelBonus = g_characters[g_party_slot_to_char[(short)slot]].wLevel >> 1;\n      if ((((g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_CONJURER\n            ) || (g_characters[g_party_slot_to_char[(short)slot]].cls ==\n                  CLASS_MAGICIAN)) ||\n          (g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_SORCERER))\n         || (g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_WIZARD))\n      {\n        levelBonus = (short)levelBonus >> 1;\nLAB_00014efc:\n        levelBonus = (short)levelBonus >> 1;\n      }\n      else {\n        if ((g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_ROGUE)\n           || (g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_BARD))\n        goto LAB_00014efc;\n        if (g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_MONK) {\n          levelBonus = levelBonus << 1;\n        }\n      }\n      init += levelBonus + ((ushort)roll & 0x1f);\n      if (init == 0) {\n        init = 1;\n      }\n      if (0xff < (short)init) {\n        init = 0xff;\n      }\n      g_party_init[(short)slot] = (byte)init;\n      slot++;\n    }\n  }\n  else {\n    for (slot = 0; (short)slot < 7; slot++) {\n      g_party_init[(short)slot] = 0;\n    }\n    g_eff_blind = '\\0';\n  }\n  if (g_fSummon_acts == 0) {\n    st = g_characters[g_party_slot_to_char[0]].wSt;\n                    /* long Random(void)   [XBIOS $11] */\n    roll = Random();\n    g_party_init[0] = ((byte)roll & 0x1f) + ((byte)st & 0x1f) * '\\x04';\n  }\n  for (group = 0; group <= g_group_count; group++) {\n    if (g_monster_group_type[(short)group] != 0) {\n      hd = g_monster_hd[g_monster_group_type[(short)group]];\n      for (n = 0; n < g_monster_group_count[(short)group]; n++) {\n                    /* long Random(void)   [XBIOS $11] */\n        roll = Random();\n        raw = (hd & 0x1f) * 4 + ((ushort)roll & 0x1f);\n        mInit = (byte)raw;\n        if (0xff < raw) {\n          mInit = 0xff;\n        }\n        g_monster_init[(long)(short)n + (short)group * 100] = mInit | 1;\n      }\n    }\n  }\n}",
     "{\n  short bonus;\n  short init;\n  ushort slot;\n  ushort n;\n  short mInit;\n  \n  if (g_eff_blind != '\\0') {\n    for (slot = 0; (short)slot < 7; slot++) {\n      g_party_init[(short)slot] = 0;\n    }\n    g_eff_blind = '\\0';\n  }\n  else {\n    slot = 1;\n    while (((short)slot < 7 &&\n           ((g_characters[g_party_slot_to_char[(short)slot]].status & ST_EMPTY) ==\n            0))) {\n      init = g_characters[g_party_slot_to_char[(short)slot]].wBattles >> 9;\n      bonus = g_characters[g_party_slot_to_char[(short)slot]].wDx - 0xe;\n      if (0 < bonus) {\n        bonus <<= 3;\n        init += bonus;\n      }\n                    /* long Random(void)   [XBIOS $11] */\n      init += Random() & 0x1f;\n      bonus = g_characters[g_party_slot_to_char[(short)slot]].wLevel >> 1;\n      if ((((g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_CONJURER\n            ) || (g_characters[g_party_slot_to_char[(short)slot]].cls ==\n                  CLASS_MAGICIAN)) ||\n          (g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_SORCERER))\n         || (g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_WIZARD))\n      {\n        bonus >>= 1;\nLAB_00014efc:\n        bonus >>= 1;\n      }\n      else {\n        if ((g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_ROGUE)\n           || (g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_BARD))\n        goto LAB_00014efc;\n        if (g_characters[g_party_slot_to_char[(short)slot]].cls == CLASS_MONK) {\n          bonus <<= 1;\n        }\n      }\n      init += bonus;\n      if (init == 0) {\n        init = 1;\n      }\n      if (0xff < init) {\n        init = 0xff;\n      }\n      g_party_init[(short)slot] = init;\n      slot++;\n    }\n  }\n  if (g_fSummon_acts == 0) {\n    init = (g_characters[g_party_slot_to_char[0]].wSt & 0x1f) << 2;\n                    /* long Random(void)   [XBIOS $11] */\n    init += Random() & 0x1f;\n    g_party_init[0] = init;\n  }\n  for (slot = 0; (short)slot <= g_group_count; slot++) {\n    if (g_monster_group_type[(short)slot] != 0) {\n      init = g_monster_hd[g_monster_group_type[(short)slot]] & 0x1f;\n      init <<= 1;\n      init <<= 1;\n      for (n = 0; n < g_monster_group_count[(short)slot]; n++) {\n                    /* long Random(void)   [XBIOS $11] */\n        mInit = (Random() & 0x1f) + init;\n        if (0xff < mInit) {\n          mInit = 0xff;\n        }\n        mInit |= 1;\n        ((byte (*)[100])g_monster_init)[(short)slot][(short)n] = mInit;\n      }\n    }\n  }\n}"),

    # reset_dungeon_view: the backdrop copy walks four register values
    # (i, j, row, last in d7..d4) and three register pointers (pSrc, pRow,
    # pEven in a5..a3); pOdd alone lives on the frame, every store a
    # post-increment so the mirror interleaves as single move.b lines.
    # The light band reuses pSrc as its walker and i as its byte counter,
    # and the row offset is mulu #56 zero-extended, not a long multiply.
    ('{\n  byte last;\n  ushort j;\n  ushort i;\n  byte *pSrc;\n  byte *pRow;\n  byte *pEven;\n  byte *pOdd;\n  byte *pTmp;\n  byte *pSrc7;\n  byte *pClip;\n  \n  pSrc = g_pDpics_base;\n  for (i = 0; i < 90; i++) {\n    pRow = (byte *)((long)g_pView_buf + ((uint)i * 0x380000 >> 0x10));\n    pEven = pRow + 0x19;\n    pOdd = pRow + 0x20;\n    for (j = 0; j < 3; j++) {\n      *pRow = *pSrc;\n      *pEven = *pSrc;\n      pRow[1] = pSrc[1];\n      *pOdd = pSrc[1];\n      pRow[2] = pSrc[2];\n      pEven[2] = pSrc[2];\n      pRow[3] = pSrc[3];\n      pOdd[2] = pSrc[3];\n      pRow[4] = pSrc[4];\n      pEven[4] = pSrc[4];\n      pRow[5] = pSrc[5];\n      pOdd[4] = pSrc[5];\n      pTmp = pRow + 7;\n      pRow[6] = pSrc[6];\n      pSrc7 = pSrc + 7;\n      pEven[6] = pSrc[6];\n      pEven += 8;\n      pRow += 8;\n      *pTmp = *pSrc7;\n      pSrc += 8;\n      pOdd[6] = *pSrc7;\n      pOdd += 8;\n    }\n    *pRow = *pSrc;\n    *pEven = *pSrc;\n    pRow[2] = pSrc[1];\n    pEven[2] = pSrc[1];\n    pRow[4] = pSrc[2];\n    pTmp = pSrc + 3;\n    pEven[4] = pSrc[2];\n    pRow[6] = *pTmp;\n    pSrc += 4;\n    pEven[6] = *pTmp;\n  }\n  if (g_light_radius < 4) {\n    i = g_light_clip[g_light_radius * 2] - 0xf;\n    last = g_light_clip[g_light_radius * 2 + 1];\n    pClip = (byte *)((long)g_pView_buf + ((uint)i * 0x380000 >> 0x10));\n    for (; i <= (ushort)(last - 0xf); i++) {\n      for (j = 0; j < 0x38; j++) {\n        *pClip = 0;\n        pClip++;\n      }\n    }\n  }\n}',
     '{\n  ushort i;\n  ushort j;\n  ushort row;\n  ushort last;\n  byte *pSrc;\n  byte *pRow;\n  byte *pEven;\n  byte *pOdd;\n  \n  pSrc = g_pDpics_base;\n  for (i = 0; i < 90; i++) {\n    pRow = (byte *)g_pView_buf + (ushort)(i * 0x38);\n    pEven = pRow + 0x19;\n    pOdd = pRow + 0x20;\n    for (j = 0; j < 3; j++) {\n      *pRow++ = *pSrc;\n      *pEven++ = *pSrc++;\n      pEven++;\n      *pRow++ = *pSrc;\n      *pOdd++ = *pSrc++;\n      pOdd++;\n      *pRow++ = *pSrc;\n      *pEven++ = *pSrc++;\n      pEven++;\n      *pRow++ = *pSrc;\n      *pOdd++ = *pSrc++;\n      pOdd++;\n      *pRow++ = *pSrc;\n      *pEven++ = *pSrc++;\n      pEven++;\n      *pRow++ = *pSrc;\n      *pOdd++ = *pSrc++;\n      pOdd++;\n      *pRow++ = *pSrc;\n      *pEven++ = *pSrc++;\n      pEven++;\n      *pRow++ = *pSrc;\n      *pOdd++ = *pSrc++;\n      pOdd++;\n    }\n    *pRow++ = *pSrc;\n    *pEven++ = *pSrc++;\n    pEven++;\n    pRow++;\n    *pRow++ = *pSrc;\n    *pEven++ = *pSrc++;\n    pEven++;\n    pRow++;\n    *pRow++ = *pSrc;\n    *pEven++ = *pSrc++;\n    pEven++;\n    pRow++;\n    *pRow++ = *pSrc;\n    *pEven++ = *pSrc++;\n  }\n  if (g_light_radius < 4) {\n    row = ((byte (*)[2])g_light_clip)[(long)(short)g_light_radius][0] - 0xf;\n    last = ((byte (*)[2])g_light_clip)[(long)(short)g_light_radius][1] - 0xf;\n    pSrc = (byte *)g_pView_buf + (ushort)(row * 0x38);\n    for (; row <= last; row++) {\n      for (i = 0; i < 0x38; i++) {\n        *pSrc++ = 0;\n      }\n    }\n  }\n}'),

    # spell_apport_arcane: ten frame bytes -- pos[3], at, and one short
    # 'key' that is the input key and then the level-number scratch (the
    # decompiler split it into key, n, a1, step and done). The level pick
    # is a ternary feeding one shared store, the wrap loop and the clamps
    # ride pre-increment flags, and the pos[2]==0 arm sits last so the
    # block mover ships it to the very end, its return 0 falling into the
    # function's own exit.
    ('{\n  BOOL8 done;\n  ushort a1;\n  BT_INPUT key;\n  short step;\n  short n;\n  short at;\n  short pos [3];\n  \n  if (g_picture_set == PICSET_CITY) {\n    clear_requester();\n    print_string("\\n\\n");\n    print_cast_list_entry(g_spell_caster_slot);\n    print_line_delay(" casts a spell but it fizzles!");\n    clear_requester();\n    return 0;\n  }\n  at = 0;\n  pos[2] = 0;\n  pos[1] = 0;\n  pos[0] = 0;\nLAB_00018db4:\n  do {\n    clear_requester();\n    print_string("\\n\\n  North\\n  East\\n  Up\\n");\n    g_text_row = (char)at + 2;\n    print_char(0x2a);\n    g_text_row = 10;\n    print_string("~\\nDone         Cancel");\n    reset_text_x();\n    g_text_col = 0x12;\n    g_text_row = 2;\n    print_char(0x2b);\n    reset_text_x();\n    g_text_col = 0x12;\n    g_text_row = 4;\n    print_char(0x2d);\nLAB_00018e3a:\n    do {\n      while( true ) {\n        print_padded_number(pos[0],2);\n        print_padded_number(pos[1],3);\n        print_padded_number(pos[2],4);\n        set_valid_choices(2,4);\n        set_valid_choices(0xb,0xb);\n        key = wait_for_input();\n        clear_valid_choices();\n        if (((key == INPUT_MENU_12) || (key == 0x44)) || (key == 0x43)) {\n          clear_requester();\n          if ((0xcc < g_click_x) && (key != 0x44)) {\n            return 0;\n          }\n          if (pos[2] == 0) {\n            if (g_maze_data->level[0x11] != \'\\0\') {\n              return 0;\n            }\n          }\n          else {\n            if (g_maze_data->level[0x15] == \'\\0\') {\n              n = g_dungeon_number - pos[2];\n            }\n            else {\n              n = pos[2] + g_dungeon_number;\n            }\n            for (n = n + -1; n < 0;\n                n = (char)g_apport_offset[(short)g_picture_set] + n) {\n            }\n            if (g_maze_data->level[(long)(short)(n % (short)(char)g_apport_offset [(short)g_picture_set] + 8)] == 0xff) {\n              return 0;\n            }\n            a1 = n % (short)(char)g_apport_offset[(short)g_picture_set] + 1;\n            if (a1 != g_dungeon_number) {\n              load_levs(a1);\n            }\n            g_dungeon_number = (byte)a1;\n          }\n          g_fApport_square = false;\n          g_party_row = (short)(pos[0] + g_party_row + 0x16) % 0x16;\n          g_party_col = (short)(pos[1] + g_party_col + 0x16) % 0x16;\n          g_fEnter_level = true;\n          return 0;\n        }\n        if (((key != INPUT_MENU_3) || (g_click_x < 0x118)) && (key != INPUT_KEY_RIGHT)) break;\n        pos[at]++;\n        if (0x15 < pos[at]) {\n          step = 0x15;\nLAB_0001901a:\n          pos[at] = step;\n        }\n      }\n      if (((key == INPUT_MENU_5) && (0x117 < g_click_x)) || (key == INPUT_KEY_LEFT)) {\n        pos[at]--;\n        if (pos[at] < -0x15) {\n          step = -0x15;\n          goto LAB_0001901a;\n        }\n        goto LAB_00018e3a;\n      }\n      if ((key == INPUT_MENU_3) || (key == INPUT_N)) {\nLAB_00019078:\n        at = 0;\n        goto LAB_00018db4;\n      }\n      if ((key == INPUT_MENU_4) || (key == 0x45)) {\n        at = 1;\n        goto LAB_00018db4;\n      }\n      if ((key == INPUT_MENU_5) || (key == 0x55)) goto LAB_000190aa;\n      if (key == INPUT_KEY_DOWN) {\n        at++;\n        if (2 < at) goto LAB_00019078;\n        goto LAB_00018db4;\n      }\n    } while (key != INPUT_KEY_UP);\n    done = at < 1;\n    at--;\n    if (done) {\nLAB_000190aa:\n      at = 2;\n    }\n  } while( true );\n}',
     '{\n  short pos [3];\n  short at;\n  short key;\n  \n  if (g_picture_set == PICSET_CITY) {\n    clear_requester();\n    print_string("\\n\\n");\n    print_cast_list_entry(g_spell_caster_slot);\n    print_line_delay(" casts a spell but it fizzles!");\n    clear_requester();\n    return 0;\n  }\n  pos[0] = pos[1] = pos[2] = at = 0;\nLAB_00018db4:\n  do {\n    clear_requester();\n    print_string("\\n\\n  North\\n  East\\n  Up\\n");\n    g_text_row = at + 2;\n    print_char(0x2a);\n    g_text_row = 10;\n    print_string("~\\nDone         Cancel");\n    reset_text_x();\n    g_text_col = 0x12;\n    g_text_row = 2;\n    print_char(0x2b);\n    reset_text_x();\n    g_text_col = 0x12;\n    g_text_row = 4;\n    print_char(0x2d);\nLAB_00018e3a:\n    do {\n      while( true ) {\n        print_padded_number(pos[0],2);\n        print_padded_number(pos[1],3);\n        print_padded_number(pos[2],4);\n        set_valid_choices(2,4);\n        set_valid_choices(0xb,0xb);\n        key = wait_for_input();\n        clear_valid_choices();\n        if (((key == INPUT_MENU_12) || (key == 0x44)) || (key == 0x43)) {\n          clear_requester();\n          if ((0xcd <= g_click_x) && (key != 0x44)) {\n            return 0;\n          }\n          if (pos[2] != 0) {\n            key = g_maze_data->level[0x15] == \'\\0\' ?\n                  g_dungeon_number - pos[2] : g_dungeon_number + pos[2];\n            key -= 1;\n            while (key < 0) {\n              key += g_apport_offset[(short)g_picture_set];\n            }\n            key = key % g_apport_offset[(short)g_picture_set];\n            if (((byte *)g_maze_data)[key + 0x408] == 0xff) {\n              return 0;\n            }\n            key += 1;\n            if (key != g_dungeon_number) {\n              load_levs(key);\n            }\n            g_dungeon_number = key;\n          }\n          else if (g_maze_data->level[0x11] != \'\\0\') {\n            return 0;\n          }\n          g_party_row = (short)(g_party_row + pos[0] + 0x16) % 0x16;\n          g_party_col = (short)(g_party_col + pos[1] + 0x16) % 0x16;\n          g_fEnter_level = true;\n          g_fApport_square = false;\n          return 0;\n        }\n        if (((key != INPUT_MENU_3) || (g_click_x <= 0x117)) && (key != INPUT_KEY_RIGHT)) break;\n        if (0x15 < ++pos[at]) {\n          pos[at] = 0x15;\n        }\n      }\n      if (((key == INPUT_MENU_5) && (0x117 < g_click_x)) || (key == INPUT_KEY_LEFT)) {\n        if (--pos[at] < -0x15) {\n          pos[at] = -0x15;\n        }\n        goto LAB_00018e3a;\n      }\n      if ((key == INPUT_MENU_3) || (key == INPUT_N)) {\n        at = 0;\n        goto LAB_00018db4;\n      }\n      if ((key == INPUT_MENU_4) || (key == 0x45)) {\n        at = 1;\n        goto LAB_00018db4;\n      }\n      if ((key == INPUT_MENU_5) || (key == 0x55)) {\n        at = 2;\n        goto LAB_00018db4;\n      }\n      if (key == INPUT_KEY_DOWN) {\n        if (2 < ++at) {\n          at = 0;\n        }\n        goto LAB_00018db4;\n      }\n    } while (key != INPUT_KEY_UP);\n    if (--at < 0) {\n      at = 2;\n    }\n  } while( true );\n}'),

    # bard_play_tune_travel: two byte locals only -- tune at -2 and one
    # byte n at -4 that is first the found instrument, then the loop
    # counter of the tune-2 and tune-3 effects. The item check calls in
    # the condition, songs_left drops by subq-to-memory, both failure
    # messages are written in full (MWC folds the second push into the
    # first print's jsr), and the tune is assigned inside the start_tune
    # argument list. Every effect is a compound assignment so the adds
    # land on memory directly.
    ('{\n  char *pcMsg;\n  byte tune;\n  short item;\n  ushort instrument;\n  byte group;\n  \n  print_cast_list_entry(g_spell_caster_slot);\n  item = find_equipped_item_of_power(g_spell_caster_slot,5);\n  if (item == 0) {\n    if (g_characters[g_party_slot_to_char[g_spell_caster_slot]].\n        wSongs_left == 0) {\n      pcMsg = " lost his voice!\\n\\n";\n      goto LAB_00014b80;\n    }\n    g_characters[g_party_slot_to_char[g_spell_caster_slot]].\n    wSongs_left = g_characters\n                  [g_party_slot_to_char[g_spell_caster_slot]].\n                  wSongs_left - 1;\n  }\n  instrument = find_instrument(g_spell_caster_slot);\n  if ((char)instrument != \'\\0\') {\n    print_string(" plays a tune...\\n\\n");\n    tune = g_party_spell[g_spell_caster_slot];\n    start_tune((ushort)tune,instrument & 0xff);\n    if (tune == 0) {\n      g_eff_song_spell += g_level_song_spell[g_dungeon_level];\n    }\n    else if (tune == 1) {\n      g_eff_song_misc += g_level_song_spell[g_dungeon_level];\n    }\n    else if (tune == 2) {\n      for (group = 0; group < 4; group++) {\n        g_group_song_effect[(short)group] =\n             g_level_song_spell[g_dungeon_level] +\n             g_group_song_effect[(short)group];\n      }\n    }\n    else if (tune == 3) {\n      for (group = 0; group < 7; group++) {\n        if (((g_characters[g_party_slot_to_char[(short)group]].status &\n             (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0) &&\n           (g_characters[g_party_slot_to_char[(short)group]].nHp <\n            g_characters[g_party_slot_to_char[(short)group]].nHp_max)) {\n          g_characters[g_party_slot_to_char[(short)group]].nHp =\n               g_characters[g_party_slot_to_char[(short)group]].nHp + 1;\n        }\n      }\n    }\n    else if (tune == 4) {\n      g_eff_party_ac += g_level_song_spell[g_dungeon_level];\n    }\n    else if (tune == 5) {\n      g_eff_hit_bonus += \'\\x02\';\n    }\n    redraw_status_area();\n    return TRUE;\n  }\n  pcMsg = " has no instrument to play.";\nLAB_00014b80:\n  print_string(pcMsg);\n  return FALSE;\n}',
     '{\n  byte tune;\n  byte n;\n  \n  print_cast_list_entry(g_spell_caster_slot);\n  if ((find_equipped_item_of_power(g_spell_caster_slot,5)) == 0) {\n    if (g_characters[g_party_slot_to_char[g_spell_caster_slot]].wSongs_left == 0) {\n      print_string(" lost his voice!\\n\\n");\n      return FALSE;\n    }\n    g_characters[g_party_slot_to_char[g_spell_caster_slot]].wSongs_left -= 1;\n  }\n  if ((n = find_instrument(g_spell_caster_slot)) == 0) {\n    print_string(" has no instrument to play.");\n    return FALSE;\n  }\n  print_string(" plays a tune...\\n\\n");\n  start_tune(tune = g_party_spell[g_spell_caster_slot],n);\n  if (tune == 0) {\n    g_eff_song_spell += g_level_song_spell[g_dungeon_level];\n  }\n  else if (tune == 1) {\n    g_eff_song_misc += g_level_song_spell[g_dungeon_level];\n  }\n  else if (tune == 2) {\n    for (n = 0; n < 4; n++) {\n      g_group_song_effect[n] += g_level_song_spell[g_dungeon_level];\n    }\n  }\n  else if (tune == 3) {\n    for (n = 0; n < 7; n++) {\n      if (((g_characters[g_party_slot_to_char[n]].status &\n           (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0) &&\n         (g_characters[g_party_slot_to_char[n]].nHp <\n          g_characters[g_party_slot_to_char[n]].nHp_max)) {\n        g_characters[g_party_slot_to_char[n]].nHp += 1;\n      }\n    }\n  }\n  else if (tune == 4) {\n    g_eff_party_ac += g_level_song_spell[g_dungeon_level];\n  }\n  else if (tune == 5) {\n    g_eff_hit_bonus += 2;\n  }\n  redraw_status_area();\n  return TRUE;\n}'),

    # draw_view_quad2: the original walks the tables with two register pointer
    # cursors (a5 writes pxy, a4 reads the rects), fusing each copy to
    # one move.w (a4)+,(a5)+; x_off rides d5 and is added in place.
    ('{\n  long sl;\n  long shp;\n  short pxy [8];\n  \n  shp = (long)(short)(shape + -1);\n  sl = (long)slot;\n  pxy[0] = g_city_thru_src[sl][shp].nX1;\n  pxy[1] = g_city_thru_src[sl][shp].nY1;\n  pxy[2] = g_city_thru_src[sl][shp].nX2;\n  pxy[3] = g_city_thru_src[sl][shp].nY2;\n  sl = (long)slot;\n  pxy[4] = g_city_thru_dst[sl].nX1 + x_off;\n  pxy[5] = g_city_thru_dst[sl].nY1;\n  pxy[6] = g_city_thru_dst[sl].nX2 + x_off;\n  pxy[7] = g_city_thru_dst[sl].nY2;\n  vro_cpyfm(g_nVdi_handle,S_ONLY,pxy,g_city_thru_mfdb + slot,&g_view_mfdb);\n}',
     '{\n  short *p;\n  short *q;\n  short pxy [8];\n  \n  p = pxy;\n  shape -= 1;\n  q = &g_city_thru_src[slot][shape].nX1;\n  *p++ = *q++;\n  *p++ = *q++;\n  *p++ = *q++;\n  *p++ = *q;\n  q = &g_city_thru_dst[slot].nX1;\n  *p++ = *q++ + x_off;\n  *p++ = *q++;\n  *p++ = *q++ + x_off;\n  *p = *q;\n  vro_cpyfm(g_nVdi_handle,S_ONLY,pxy,g_city_thru_mfdb + slot,&g_view_mfdb);\n}'),
    # draw_view_quad: the original walks the tables with two register pointer
    # cursors (a5 writes pxy, a4 reads the rects), fusing each copy to
    # one move.w (a4)+,(a5)+; x_off rides d5 and is added in place.
    ('{\n  long sl;\n  long shp;\n  short pxy [8];\n  \n  shp = (long)(short)(shape + -1);\n  sl = (long)slot;\n  pxy[0] = g_city_tile_src[sl][shp].nX1;\n  pxy[1] = g_city_tile_src[sl][shp].nY1;\n  pxy[2] = g_city_tile_src[sl][shp].nX2;\n  pxy[3] = g_city_tile_src[sl][shp].nY2;\n  sl = (long)slot;\n  pxy[4] = g_city_tile_dst[sl].nX1 + x_off;\n  pxy[5] = g_city_tile_dst[sl].nY1;\n  pxy[6] = g_city_tile_dst[sl].nX2 + x_off;\n  pxy[7] = g_city_tile_dst[sl].nY2;\n  vro_cpyfm(g_nVdi_handle,S_ONLY,pxy,g_city_tile_mfdb + slot,&g_view_mfdb);\n}',
     '{\n  short *p;\n  short *q;\n  short pxy [8];\n  \n  p = pxy;\n  shape -= 1;\n  q = &g_city_tile_src[slot][shape].nX1;\n  *p++ = *q++;\n  *p++ = *q++;\n  *p++ = *q++;\n  *p++ = *q;\n  q = &g_city_tile_dst[slot].nX1;\n  *p++ = *q++ + x_off;\n  *p++ = *q++;\n  *p++ = *q++ + x_off;\n  *p = *q;\n  vro_cpyfm(g_nVdi_handle,S_ONLY,pxy,g_city_tile_mfdb + slot,&g_view_mfdb);\n}'),
    # draw_view_edge: the original walks the tables with two register pointer
    # cursors (a5 writes pxy, a4 reads the rects), fusing each copy to
    # one move.w (a4)+,(a5)+; x_off rides d5 and is added in place.
    ('{\n  long sl;\n  long shp;\n  short pxy [8];\n  \n  shp = (long)(short)(shape + -1);\n  sl = (long)slot;\n  pxy[0] = g_city_ahead_src[sl][shp].nX1;\n  pxy[1] = g_city_ahead_src[sl][shp].nY1;\n  pxy[2] = g_city_ahead_src[sl][shp].nX2;\n  pxy[3] = g_city_ahead_src[sl][shp].nY2;\n  sl = (long)slot;\n  pxy[4] = g_city_ahead_dst[sl].nX1;\n  pxy[5] = g_city_ahead_dst[sl].nY1;\n  pxy[6] = g_city_ahead_dst[sl].nX2;\n  pxy[7] = g_city_ahead_dst[sl].nY2;\n  vro_cpyfm(g_nVdi_handle,S_ONLY,pxy,g_city_ahead_mfdb + slot,&g_view_mfdb);\n}',
     '{\n  short *p;\n  short *q;\n  short pxy [8];\n  \n  p = pxy;\n  shape -= 1;\n  q = &g_city_ahead_src[slot][shape].nX1;\n  *p++ = *q++;\n  *p++ = *q++;\n  *p++ = *q++;\n  *p++ = *q;\n  q = &g_city_ahead_dst[slot].nX1;\n  *p++ = *q++;\n  *p++ = *q++;\n  *p++ = *q++;\n  *p = *q;\n  vro_cpyfm(g_nVdi_handle,S_ONLY,pxy,g_city_ahead_mfdb + slot,&g_view_mfdb);\n}'),

    # spell_spellbind: pcMsg, hit, hp and who all go -- both refusals
    # print in place and merge, the count drops with subq, the hp
    # scan reads 100-byte rows through the 2D cast, and both exits
    # chain nHp = nHp_max = hp and return the redraw's residue.
    ('{\n  char *pcMsg;\n  byte hp;\n  ushort group;\n  long hit;\n  ushort who;\n  short at;\n  \n  hit = resolve_hit_check();\n  if ((short)hit == 0) {\n    group = g_current_actor & 0x7f;\n    if ((g_monster_group_count[(short)group] != 0) && (g_group_summoned[(short)group] == 0)) {\n      g_monster_group_count[(short)group] = g_monster_group_count[(short)group] - 1;\n      roll_attributes_for_race(g_monster_group_type[(short)group]);\n      at = 0;\n      while( true ) {\n        if (99 < at) {\n          who = g_party_slot_to_char[0];\n          hp = g_monster_hp[(long)at + (short)group * 100];\n          g_characters[g_party_slot_to_char[0]].nHp_max = (ushort)hp;\n          g_characters[(short)who].nHp = (ushort)hp;\n          return redraw_status_area2();\n        }\n        if (g_monster_hp[(long)at + (short)group * 100] != 0) break;\n        at++;\n      }\n      who = g_party_slot_to_char[0];\n      hp = g_monster_hp[(long)at + (short)group * 100];\n      g_characters[g_party_slot_to_char[0]].nHp_max = (ushort)hp;\n      g_characters[(short)who].nHp = (ushort)hp;\n      redraw_status_area2();\n      return 0;\n    }\n    pcMsg = " but it had no effect!\\n\\n";\n  }\n  else {\n    pcMsg = " but it had no effect!\\n\\n";\n  }\n  print_string(pcMsg);\n  restore_scroll_speed();\n  return 0;\n}',
     '{\n  ushort group;\n  short at;\n  \n  if ((resolve_hit_check()) != 0) {\n    print_string(" but it had no effect!\\n\\n");\n    restore_scroll_speed();\n    return 0;\n  }\n  group = g_current_actor & 0x7f;\n  if ((g_monster_group_count[(short)group] == 0) || (g_group_summoned[(short)group] != 0)) {\n    print_string(" but it had no effect!\\n\\n");\n    restore_scroll_speed();\n    return 0;\n  }\n  g_monster_group_count[(short)group]--;\n  roll_attributes_for_race(g_monster_group_type[(short)group]);\n  for (at = 0; at < 100; at++) {\n    if (((byte (*)[100])g_monster_hp)[(short)group][at] != 0) {\n      g_characters[g_party_slot_to_char[0]].nHp =\n           g_characters[g_party_slot_to_char[0]].nHp_max =\n           ((byte (*)[100])g_monster_hp)[(short)group][at];\n      redraw_status_area2();\n      return 0;\n    }\n  }\n  g_characters[g_party_slot_to_char[0]].nHp =\n       g_characters[g_party_slot_to_char[0]].nHp_max =\n       ((byte (*)[100])g_monster_hp)[(short)group][at];\n  redraw_status_area2();\n}'),
    # roscoes_energy_emporium: slot folds into key with a compound
    # subtract in the prompt's comma, missing and num are one ulong
    # that multiplies in place, and the two scroll_delay calls merge
    # through d0.
    ('{\n  ushort missing;\n  BT_INPUT key;\n  short slot;\n  uint num;\n  short payer;\n  \n  load_bpics(BPIC_ROSCOES);\n  draw_picture_by_name("Roscoe\\\'s");\nroscoe_prompt_who:\n  do {\n                    /* "Who needeth spell points restored?"  Redrawn after every transaction; the\n                       shop never closes on its own. */\n    clear_requester();\n    print_string(\n                "Welcome, my friends, to Roscoe\\\'s Energy Emporium. Who needeth spell points restored?"\n                );\n    do {\n      g_text_row = 10;\n      print_string("~\\n     (EXIT)   ");\n      set_valid_choices(0xb,0xb);\n      g_fMember_prompt = TRUE;\n      key = wait_for_input();\n      g_fMember_prompt = FALSE;\n      clear_valid_choices();\n      if ((key == 0x45) || ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key)) {\n        return FALSE;\n      }\n    } while (((short)key < 0x31) ||\n            ((0x36 < (short)key ||\n             (slot = key - 0x30,\n             (g_characters[g_party_slot_to_char[slot]].status & ST_EMPTY) != 0))));\n    while( true ) {\n                    /* Works out wSp_max - wSp for the chosen member.  Also where\n                       roscoe_not_enough_gold comes back to, so the same member can be quoted again\n                       with a different payer. */\n      clear_requester();\n      pick_party_member(slot);\n      missing = g_characters[g_party_slot_to_char[slot]].wSp_max -\n              g_characters[g_party_slot_to_char[slot]].wSp;\n      if (missing == 0) break;\n                    /* The price is the missing spell points times 15, and the payer is asked for\n                       separately -- prompt_cancel picks any member, so one character can pay for\n                       another\'s spell points. */\n      print_string(" has some definite spell point problems. It will cost ");\n      num = (uint)missing * 0xf;\n      print_number(num,0);\n      print_string(" in gold. Who will pay?");\n      payer = prompt_cancel();\n      if (payer == 0) goto roscoe_prompt_who;\n      if (num <= g_characters[g_party_slot_to_char[payer]].dwGold) {\n                    /* Takes the gold from the payer and sets the member\'s wSp to wSp_max.  Always a\n                       full refill -- there is no partial purchase, and no discount for buying when\n                       nearly full. */\n        g_characters[g_party_slot_to_char[payer]].dwGold =\n             g_characters[g_party_slot_to_char[payer]].dwGold - num;\n        g_characters[g_party_slot_to_char[slot]].wSp =\n             g_characters[g_party_slot_to_char[slot]].wSp_max;\n        clear_requester();\n        print_string("\\n\\nRoscoe re-energizes him.");\n        redraw_status_area();\n        slot = 4;\n        goto LAB_00024b4c;\n      }\n                    /* The payer cannot afford it: a four-tick pause and back to roscoe_quote, not\n                       to the member prompt, so another payer can be named without choosing the\n                       member again. */\n      g_text_row = 10;\n      clear_requester();\n      print_string("~\\nNot enough gold.   ");\n      scroll_delay(4);\n    }\n                    /* " does not require restoration." -- nothing to sell, a six-tick pause, back\n                       to the prompt. */\n    print_string(" does not require restoration.");\n    slot = 6;\nLAB_00024b4c:\n    scroll_delay(slot);\n  } while( true );\n}',
     '{\n  short key;\n  short payer;\n  uint num;\n  \n  load_bpics(BPIC_ROSCOES);\n  draw_picture_by_name("Roscoe\\\'s");\nroscoe_prompt_who:\n                    /* "Who needeth spell points restored?"  Redrawn after every transaction; the\n                       shop never closes on its own. */\n  clear_requester();\n  print_string(\n              "Welcome, my friends, to Roscoe\\\'s Energy Emporium. Who needeth spell points restored?"\n              );\n  do {\n    g_text_row = 10;\n    print_string("~\\n     (EXIT)   ");\n    set_valid_choices(0xb,0xb);\n    g_fMember_prompt = TRUE;\n    key = wait_for_input();\n    g_fMember_prompt = FALSE;\n    clear_valid_choices();\n    if ((key == 0x45) || ((short)(g_text_row + INPUT_MENU_1) == key)) {\n      return FALSE;\n    }\n  } while ((key < 0x31) ||\n          ((0x36 < key ||\n           (key -= 0x30,\n           (g_characters[g_party_slot_to_char[key]].status & ST_EMPTY) != 0))));\n  while( true ) {\n                    /* Works out wSp_max - wSp for the chosen member.  Also where\n                       roscoe_not_enough_gold comes back to, so the same member can be quoted again\n                       with a different payer. */\n    clear_requester();\n    pick_party_member(key);\n    num = (uint)(ushort)(g_characters[g_party_slot_to_char[key]].wSp_max -\n            g_characters[g_party_slot_to_char[key]].wSp);\n    if (num == 0) {\n                    /* " does not require restoration." -- nothing to sell, a six-tick pause, back\n                       to the prompt. */\n      print_string(" does not require restoration.");\n      scroll_delay(6);\n      goto roscoe_prompt_who;\n    }\n                    /* The price is the missing spell points times 15, and the payer is asked for\n                       separately -- prompt_cancel picks any member, so one character can pay for\n                       another\'s spell points. */\n    print_string(" has some definite spell point problems. It will cost ");\n    num *= 0xf;\n    print_number(num,0);\n    print_string(" in gold. Who will pay?");\n    if ((payer = prompt_cancel()) == 0) goto roscoe_prompt_who;\n    if (g_characters[g_party_slot_to_char[payer]].dwGold < num) {\n                    /* The payer cannot afford it: a four-tick pause and back to roscoe_quote, not\n                       to the member prompt, so another payer can be named without choosing the\n                       member again. */\n      g_text_row = 10;\n      clear_requester();\n      print_string("~\\nNot enough gold.   ");\n      scroll_delay(4);\n    }\n    else {\n                    /* Takes the gold from the payer and sets the member\'s wSp to wSp_max.  Always a\n                       full refill -- there is no partial purchase, and no discount for buying when\n                       nearly full. */\n      g_characters[g_party_slot_to_char[payer]].dwGold -= num;\n      g_characters[g_party_slot_to_char[key]].wSp =\n           g_characters[g_party_slot_to_char[key]].wSp_max;\n      clear_requester();\n      print_string("\\n\\nRoscoe re-energizes him.");\n      redraw_status_area();\n      scroll_delay(4);\n      goto roscoe_prompt_who;\n    }\n  }\n}'),
    # load_member_from_disk: the search is a do-while on at++ < 100
    # with an again label for the retry, both calls test themselves,
    # and the class letters come off one walked pointer instead of
    # two lookups.
    ('{\n  BOOL8 bVar1;\n  long iVar2;\n  short sVar4;\n  long lVar3;\n  BOOL16 BVar5;\n  long local_22;\n  char acStack_1e [18];\n  char *local_c;\n  char *local_8;\n  \n  sVar4 = open_file_with_disk_prompt("nmlst",DISK_CHARACTER);\n  local_22 = 0;\nLAB_0001c570:\n  do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    lVar3 = Fread(sVar4, 0x11, acStack_1e);\n    if (lVar3 < 0) {\n      BVar5 = disk_error_retry();\n      if (BVar5 == FALSE) goto LAB_0001c570;\n    }\n    lVar3 = strcmp(acStack_1e,name);\n    if (((short)lVar3 == 0) ||\n       (iVar2 = local_22 + 1, bVar1 = 99 < local_22, local_22 = iVar2, bVar1)) {\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n      Fclose(sVar4);\n      if (local_22 < 100) {\n        local_8 = g_cast_rows[g_party_slot_to_char[party_slot]].pText;\n        for (local_22 = 0; name[local_22] != \'\\0\'; local_22++) {\n          local_8[local_22] = name[local_22];\n        }\n        for (; local_22 < 0xf; local_22++) {\n          local_8[local_22] = \' \';\n        }\n        sVar4 = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);\n        ((long (*)())g_pfnRead_record)(sVar4,(short)name[0xf],\n                            g_characters + g_party_slot_to_char[party_slot]);\n        local_c = g_class_name_ptrs\n                  [g_characters[g_party_slot_to_char[party_slot]].cls] + 1;\n        local_8[0x22] =\n             *g_class_name_ptrs[g_characters[g_party_slot_to_char[party_slot]].cls];\n        local_8[0x23] = *local_c;\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n        Fclose(sVar4);\n      }\n      else {\n        clear_requester();\n        print_and_wait_continue("Member is not present on disk.");\n      }\n      redraw_screen();\n      return;\n    }\n  } while( true );\n}',
     '{\n  char *pRow;\n  char *pName;\n  char rec [18];\n  long at;\n  short fhandle;\n  \n  fhandle = open_file_with_disk_prompt("nmlst",DISK_CHARACTER);\n  at = 0;\n  do {\nagain:\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    if (Fread(fhandle, 0x11, rec) < 0) {\n      if ((disk_error_retry()) == 0) goto again;\n    }\n    if ((short)(strcmp(rec,name)) == 0) break;\n  } while (at++ < 100);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(fhandle);\n  if (at < 100) {\n    pRow = g_cast_rows[g_party_slot_to_char[party_slot]].pText;\n    for (at = 0; name[at] != \'\\0\'; at++) {\n      pRow[at] = name[at];\n    }\n    for (; at < 0xf; at++) {\n      pRow[at] = \' \';\n    }\n    fhandle = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);\n    ((long (*)())g_pfnRead_record)(fhandle,(short)name[0xf],\n                        g_characters + g_party_slot_to_char[party_slot]);\n    pName = g_class_name_ptrs\n              [g_characters[g_party_slot_to_char[party_slot]].cls];\n    pRow[0x22] = *pName++;\n    pRow[0x23] = *pName;\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n    Fclose(fhandle);\n  }\n  else {\n    clear_requester();\n    print_and_wait_continue("Member is not present on disk.");\n  }\n  redraw_screen();\n}'),
    # resolve_monster_attack: hd, miss and both rands go -- the to-hit
    # threshold accumulates in one word with += all the way down, the
    # armour clamps through merged stores, and the damage adds its
    # bonus straight onto the global.
    ('{\n  byte hd;\n  BOOL8 miss;\n  long rand1;\n  long rand2;\n  short roll;\n  short ac;\n  \n  g_monster_special = MATK_NONE;\n  ac = g_monster_ac_mod[g_attacker_group] +\n            g_characters[g_party_slot_to_char[g_current_actor & 0x7f]].nAc;\n  if (ac < 0xb) {\n    if (ac < -10) {\n      ac = -10;\n    }\n  }\n  else {\n    ac = 10;\n  }\n  hd = g_monster_hd[g_monster_group_type[g_attacker_group]];\n                    /* long Random(void)   [XBIOS $11] */\n  rand1 = Random();\n                    /* long Random(void)   [XBIOS $11] */\n  rand2 = Random();\n  miss = (short)(10 - (g_monster_hit_bonus[g_attacker_group] + 2 +\n                       ((ushort)rand2 & 7) + ((ushort)rand1 & 7) + ((hd & 0x1f) >> 1))) <=\n          ac;\n  if (miss) {\n    roll = roll_dice(4,(g_monster_hd\n                         [g_monster_group_type[g_attacker_group]] &\n                        0x1f) + 1,0);\n    g_damage_total = (uint)g_monster_hit_bonus[g_attacker_group] + (long)roll;\n    g_monster_special =\n         g_monster_hd[g_monster_group_type[g_attacker_group]] >> 5;\n  }\n  return (ushort)miss;\n}',
     '{\n  short ac;\n  short t;\n  \n  g_monster_special = MATK_NONE;\n  ac = g_characters[g_party_slot_to_char[g_current_actor & 0x7f]].nAc;\n  ac += g_monster_ac_mod[g_attacker_group];\n  if (10 < ac) {\n    ac = 10;\n  }\n  else if (ac < -10) {\n    ac = -10;\n  }\n  t = (g_monster_hd[g_monster_group_type[g_attacker_group]] & 0x1f) >> 1;\n                    /* long Random(void)   [XBIOS $11] */\n  t += Random() & 7;\n                    /* long Random(void)   [XBIOS $11] */\n  t += Random() & 7;\n  t += g_monster_hit_bonus[g_attacker_group] + 2;\n  t = 10 - t;\n  if (ac < t) {\n    return 0;\n  }\n  g_damage_total = roll_dice(4,(g_monster_hd\n                       [g_monster_group_type[g_attacker_group]] &\n                      0x1f) + 1,0);\n  g_damage_total += g_monster_hit_bonus[g_attacker_group];\n  g_monster_special =\n       g_monster_hd[g_monster_group_type[g_attacker_group]] >> 5;\n  return 1;\n}'),
    # open_file_with_disk_prompt: i goes away -- the path builds with
    # post-increment stores, the drive letter chains through the
    # path's own assignment, and every Fopen tests its own store.
    ('{\n  /* acStackY_801e: not a local, a stack address the decompiler\n     could not place.  See gen_c.py. */\n  long i;\n  char drive [2];                 /* the letter, for the prompt */\n  char path [18];                 /* "B:" and the file name */\n  short drive2;\n  short fhandle;\n  BOOL16 fPrompted;\n  short at;\n  \n  fPrompted = FALSE;\n  if (flags == DISK_CHARACTER) {\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n    Rwabs(0, (void *)0x0, 2, 0, 0);\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n    fhandle = (short)Fopen(filename, 2);\n    if (fhandle < 0) {\n      path[0] = \'A\';\n      at = 2;\n      path[1] = \':\';\n      while (*filename != \'\\0\') {\n        i = (long)at;\n        at++;\n        path[i] = *filename;\n        filename++;\n      }\n      path[at] = \'\\0\';\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n      Rwabs(0, (void *)0x0, 2, 0, 0);\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n      fhandle = (short)Fopen(path, 2);\n      if (fhandle < 0) {\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n        Rwabs(0, (void *)0x0, 2, 0, 0);\n        while( true ) {\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n          fhandle = (short)Fopen(path, 2);\n          if (-1 < fhandle) break;\n          clear_requester();\n          print_and_wait_continue("\\nPlease put Character Disk in drive \\\'A\\\'.");\n          fPrompted = TRUE;\n        }\n      }\n    }\n  }\n  else {\n    at = 0;\n    drive[0] = \'A\';\n    drive[1] = 0;\n    drive2 = 0;\n    if ((g_nMax_drive != 0) && (flags == DISK_PICTURE)) {\n      path[0] = \'B\';\n      drive[0] = \'B\';\n      at = 2;\n      path[1] = \':\';\n      drive2 = 2;\n    }\n    while (*filename != \'\\0\') {\n      i = (long)at;\n      at++;\n      path[i] = *filename;\n      filename++;\n    }\n    path[at] = \'\\0\';\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n    Rwabs(0, (void *)0x0, 2, 0, drive2 / 2);\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n    fhandle = (short)Fopen(path, 2);\n    if (fhandle < 0) {\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n      Rwabs(0, (void *)0x0, 2, 0, drive2 / 2);\n      while( true ) {\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n        fhandle = (short)Fopen(path, 2);\n        if (-1 < fhandle) break;\n        clear_requester();\n        print_string("\\nPlease put Bard\\\'s Tale ");\n        print_string(g_apszDisk_names[flags]);\n        print_string(" Disk in drive \\\'");\n        print_string(drive);\n        print_and_wait_continue("\\\'.");\n        fPrompted = TRUE;\n      }\n    }\n  }\n  restore_mouse_form();\n  if (fPrompted != FALSE) {\n    clear_requester();\n  }\n  return fhandle;\n}',
     '{\n  /* acStackY_801e: not a local, a stack address the decompiler\n     could not place.  See gen_c.py. */\n  short at;\n  BOOL16 fPrompted;\n  short fhandle;\n  short drive2;\n  char path [18];\n  char drive [2];\n  \n  fPrompted = FALSE;\n  if (flags == DISK_CHARACTER) {\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n    Rwabs(0, (void *)0x0, 2, 0, 0);\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n    if ((fhandle = (short)Fopen(filename, 2)) < 0) {\n      at = 0;\n      path[at++] = \'A\';\n      path[at++] = \':\';\n      while (*filename != \'\\0\') {\n        path[at++] = *filename++;\n      }\n      path[at] = \'\\0\';\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n      Rwabs(0, (void *)0x0, 2, 0, 0);\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n      if ((fhandle = (short)Fopen(path, 2)) < 0) {\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n        Rwabs(0, (void *)0x0, 2, 0, 0);\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n        while ((fhandle = (short)Fopen(path, 2)) < 0) {\n          clear_requester();\n          print_and_wait_continue("\\nPlease put Character Disk in drive \\\'A\\\'.");\n          fPrompted = TRUE;\n        }\n      }\n    }\n  }\n  else {\n    at = 0;\n    drive[0] = \'A\';\n    drive[1] = 0;\n    drive2 = 0;\n    if ((g_nMax_drive != 0) && (flags == DISK_PICTURE)) {\n      drive[0] = path[at++] = \'B\';\n      path[at++] = \':\';\n      drive2 = 2;\n    }\n    while (*filename != \'\\0\') {\n      path[at++] = *filename++;\n    }\n    path[at] = \'\\0\';\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n    Rwabs(0, (void *)0x0, 2, 0, drive2 / 2);\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n    if ((fhandle = (short)Fopen(path, 2)) < 0) {\n                    /* long Rwabs(short rwflag, void *buf, short count, short recno, short dev)\n                       [BIOS $04] */\n      Rwabs(0, (void *)0x0, 2, 0, drive2 / 2);\n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n      while ((fhandle = (short)Fopen(path, 2)) < 0) {\n        clear_requester();\n        print_string("\\nPlease put Bard\\\'s Tale ");\n        print_string(g_apszDisk_names[flags]);\n        print_string(" Disk in drive \\\'");\n        print_string(drive);\n        print_and_wait_continue("\\\'.");\n        fPrompted = TRUE;\n      }\n    }\n  }\n  restore_mouse_form();\n  if (fPrompted != FALSE) {\n    clear_requester();\n  }\n  return fhandle;\n}'),
    # view_character: pcMsg, uVar3 and local_a all go -- the item
    # word re-reads from the slot everywhere, key holds the trade
    # partner and the slot number in turn, the pool arm runs inline
    # with a goto back to the sheet, the equip line prints by
    # ternary, and the party-key adjust parks after the switch.
    ('{\n  char *pcMsg;\n  BT_INPUT BVar2;\n  ushort uVar3;\n  short i;\n  short local_a;\n  uint uVar1;\n  \n  show_class_picture(g_characters[g_party_slot_to_char[(ushort)party_slot]].cls);\n  draw_picture_by_name\n            (g_class_name_ptrs\n             [g_characters[g_party_slot_to_char[(ushort)party_slot]].cls]);\nLAB_00010460:\n  do {\n    clear_requester();\n    print_cast_list_entry(party_slot);\n    print_string("\\nRace:  ");\n    print_race_name(g_characters[g_party_slot_to_char[(ushort)party_slot]].race);\n    print_string("\\nClass: ");\n    print_class_name(g_characters[g_party_slot_to_char[(ushort)party_slot]].cls);\n    print_char(10);\n    print_char_attributes(g_characters + g_party_slot_to_char[(ushort)party_slot]);\n    print_string("\\nLvl:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].wLevel,\n                 2);\n    print_string(" SpPt:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].wSp_max\n                 ,3);\n    print_string("\\nExper:");\n    print_number(g_characters[g_party_slot_to_char[(ushort)party_slot]].dwExperience,\n                 9);\n    print_string("\\nGold:");\n    print_number(g_characters[g_party_slot_to_char[(ushort)party_slot]].dwGold,10);\n    print_string("\\n   (POOL GOLD)");\n    print_string("\\n   (TRADE GOLD)");\n    print_string("~\\n   (CONTINUE)");\n    while( true ) {\n      set_valid_choices(9,0xb);\n      BVar2 = wait_for_input();\n      clear_valid_choices();\n      if ((BVar2 == INPUT_MENU_10) || (BVar2 == INPUT_P)) break;\n      if ((BVar2 == INPUT_MENU_11) || (BVar2 == INPUT_T)) {\n        clear_requester();\n        print_string("Trade gold to who?");\n        uVar3 = prompt_cancel();\n        if (uVar3 != 0) {\n          clear_requester();\n          print_string("How much will you give to him?\\n");\n          uVar1 = input_number();\n          if (uVar1 != 0) {\n            if (g_characters[g_party_slot_to_char[(ushort)party_slot]].dwGold < uVar1\n               ) {\n              print_string("\\nYou don\\\'t have that much gold.");\n            }\n            else {\n              g_characters[g_party_slot_to_char[(ushort)party_slot]].dwGold =\n                   g_characters[g_party_slot_to_char[(ushort)party_slot]].dwGold -\n                   uVar1;\n              add_gold(uVar3,uVar1);\n            }\n          }\n        }\n        goto LAB_00010460;\n      }\n      if ((BVar2 == INPUT_MENU_12) || (BVar2 == 0x43)) goto LAB_00010748;\n    }\n    pool_gold(party_slot);\n    g_text_row = 7;\n  } while( true );\nLAB_00010748:\n  do {\n    clear_requester();\n    print_cast_list_entry(party_slot);\n    for (i = 0; i < 8; i++) {\n      print_item_slot_line(i,party_slot);\n    }\n    print_string("\\nConj:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].\n                       pSpell_level[1],2);\n    print_string(" Sorc:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].\n                       pSpell_level[0],2);\n    print_string("\\nMagi:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].\n                       pSpell_level[2],2);\n    print_string(" Wizd:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].\n                       pSpell_level[3],2);\n    print_string("~\\n     (DONE)   ");\n    set_valid_choices(1,8);\n    set_valid_choices(0xb,0xb);\n    BVar2 = wait_for_input();\n    clear_valid_choices();\n    if (((short)BVar2 < 0x10f) || (0x116 < (short)BVar2)) {\n      if (((short)BVar2 < 0x31) || (0x38 < (short)BVar2)) {\n        return;\n      }\n      local_a = BVar2 - INPUT_PARTY_1;\n    }\n    else {\n      local_a = BVar2 - INPUT_MENU_2;\n    }\n    uVar3 = g_characters[g_party_slot_to_char[(ushort)party_slot]].pItems[local_a];\n  } while (uVar3 == 0);\n  clear_requester();\n  print_cast_list_entry(party_slot);\n  print_string(" do you wish to:");\n  g_text_row = 3;\n  print_string("\\nTrade the item");\n  print_string("\\nDrop the item");\n  if ((g_class_item_mask[g_characters[g_party_slot_to_char[(ushort)party_slot]].cls]\n      & g_item_class_mask[(short)(uVar3 & 0xff)]) != 0) {\n    if ((uVar3 & 0x8000) == 0) {\n      pcMsg = "\\nEquip the item";\n    }\n    else {\n      pcMsg = "\\nUnequip the item";\n    }\n    print_string(pcMsg);\n  }\n  g_text_row = 10;\n  print_string("~\\n    (CANCEL)");\n  set_valid_choices(4,6);\n  set_valid_choices(0xb,0xb);\n  do {\n                    /* default -- the table\'s last entry, reached by exhausting the search,\n                       view_item_menu_top\n                       The top of the item menu\'s input loop, and the table\'s default: every command\n                       returns here, and so does any key not in the table. */\n    BVar2 = wait_for_input();\n    switch (BVar2) {\n  case INPUT_T:\n  case INPUT_MENU_5:\n      give_item_to(local_a,party_slot);\n      goto view_item_cancel;\n  case \'D\':\n  case INPUT_MENU_6:\n      unequip_item(local_a,party_slot);\n      g_characters[g_party_slot_to_char[(ushort)party_slot]].pItems[local_a] = 0;\n      compact_inventory(party_slot);\n      redraw_status_area();\n      goto view_item_cancel;\n  case INPUT_MENU_7:\n      if ((g_class_item_mask\n           [g_characters[g_party_slot_to_char[(ushort)party_slot]].cls] &\n          g_item_class_mask[(short)(uVar3 & 0xff)]) == 0) goto view_item_cancel;\n      if ((uVar3 & 0x8000) == 0) goto view_item_equip;\n  case \'U\':\n      unequip_item(local_a,party_slot);\n      goto view_item_cancel;\n  case \'E\':\nview_item_equip:\n      equip_item(local_a,party_slot);\n  case \'C\':\n  case INPUT_MENU_12:\n      goto view_item_cancel;\n    }\n  } while( true );\nview_item_cancel:\n  clear_valid_choices();\n  goto LAB_00010748;\n}',
     '{\n  uint amount;\n  BT_INPUT key;\n  short i;\n  \n  show_class_picture(g_characters[g_party_slot_to_char[(ushort)party_slot]].cls);\n  draw_picture_by_name\n            (g_class_name_ptrs\n             [g_characters[g_party_slot_to_char[(ushort)party_slot]].cls]);\nLAB_00010460:\n  clear_requester();\n  print_cast_list_entry(party_slot);\n  print_string("\\nRace:  ");\n  print_race_name(g_characters[g_party_slot_to_char[(ushort)party_slot]].race);\n  print_string("\\nClass: ");\n  print_class_name(g_characters[g_party_slot_to_char[(ushort)party_slot]].cls);\n  print_char(10);\n  print_char_attributes(g_characters + g_party_slot_to_char[(ushort)party_slot]);\n  print_string("\\nLvl:");\n  print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].wLevel,\n               2);\n  print_string(" SpPt:");\n  print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].wSp_max\n               ,3);\n  print_string("\\nExper:");\n  print_number(g_characters[g_party_slot_to_char[(ushort)party_slot]].dwExperience,\n               9);\n  print_string("\\nGold:");\n  print_number(g_characters[g_party_slot_to_char[(ushort)party_slot]].dwGold,10);\n  print_string("\\n   (POOL GOLD)");\n  print_string("\\n   (TRADE GOLD)");\n  print_string("~\\n   (CONTINUE)");\n  while( true ) {\n    set_valid_choices(9,0xb);\n    key = wait_for_input();\n    clear_valid_choices();\n    if ((key == INPUT_MENU_10) || (key == INPUT_P)) {\n      pool_gold(party_slot);\n      g_text_row = 7;\n      goto LAB_00010460;\n    }\n    if ((key == INPUT_MENU_11) || (key == INPUT_T)) {\n      clear_requester();\n      print_string("Trade gold to who?");\n      if ((key = prompt_cancel()) != 0) {\n        clear_requester();\n        print_string("How much will you give to him?\\n");\n        if ((amount = input_number()) != 0) {\n          if (g_characters[g_party_slot_to_char[(ushort)party_slot]].dwGold < amount\n             ) {\n            print_string("\\nYou don\\\'t have that much gold.");\n          }\n          else {\n            g_characters[g_party_slot_to_char[(ushort)party_slot]].dwGold -= amount;\n            add_gold(key,amount);\n          }\n        }\n      }\n      goto LAB_00010460;\n    }\n    if ((key == INPUT_MENU_12) || (key == 0x43)) break;\n  }\nLAB_00010748:\n  do {\n    clear_requester();\n    print_cast_list_entry(party_slot);\n    for (i = 0; i < 8; i++) {\n      print_item_slot_line(i,party_slot);\n    }\n    print_string("\\nConj:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].\n                       pSpell_level[1],2);\n    print_string(" Sorc:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].\n                       pSpell_level[0],2);\n    print_string("\\nMagi:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].\n                       pSpell_level[2],2);\n    print_string(" Wizd:");\n    print_number((uint)g_characters[g_party_slot_to_char[(ushort)party_slot]].\n                       pSpell_level[3],2);\n    print_string("~\\n     (DONE)   ");\n    set_valid_choices(1,8);\n    set_valid_choices(0xb,0xb);\n    key = wait_for_input();\n    clear_valid_choices();\n    if (((short)key < 0x10f) || (0x116 < (short)key)) goto party;\n    key -= INPUT_MENU_2;\nread: ;\n  } while ((i = g_characters[g_party_slot_to_char[(ushort)party_slot]].pItems[(short)key]) == 0);\n  clear_requester();\n  print_cast_list_entry(party_slot);\n  print_string(" do you wish to:");\n  g_text_row = 3;\n  print_string("\\nTrade the item");\n  print_string("\\nDrop the item");\n  if ((g_class_item_mask[g_characters[g_party_slot_to_char[(ushort)party_slot]].cls]\n      & g_item_class_mask[(short)(i & 0xff)]) != 0) {\n    print_string((i & 0x8000) != 0 ?\n                 "\\nUnequip the item" : "\\nEquip the item");\n  }\n  g_text_row = 10;\n  print_string("~\\n    (CANCEL)");\n  set_valid_choices(4,6);\n  set_valid_choices(0xb,0xb);\n  do {\n                    /* default -- the table\'s last entry, reached by exhausting the search,\n                       view_item_menu_top\n                       The top of the item menu\'s input loop, and the table\'s default: every command\n                       returns here, and so does any key not in the table. */\n    switch (wait_for_input()) {\n  case INPUT_T:\n  case INPUT_MENU_5:\n      give_item_to(key,party_slot);\n      goto view_item_cancel;\n  case \'D\':\n  case INPUT_MENU_6:\n      unequip_item(key,party_slot);\n      g_characters[g_party_slot_to_char[(ushort)party_slot]].pItems[(short)key] = 0;\n      compact_inventory(party_slot);\n      redraw_status_area();\n      goto view_item_cancel;\n  case INPUT_MENU_7:\n      if ((g_class_item_mask\n           [g_characters[g_party_slot_to_char[(ushort)party_slot]].cls] &\n          g_item_class_mask[(short)(i & 0xff)]) == 0) goto view_item_cancel;\n      if ((i & 0x8000) == 0) goto view_item_equip;\n  case \'U\':\n      unequip_item(key,party_slot);\n      goto view_item_cancel;\n  case \'E\':\nview_item_equip:\n      equip_item(key,party_slot);\n  case \'C\':\n  case INPUT_MENU_12:\n      goto view_item_cancel;\n    }\n  } while( true );\nview_item_cancel:\n  clear_valid_choices();\n  goto LAB_00010748;\nparty:\n  if (((short)key < 0x31) || (0x38 < (short)key)) {\n    return;\n  }\n  key -= INPUT_PARTY_1;\n  goto read;\n}'),
    # monsters_attack_party: pMsg, pTarget and fSingle all go -- the
    # messages print where they happen and MWC folds every tail into
    # shared calls, the caster tests read as an else-if and a negated
    # or, the damage message row folds through a 2D pointer cast,
    # and the group loop re-enters through an attack label.
    ('{\n  BT_CHARACTER *pTarget;\n  char *pMsg;\n  BOOL8 fSingle;\n  byte nAnnounced;\n  byte nStopAt;\n  \n  nAnnounced = 0;\n  nStopAt = 0;\n  if (0x7f < g_caster_slot) {\n    /* a monster is casting, so the countdown runs on to 0xff and slot 0 is hit */\n    g_eff_all_foes = 0;\n    nStopAt = 0xff;\n  }\n  if ((g_caster_slot < 0x80) && ((g_caster_slot != 0 || (0x7f < g_current_actor)))) {\n    goto announce_group;\n  }\n  g_targets_left = 6;\n  pMsg = " at the party...\\n\\n";\n  do {\n    print_string(pMsg);\n    do {\n      g_damage_total = 0;\n      g_monster_special = MATK_NONE;\n      do {\n        g_damage_total = roll_dice(4,g_spell_param[(short)g_spell_index],0);\n      } while (g_damage_total == g_damage_seen);\n      g_damage_seen = g_damage_total;\n      if ((g_caster_slot < 0x80) && ((g_caster_slot != 0 || (0x7f < g_current_actor)))) {\n        print_string("One");\n      }\n      else {\n        /* the target is a party member; skip the ones that cannot be hurt */\n        pTarget = &g_characters[g_party_slot_to_char[g_targets_left]];\n        if ((pTarget->status & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto next_target;\n        pick_party_member(g_targets_left);\n        g_current_actor = g_targets_left;\n      }\n      print_string(" ");\n      if (resolve_hit_check() != 0) {\n        if (g_close_call == 0) {\n          pMsg = "repelled the spell!\\n\\n";\n          goto report;\n        }\n        g_damage_total = (long)g_damage_total >> 1;   /* a close call halves it */\n      }\n      print_string(g_damage_msg_ptrs[(g_spell_flags[(short)g_spell_index] >> 5) + 0xe]);\n      g_fPlural = (char)g_damage_total - 1;\n      print_number(g_damage_total,0);\n      print_string(" point^^s^ of damage");\n      if (apply_status_effect(g_current_actor) == 0) {\n        pMsg = ".\\n\\n";\n      }\n      else {\n        if (g_spell_blocked != false) {\n          return 0xff;\n        }\n        print_string(" killing ");\n        if ((g_current_actor != 0) && (g_current_actor < 0x80)) {\n          pMsg = "him!\\n\\n";\n        }\n        else if (g_pic_impersonal\n                 [(short)g_portrait_by_type[g_monster_group_type[g_current_actor & 0x7f]]] == 0) {\n          pMsg = "him!\\n\\n";\n        }\n        else {\n          pMsg = "it!\\n\\n";\n        }\n      }\nreport:\n      print_string(pMsg);\n      restore_scroll_speed();\nnext_target:\n      g_targets_left--;\n    } while (g_targets_left != nStopAt);\nnext_group:\n    do {\n      if (g_eff_all_foes == 0) {\n        refresh_after_message();\n        return 0;\n      }\n      g_current_actor++;\n      if (g_current_actor == 0x84) {\n        if (nAnnounced == 0) {\n          redraw_status_area2();\n        }\n        g_eff_all_foes = 0;\n        refresh_after_message();\n        return 0;\n      }\n    } while (g_monster_group_count[g_current_actor & 0x7f] == 0);\n    if (nAnnounced != 0) {\n      print_string("and");\n    }\nannounce_group:\n    g_targets_left = g_monster_group_count[g_current_actor & 0x7f];\n    if (g_targets_left == 0) {\n      if (g_eff_all_foes == 0) {\n        redraw_status_area2();\n        return 0;\n      }\n      goto next_group;\n    }\n    nAnnounced++;\n    print_string(" at ");\n    fSingle = g_targets_left < 2;\n    if (fSingle) {\n      print_string("a ");\n    }\n    else {\n      print_string("some ");\n    }\n    g_fPlural = !fSingle;\n    print_string(g_monster_name_ptrs[(ushort)(g_monster_group_type[g_current_actor & 0x7f] - 1)]);\n    pMsg = "...\\n\\n";\n  } while( true );\n}',
     '{\n  byte nStopAt;\n  byte nAnnounced;\n  \n  nAnnounced = 0;\n  nStopAt = 0;\n  if (0x7f < g_caster_slot) {\n    /* a monster is casting, so the countdown runs on to 0xff and slot 0 is hit */\n    g_eff_all_foes = 0;\n    nStopAt = 0xff;\n  }\n  if ((g_caster_slot <= 0x7f) && ((g_caster_slot != 0) || (0x80 <= g_current_actor))) {\n    goto announce_group;\n  }\n  g_targets_left = 6;\n  print_string(" at the party...\\n\\n");\nattack:\n  do {\n    g_damage_total = 0;\n    g_monster_special = MATK_NONE;\n    do {\n      g_damage_total = roll_dice(4,g_spell_param[(short)g_spell_index],0);\n    } while (g_damage_total == g_damage_seen);\n    g_damage_seen = g_damage_total;\n    if ((0x7f < g_caster_slot) || ((g_caster_slot == 0) && (g_current_actor < 0x80))) {\n      /* the target is a party member; skip the ones that cannot be hurt */\n      if ((g_characters[g_party_slot_to_char[g_targets_left]].status &\n          (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto next_target;\n      pick_party_member(g_targets_left);\n      g_current_actor = g_targets_left;\n    }\n    else {\n      print_string("One");\n    }\n    print_string(" ");\n    if ((resolve_hit_check()) != 0) {\n      if (g_close_call != 0) {\n        g_damage_total = (long)g_damage_total >> 1;   /* a close call halves it */\n      }\n      else {\n        print_string("repelled the spell!\\n\\n");\n        goto report;\n      }\n    }\n    print_string(((char *(*)[14])g_damage_msg_ptrs)[1][(g_spell_flags[(short)g_spell_index] & 0xe0) >> 5]);\n    g_fPlural = g_damage_total - 1;\n    print_number(g_damage_total,0);\n    print_string(" point^^s^ of damage");\n    if ((apply_status_effect(g_current_actor)) != 0) {\n      if (g_spell_blocked != false) {\n        return 0xff;\n      }\n      print_string(" killing ");\n      if ((g_current_actor != 0) && (g_current_actor < 0x80)) {\n        print_string("him!\\n\\n");\n      }\n      else if (g_pic_impersonal\n               [(short)g_portrait_by_type[g_monster_group_type[g_current_actor & 0x7f]]] == 0) {\n        print_string("him!\\n\\n");\n      }\n      else {\n        print_string("it!\\n\\n");\n      }\n    }\n    else {\n      print_string(".\\n\\n");\n    }\nreport:\n    restore_scroll_speed();\nnext_target:\n    g_targets_left--;\n  } while (g_targets_left != nStopAt);\nnext_group:\n  do {\n    if (g_eff_all_foes == 0) {\n      refresh_after_message();\n      return 0;\n    }\n    g_current_actor++;\n    if (g_current_actor == 0x84) {\n      if (nAnnounced == 0) {\n        redraw_status_area2();\n      }\n      g_eff_all_foes = 0;\n      refresh_after_message();\n      return 0;\n    }\n  } while (g_monster_group_count[g_current_actor & 0x7f] == 0);\n  if (nAnnounced != 0) {\n    print_string("and");\n  }\nannounce_group:\n  g_targets_left = g_monster_group_count[g_current_actor & 0x7f];\n  if (g_targets_left == 0) {\n    if (g_eff_all_foes == 0) {\n      redraw_status_area2();\n      return 0;\n    }\n    goto next_group;\n  }\n  nAnnounced++;\n  print_string(" at ");\n  if (1 < g_targets_left) {\n    print_string("some ");\n    g_fPlural = 1;\n  }\n  else {\n    print_string("a ");\n    g_fPlural = 0;\n  }\n  print_string(g_monster_name_ptrs[(ushort)(g_monster_group_type[g_current_actor & 0x7f] - 1)]);\n  print_string("...\\n\\n");\n  goto attack;\n}'),
    # redraw_city_view: shape and tile fuse into one word tested on
    # its own assignments, slot and loaded go away -- the three edge
    # calls merge into one with each arm pushing its own slot -- and
    # fPlain is a word.
    ('{\n  BOOL8 fPlain;\n  ushort shape;\n  BOOL16 loaded;\n  BT_WALK_STEP slot;\n  ushort tile;\n  \n  fPlain = true;\n  clear_view_buffer();\n  if ((g_city_view[1][1] & 7) == 0) {\n    if (g_city_view[2][1] == 0) {\n      if ((g_city_view[3][1] == 0) && (step == WALK_THREE_QUARTER)) {\n        shape = g_city_view[3][0];\n        if (shape != 0) {\n          if (g_city_view[2][0] == 0) {\n            draw_view_quad2(shape,0,0);\n          }\n          draw_view_quad(shape,0,0);\n        }\n        shape = g_city_view[3][2];\n        if (shape != 0) {\n          if (g_city_view[2][2] == 0) {\n            draw_view_quad2(shape,0,0x38);\n          }\n          draw_view_quad(shape,0,0x38);\n        }\n      }\n      shape = g_city_view[2][0];\n      if (shape != 0) {\n        if (g_city_view[1][0] == 0) {\n          draw_view_quad2(shape,step + WALK_QUARTER,0);\n        }\n        draw_view_quad(shape,step + WALK_QUARTER,0);\n      }\n      shape = g_city_view[2][2];\n      if (shape != 0) {\n        if (g_city_view[1][2] == 0) {\n          draw_view_quad2(shape,step + WALK_QUARTER,0x38);\n        }\n        draw_view_quad(shape,step + WALK_QUARTER,0x38);\n      }\n    }\n    shape = g_city_view[1][0];\n    if (shape != 0) {\n      if (g_city_view[0][0] == 0) {\n        draw_view_quad2(shape,step + 5,0);\n      }\n      draw_view_quad(shape,step + 5,0);\n    }\n    shape = g_city_view[1][2];\n    if (shape != 0) {\n      if (g_city_view[0][2] == 0) {\n        draw_view_quad2(shape,step + 5,0x38);\n      }\n      draw_view_quad(shape,step + 5,0x38);\n    }\n    if (g_city_view[0][0] != 0) {\n      draw_view_quad(g_city_view[0][0],step + 9,0);\n    }\n    if (g_city_view[0][2] != 0) {\n      draw_view_quad(g_city_view[0][2],step + 9,0x38);\n    }\n    mirror_view_rows();\n  }\n  tile = g_city_view[1][1] & 7;\n  if ((g_city_view[1][1] & 7) == 0) {\n    tile = g_city_view[2][1];\n    if (tile == 0) {\n      tile = g_city_view[3][1];\n      slot = step;\n      if (tile == 0) goto LAB_000259a0;\n    }\n    else {\n      slot = step + 4;\n    }\n  }\n  else {\n    if (((g_city_view[1][1] & 0xf8) != 0) &&\n       (loaded = load_city_background(g_city_view[1][1]), loaded != FALSE)) {\n      fPlain = false;\n      goto LAB_000259a0;\n    }\n    slot = 8;\n  }\n  draw_view_edge(tile,slot);\nLAB_000259a0:\n  if (fPlain) {\n    if (step == WALK_SETTLED) {\n      g_view_flag = FALSE;\n      apply_time_of_day_color();\n      set_default_dungeon_palette();\n    }\n    mouse_visibility(FALSE);\n    blit_view_to_screen();\n    mouse_visibility(TRUE);\n  }\n}',
     '{\n  ushort tile;\n  BOOL16 fPlain;\n  \n  fPlain = 1;\n  clear_view_buffer();\n  if ((g_city_view[1][1] & 7) == 0) {\n    if (g_city_view[2][1] == 0) {\n      if ((g_city_view[3][1] == 0) && (step == WALK_THREE_QUARTER)) {\n        if ((tile = g_city_view[3][0]) != 0) {\n          if (g_city_view[2][0] == 0) {\n            draw_view_quad2(tile,0,0);\n          }\n          draw_view_quad(tile,0,0);\n        }\n        if ((tile = g_city_view[3][2]) != 0) {\n          if (g_city_view[2][2] == 0) {\n            draw_view_quad2(tile,0,0x38);\n          }\n          draw_view_quad(tile,0,0x38);\n        }\n      }\n      if ((tile = g_city_view[2][0]) != 0) {\n        if (g_city_view[1][0] == 0) {\n          draw_view_quad2(tile,step + WALK_QUARTER,0);\n        }\n        draw_view_quad(tile,step + WALK_QUARTER,0);\n      }\n      if ((tile = g_city_view[2][2]) != 0) {\n        if (g_city_view[1][2] == 0) {\n          draw_view_quad2(tile,step + WALK_QUARTER,0x38);\n        }\n        draw_view_quad(tile,step + WALK_QUARTER,0x38);\n      }\n    }\n    if ((tile = g_city_view[1][0]) != 0) {\n      if (g_city_view[0][0] == 0) {\n        draw_view_quad2(tile,step + 5,0);\n      }\n      draw_view_quad(tile,step + 5,0);\n    }\n    if ((tile = g_city_view[1][2]) != 0) {\n      if (g_city_view[0][2] == 0) {\n        draw_view_quad2(tile,step + 5,0x38);\n      }\n      draw_view_quad(tile,step + 5,0x38);\n    }\n    if ((tile = g_city_view[0][0]) != 0) {\n      draw_view_quad(tile,step + 9,0);\n    }\n    if ((tile = g_city_view[0][2]) != 0) {\n      draw_view_quad(tile,step + 9,0x38);\n    }\n    mirror_view_rows();\n  }\n  if ((tile = g_city_view[1][1] & 7) != 0) {\n    if (((g_city_view[1][1] & 0xf8) == 0) ||\n       ((load_city_background(g_city_view[1][1])) == 0)) {\n      draw_view_edge(tile,8);\n    }\n    else {\n      fPlain = 0;\n      goto done;\n    }\n  }\n  else if ((tile = g_city_view[2][1]) != 0) {\n    draw_view_edge(tile,step + 4);\n  }\n  else if ((tile = g_city_view[3][1]) != 0) {\n    draw_view_edge(tile,step);\n  }\ndone:\n  if (fPlain) {\n    if (step == WALK_SETTLED) {\n      g_view_flag = FALSE;\n      apply_time_of_day_color();\n      set_default_dungeon_palette();\n    }\n    mouse_visibility(FALSE);\n    blit_view_to_screen();\n    mouse_visibility(TRUE);\n  }\n}'),
    # use_item: at folds into key, pcMsg and ok vanish, party_slot
    # and power go unsigned so their indexes ride the stack pun, the
    # dork arm hosts the done label, the four tests invert with the
    # refusal inline, the caster slot double-stores through a chain
    # the decompiler dropped, and the message picks by ternary.
    ('{\n  char *pcMsg;\n  ushort item;\n  short party_slot;\n  BT_INPUT key;\n  BOOL16 ok;\n  ushort at;\n  \n  clear_requester();\n  print_string("Who wishes to use an item?");\n  party_slot = prompt_cancel();\n  if ((party_slot != 0) &&\n     ((g_characters[g_party_slot_to_char[party_slot]].status &\n      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0)) {\n    clear_requester();\n    print_item_list(party_slot);\n    print_string("\\n\\nUse item #(1-8)\\n");\n    g_text_row = 10;\n    print_string("~\\n    (CANCEL)");\n    do {\n                    /* The item number, 1 to 8, by key or by menu line.  An empty slot silently\n                       repeats the prompt rather than complaining. */\n      set_valid_choices(0xb,0xb);\n      set_valid_choices(1,8);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key < INPUT_PARTY_1) || (0x38 < key)) {\n        if ((key < INPUT_MENU_2) || (INPUT_MENU_9 < key)) goto use_item_done;\n        at = key - INPUT_MENU_2;\n      }\n      else {\n        at = key - INPUT_PARTY_1;\n      }\n      item = g_characters[g_party_slot_to_char[party_slot]].pItems[at];\n    } while (item == 0);\n    if ((item & 0xff) == 0x29) {\n                    /* Item 41, the Dork Ring, hard-coded by id.  Plays a sound sample and prints "\n                       uses an item with no effect..." -- the one item whose behaviour is written\n                       into use_item rather than driven by its power.  Its power byte is 0, so\n                       without this branch it would simply be unusable. */\n      play_you_sample();\n      maybe_break_item(at);\n      clear_requester();\n      pick_party_member(party_slot);\n      pcMsg = " uses an item with no effect...\\n\\n";\n    }\n    else {\n                    /* Four tests, all of which must pass: bit 15 set (equipped), the power byte\n                       masked to 7 bits and greater than 15, and bits 13 and 12 both clear.\n                       \n                       That power threshold is the real division in g_item_power_by_id: 1 to 15 are\n                       passive properties -- Troll Ring regeneration, the Luckshield\'s bonus, the\n                       Onyx Key -- and 16 upward are the wands, horns and figurines that cast\n                       something. */\n      if (((((item & 0x8000) != 0) && (0xf < (g_item_power_by_id[item & 0xff] & 0x7f))) &&\n          ((item & 0x2000) == 0)) && ((item & 0x1000) == 0)) {\n                    /* g_power_spell_id turns the power into a BT_SPELL, the slot is recorded in\n                       g_party_item_slot, and the spell\'s own target class decides whether a member\n                       has to be picked.  maybe_break_item is called before the effect, so an item\n                       can break on the use that fires it. */\n        g_spell_index = g_power_spell_id[g_item_power_by_id[item & 0xff] & 0x7f];\n        g_party_item_slot[party_slot] = (byte)at;\n        g_random_target = g_spell_flags[(short)g_spell_index] & 7;\n        if (g_random_target < 4) {\n          clear_requester();\n          print_string("Use on:\\n");\n          ok = prompt_member_number(g_random_target);\n          if (ok == FALSE) goto use_item_done;\n        }\n        g_current_actor = g_random_target;\n        g_spell_caster_slot = (byte)party_slot;\n        maybe_break_item(at);\n        clear_requester();\n        pick_party_member(g_spell_caster_slot);\n        if ((g_spell_index < SPELL_ITEM_SUMMON_THOR) ||\n           (SPELL_ITEM_SUMMON_MONGO_WAND < g_spell_index)) {\n          if ((g_spell_index == SPELL_ITEM_LIGHT_TORCH) || (g_spell_index == SPELL_ITEM_LIGHT_LAMP))\n          {\n                    /* SPELL_ITEM_LIGHT_TORCH and SPELL_ITEM_LIGHT_LAMP -- " makes a light". */\n            pcMsg = " makes a light";\n          }\n          else {\n                    /* Everything else -- " casts a spell". */\n            pcMsg = " casts a spell";\n          }\n          print_string(pcMsg);\n          dispatch_spell();\n        }\n        else {\n                    /* Spells 0x4F to 0x59, the summon and breath items, go to monster_breath_attack\n                       instead of dispatch_spell and print no message of their own. */\n          monster_breath_attack();\n        }\n        if (g_spell_blocked != false) {\n          return 0xff;\n        }\n        goto use_item_done;\n      }\n                    /* "You can\'t use that." -- anything that fails one of the four tests. */\n      clear_requester();\n      pcMsg = "\\nYou can\'t use that.";\n    }\n    print_line_delay(pcMsg);\n  }\nuse_item_done:\n                    /* The common exit, returning 0.  Only a blocked spell leaves by another route,\n                       with 0xFF. */\n  clear_requester();\n  return 0;\n}',
     '{\n  BT_INPUT key;\n  ushort party_slot;\n  ushort power;\n  ushort item;\n  \n  clear_requester();\n  print_string("Who wishes to use an item?");\n  if ((party_slot = prompt_cancel()) == 0) goto use_item_done;\n  if ((g_characters[g_party_slot_to_char[party_slot]].status &\n      (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto use_item_done;\n  clear_requester();\n  print_item_list(party_slot);\n  print_string("\\n\\nUse item #(1-8)\\n");\n  g_text_row = 10;\n  print_string("~\\n    (CANCEL)");\n  do {\n                    /* The item number, 1 to 8, by key or by menu line.  An empty slot silently\n                       repeats the prompt rather than complaining. */\n    set_valid_choices(0xb,0xb);\n    set_valid_choices(1,8);\n    key = wait_for_input();\n    clear_valid_choices();\n    if ((key < INPUT_PARTY_1) || (0x38 < key)) {\n      if ((key < INPUT_MENU_2) || (INPUT_MENU_9 < key)) goto use_item_done;\n      key -= INPUT_MENU_2;\n    }\n    else goto party;\nread: ;\n  } while ((item = g_characters[g_party_slot_to_char[party_slot]].pItems[key]) == 0);\n  if ((item & 0xff) != 0x29) goto checks;\n                    /* Item 41, the Dork Ring, hard-coded by id.  Plays a sound sample and prints "\n                       uses an item with no effect..." -- the one item whose behaviour is written\n                       into use_item rather than driven by its power.  Its power byte is 0, so\n                       without this branch it would simply be unusable. */\n    play_you_sample();\n    maybe_break_item(key);\n    clear_requester();\n    pick_party_member(party_slot);\n    print_line_delay(" uses an item with no effect...\\n\\n");\nuse_item_done:\n                    /* The common exit, returning 0.  Only a blocked spell leaves by another route,\n                       with 0xFF. */\n    clear_requester();\n    return 0;\nparty:\n  key -= INPUT_PARTY_1;\n  goto read;\nchecks:\n                    /* Four tests, all of which must pass: bit 15 set (equipped), the power byte\n                       masked to 7 bits and greater than 15, and bits 13 and 12 both clear.\n                       \n                       That power threshold is the real division in g_item_power_by_id: 1 to 15 are\n                       passive properties -- Troll Ring regeneration, the Luckshield\'s bonus, the\n                       Onyx Key -- and 16 upward are the wands, horns and figurines that cast\n                       something. */\n  power = g_item_power_by_id[item & 0xff] & 0x7f;\n  if (((((item & 0x8000) == 0) || (power < 0x10)) || ((item & 0x2000) != 0)) ||\n     ((item & 0x1000) != 0)) {\n                    /* "You can\'t use that." -- anything that fails one of the four tests. */\n    clear_requester();\n    print_line_delay("\\nYou can\'t use that.");\n    goto use_item_done;\n  }\n                    /* g_power_spell_id turns the power into a BT_SPELL, the slot is recorded in\n                       g_party_item_slot, and the spell\'s own target class decides whether a member\n                       has to be picked.  maybe_break_item is called before the effect, so an item\n                       can break on the use that fires it. */\n  g_spell_index = g_power_spell_id[power];\n  g_party_item_slot[party_slot] = key;\n  g_random_target = g_spell_flags[(short)g_spell_index] & 7;\n  if (g_random_target < 4) {\n    clear_requester();\n    print_string("Use on:\\n");\n    if ((prompt_member_number(g_random_target)) == 0) goto use_item_done;\n  }\n  g_current_actor = g_random_target;\n  g_caster_slot = g_spell_caster_slot = party_slot;\n  maybe_break_item(key);\n  clear_requester();\n  pick_party_member(g_spell_caster_slot);\n  if ((0x4e < g_spell_index) && (g_spell_index < 0x5a)) {\n                    /* Spells 0x4F to 0x59, the summon and breath items, go to monster_breath_attack\n                       instead of dispatch_spell and print no message of their own. */\n    monster_breath_attack();\n  }\n  else {\n                    /* SPELL_ITEM_LIGHT_TORCH and SPELL_ITEM_LIGHT_LAMP -- " makes a light". */\n    print_string((g_spell_index == SPELL_ITEM_LIGHT_TORCH) ||\n                 (g_spell_index == SPELL_ITEM_LIGHT_LAMP) ?\n                 " makes a light" : " casts a spell");\n    dispatch_spell();\n  }\n  if (g_spell_blocked != false) {\n    return 0xff;\n  }\n  goto use_item_done;\n}'),
    # buy_item: the collector index and the price share one long,
    # pcMsg and added go away, the pockets arm leads and shares its
    # print with the gold refusal, the shelf takes stock with subq
    # in place, and the gold deducts with sub.l straight into the
    # character.
    ('{\n  char *pcMsg;\n  /* acStackY_8084: not a local, a stack address the decompiler\n     could not place.  See gen_c.py. */\n  short chosen;\n  uint price;\n  BOOL16 added;\n  long i;\n  short nItems;\n  char items [128];\n  \n  if (g_characters[g_party_slot_to_char[party_slot]].pItems[7] == 0) {\n    clear_input_flag();\n    do {\n      nItems = 0;\n                    /* Walks ids 1 to 127 and collects the ones with a non-zero count in\n                       g_saved_items into a stack array.  The shop\'s window lists only what it\n                       actually holds, and the list is rebuilt after every purchase. */\n      for (i = 1; i < 0x80; i++) {\n        if (g_saved_items[i] != 0) {\n          items[nItems] = (char)i;\n          nItems++;\n        }\n      }\n      do {\n                    /* prompt_cancel_only over the collected ids, drawn by show_item_line.  This is\n                       also where a failed add_item_to_inventory comes back to, which cannot happen\n                       in practice -- slot 7 was checked before the list was built and again after\n                       each sale. */\n        chosen = prompt_cancel_only(nItems,show_item_line,items,party_slot);\n        if (chosen == -1) {\n          return 0;\n        }\n        clear_requester();\n                    /* Full price on the way in.  sell_item halves it on the way out, so a\n                       bought-and-sold item costs half its value. */\n        price = get_item_price((short)items[chosen]);\n        if (g_characters[g_party_slot_to_char[party_slot]].dwGold < price) {\n                    /* "You don\'t have enough gold." -- and this leaves the shop entirely rather\n                       than returning to the list. */\n          pcMsg = "\\nYou don\'t have enough gold.";\n          goto LAB_00022d26;\n        }\n        added = add_item_to_inventory(party_slot,(short)items[chosen]);\n      } while (added == FALSE);\n                    /* Take one off the shelf, unless the count is 0xFF.  That value is the shop\'s\n                       infinity: sell_item saturates there and this refuses to go below it, so an\n                       item stocked to 255 can be bought for ever. */\n      if (g_saved_items[(short)items[chosen]] != 0xff) {\n        g_saved_items[(short)items[chosen]] = g_saved_items[(short)items[chosen]] - 1;\n      }\n                    /* Deduct the gold, "And may it serve you well.", then round again if slot 7 is\n                       still free -- one visit can fill the whole inventory. */\n      g_characters[g_party_slot_to_char[party_slot]].dwGold =\n           g_characters[g_party_slot_to_char[party_slot]].dwGold - price;\n      reset_text_x();\n      print_string("\\nAnd may it serve you well.");\n      scroll_delay(2);\n    } while (g_characters[g_party_slot_to_char[party_slot]].pItems[7] == 0);\n  }\n  else {\n                    /* "Your pockets are full." -- slot 7 is taken before anything is offered, so\n                       the shop refuses to open rather than letting the player browse. */\n    clear_requester();\n    pcMsg = "\\nYour pockets are full.";\nLAB_00022d26:\n    print_line_delay(pcMsg);\n  }\n  return 0;\n}',
     '{\n  /* acStackY_8084: not a local, a stack address the decompiler\n     could not place.  See gen_c.py. */\n  char items [128];\n  short nItems;\n  short chosen;\n  long price;\n  \n  if (g_characters[g_party_slot_to_char[party_slot]].pItems[7] != 0) {\n                    /* "Your pockets are full." -- slot 7 is taken before anything is offered, so\n                       the shop refuses to open rather than letting the player browse. */\n    clear_requester();\n    print_line_delay("\\nYour pockets are full.");\n    return 0;\n  }\n  clear_input_flag();\n  do {\n    price = 1;\n    nItems = 0;\n                    /* Walks ids 1 to 127 and collects the ones with a non-zero count in\n                       g_saved_items into a stack array.  The shop\'s window lists only what it\n                       actually holds, and the list is rebuilt after every purchase. */\n    for (; price < 0x80; price++) {\n      if (g_saved_items[price] != 0) {\n        items[nItems++] = price;\n      }\n    }\n    do {\n                    /* prompt_cancel_only over the collected ids, drawn by show_item_line.  This is\n                       also where a failed add_item_to_inventory comes back to, which cannot happen\n                       in practice -- slot 7 was checked before the list was built and again after\n                       each sale. */\n      if ((chosen = prompt_cancel_only(nItems,show_item_line,items,party_slot)) == -1) {\n        return 0;\n      }\n      clear_requester();\n                    /* Full price on the way in.  sell_item halves it on the way out, so a\n                       bought-and-sold item costs half its value. */\n      price = get_item_price((short)items[chosen]);\n      if (g_characters[g_party_slot_to_char[party_slot]].dwGold < price) goto no_gold;\n    } while ((add_item_to_inventory(party_slot,(short)items[chosen])) == FALSE);\n                    /* Take one off the shelf, unless the count is 0xFF.  That value is the shop\'s\n                       infinity: sell_item saturates there and this refuses to go below it, so an\n                       item stocked to 255 can be bought for ever. */\n    if (((char *)g_saved_items)[(short)items[chosen]] != -1) {\n      g_saved_items[(short)items[chosen]]--;\n    }\n                    /* Deduct the gold, "And may it serve you well.", then round again if slot 7 is\n                       still free -- one visit can fill the whole inventory. */\n    g_characters[g_party_slot_to_char[party_slot]].dwGold -= price;\n    reset_text_x();\n    print_string("\\nAnd may it serve you well.");\n    scroll_delay(2);\n  } while (g_characters[g_party_slot_to_char[party_slot]].pItems[7] == 0);\n  return 0;\nno_gold:\n                    /* "You don\'t have enough gold." -- and this leaves the shop entirely rather\n                       than returning to the list. */\n  print_line_delay("\\nYou don\'t have enough gold.");\n  return 0;\n}'),
    # bard_song_effect: base, mask, rand, group and hp all vanish --
    # the rolls hoist their table bytes into d3/d4 across Random and
    # store through a3, the scripted arm leads, the zero bump and
    # the hp index run long off the raw muls, and the cap compares
    # bytes in place.
    ('{\n  byte base;\n  byte mask;\n  long rand;\n  ushort group;\n  ushort hp;\n  ushort j;\n  ushort i;\n  \n  reset_combat_state();\n  g_fCombat_active = true;\n  if (g_song_was_playing != 0) {\n    if (g_song_tune == TUNE_FALKENS_FURY) {\n      g_eff_song_spell = g_level_song_spell[g_dungeon_level];\n    }\n    if (g_song_tune == TUNE_LUCKLARAN) {\n      g_eff_hit_bonus = g_level_song_spell[g_dungeon_level];\n    }\n  }\n  if (g_scripted_fight == 0) {\n    g_gen_group = 0;\n    if (g_fixed_encounter == 0) {\n                    /* long Random(void)   [XBIOS $11] */\n      rand = Random();\n      g_group_count = (byte)rand & 3;\n      if (g_picture_set == PICSET_CITY) {\n        g_group_count = 0;\n      }\n    }\n    i = g_group_count;\n    while (i = i + 1, (short)i < 4) {\n      g_monster_group_count[(short)i] = 0;\n      g_monster_group_type[(short)i] = 0;\n    }\n    while( true ) {\n      if (g_fixed_encounter == 0) {\n        group = g_gen_group;\n        base = g_level_type_base[g_dungeon_level];\n        mask = g_level_type_mask[g_dungeon_level];\n                    /* long Random(void)   [XBIOS $11] */\n        rand = Random();\n        g_monster_group_type[(short)group] = base + (mask & (byte)rand);\n        if (g_monster_group_type[g_gen_group] == 0) {\n          g_monster_group_type[g_gen_group] =\n               g_monster_group_type[g_gen_group] + 1;\n        }\n      }\n      g_gen_size_mask =\n           g_monster_flags[g_monster_group_type[g_gen_group]] & 7;\n      if (g_gen_size_mask != 0) {\n        g_gen_size_mask = g_group_size_mask[g_gen_size_mask];\n      }\n      base = g_gen_size_mask;\n      if (g_fixed_encounter == 0) {\n        group = g_gen_group;\n                    /* long Random(void)   [XBIOS $11] */\n        rand = Random();\n        g_monster_group_count[(short)group] = (base & (byte)rand) + 1;\n        if (100 < g_monster_group_count[g_gen_group]) {\n          g_monster_group_count[g_gen_group] = 99;\n        }\n      }\n      for (j = 0; j < g_monster_group_count[g_gen_group]; j++) {\n        group = g_gen_group;\n        hp = roll_monster_hp(g_monster_group_type[g_gen_group]);\n        g_monster_hp[(long)(short)j + (short)group * 100] = (byte)hp;\n      }\n      if (g_group_count <= g_gen_group) break;\n      g_gen_group++;\n    }\n  }\n  else {\n    for (i = 0; (short)i < 4; i++) {\n      g_monster_group_count[(short)i] = 0;\n      g_monster_group_type[(short)i] = 0;\n    }\n  }\n  g_fixed_encounter = 0;\n}',
     '{\n  ushort i;\n  ushort j;\n  \n  reset_combat_state();\n  g_fCombat_active = true;\n  if (g_song_was_playing != 0) {\n    if (g_song_tune == TUNE_FALKENS_FURY) {\n      g_eff_song_spell = g_level_song_spell[g_dungeon_level];\n    }\n    if (g_song_tune == TUNE_LUCKLARAN) {\n      g_eff_hit_bonus = g_level_song_spell[g_dungeon_level];\n    }\n  }\n  if (g_scripted_fight != 0) {\n    for (i = 0; (short)i < 4; i++) {\n      g_monster_group_count[(short)i] = 0;\n      g_monster_group_type[(short)i] = 0;\n    }\n  }\n  else {\n    g_gen_group = 0;\n    if (g_fixed_encounter == 0) {\n                    /* long Random(void)   [XBIOS $11] */\n      g_group_count = Random() & 3;\n      if (g_picture_set == PICSET_CITY) {\n        g_group_count = 0;\n      }\n    }\n    for (i = g_group_count + 1; (short)i < 4; i++) {\n      g_monster_group_count[(short)i] = 0;\n      g_monster_group_type[(short)i] = 0;\n    }\n    while( true ) {\n      if (g_fixed_encounter == 0) {\n                    /* long Random(void)   [XBIOS $11] */\n        g_monster_group_type[(short)g_gen_group] =\n             g_level_type_base[g_dungeon_level] +\n             (g_level_type_mask[g_dungeon_level] & Random());\n        if (g_monster_group_type[g_gen_group] == 0) {\n          g_monster_group_type[g_gen_group]++;\n        }\n      }\n      g_gen_size_mask =\n           g_monster_flags[g_monster_group_type[g_gen_group]] & 7;\n      if (g_gen_size_mask != 0) {\n        g_gen_size_mask = g_group_size_mask[g_gen_size_mask];\n      }\n      if (g_fixed_encounter == 0) {\n                    /* long Random(void)   [XBIOS $11] */\n        g_monster_group_count[(short)g_gen_group] = (g_gen_size_mask & Random()) + 1;\n        if ((byte)100 < g_monster_group_count[g_gen_group]) {\n          g_monster_group_count[g_gen_group] = 99;\n        }\n      }\n      for (j = 0; j < g_monster_group_count[g_gen_group]; j++) {\n        ((byte (*)[100])g_monster_hp)[g_gen_group][(short)j] =\n             roll_monster_hp(g_monster_group_type[g_gen_group]);\n      }\n      if (g_gen_group >= g_group_count) break;\n      g_gen_group++;\n    }\n  }\n  g_fixed_encounter = 0;\n}'),
    # roll_attributes_for_race: at in d7, the row in a5 and the name
    # in a4 -- next, done, pDst and pSpell all vanish. The copies
    # fuse both post-increments into one move.b, the caret counts
    # with n++ in place, and the spell pointer reuses pRow.
    ("{\n  char next;\n  short at;\n  char *pName;\n  char *pRow;\n  char *pDst;\n  byte *pSpell;\n  BOOL8 done;\n  char n;\n  \n  pName = g_monster_name_ptrs[(short)(race - RACE_ELF)];\n  n = '\\0';\n  at = 0;\n  pRow = g_cast_rows[g_party_slot_to_char[0]].pText;\n  do {\n    if (0x21 < at) break;\n    if (*pName == '\\0') {\nLAB_00015292:\n      pDst = pRow + 1;\n      *pRow = ' ';\n    }\n    else if (*pName == '^') {\n      next = n + '\\x01';\n      done = n != '\\0';\n      n = next;\n      if (done) goto LAB_00015292;\n      pName++;\n      at--;\n      pDst = pRow;\n    }\n    else {\n      *pRow = *pName;\n      pName++;\n      pDst = pRow + 1;\n    }\n    at++;\n    pRow = pDst;\n  } while( true );\n  *pRow = '?';\n  pRow[1] = '?';\n  pSpell = g_race_attack_spell + (short)(race << 2);\n  for (at = 0; at < 4; at++) {\n    g_characters[g_party_slot_to_char[0]].pItems[at] = (ushort)*pSpell;\n    pSpell++;\n  }\n  g_characters[g_party_slot_to_char[0]].wSt = g_monster_hd[(short)race];\n  g_characters[g_party_slot_to_char[0]].race = race;\n  g_characters[g_party_slot_to_char[0]].cls = CLASS_SORCERER|CLASS_ROGUE;\n  g_characters[g_party_slot_to_char[0]].nAc =\n       10 - (g_monster_stats[(short)race] & 0x1f);\n  g_characters[g_party_slot_to_char[0]].status = 0;\n}",
     "{\n  short at;\n  byte *pRow;\n  char *pName;\n  char n;\n  \n  pRow = (byte *)g_cast_rows[g_party_slot_to_char[0]].pText;\n  pName = g_monster_name_ptrs[(short)race - RACE_ELF];\n  n = '\\0';\n  for (at = 0; at < 0x22; at++) {\n    if (*pName == '\\0') goto put_space;\n    if (*pName != '^') {\n      *pRow++ = *pName++;\n    }\n    else {\n      if (n++ != 0) goto put_space;\n      pName++;\n      at--;\n    }\n    goto inc;\nput_space:\n    *pRow++ = ' ';\ninc: ;\n  }\n  *pRow++ = '?';\n  *pRow = '?';\n  pRow = g_race_attack_spell + (short)(race << 2);\n  for (at = 0; at < 4; at++) {\n    g_characters[g_party_slot_to_char[0]].pItems[at] = *pRow++;\n  }\n  g_characters[g_party_slot_to_char[0]].wSt = g_monster_hd[(short)race];\n  g_characters[g_party_slot_to_char[0]].race = race;\n  g_characters[g_party_slot_to_char[0]].cls = CLASS_SORCERER|CLASS_ROGUE;\n  g_characters[g_party_slot_to_char[0]].nAc =\n       10 - (g_monster_stats[(short)race] & 0x1f);\n  g_characters[g_party_slot_to_char[0]].status = 0;\n}"),
    # prompt_member_number: one flags byte replaces fMember, fSummon
    # and allow -- ori'd in, andi'd out -- top doubles as the key
    # loop counter, group shares last's word, the member count
    # prints straight off its call, every target assignment rides
    # its own index, and the whole tail is a goto ladder sharing
    # one ok and one no.
    ('{\n  BOOL8 fMember;\n  BOOL8 fSummon;\n  short last;\n  byte top;\n  short width;\n  byte n;\n  byte allow;\n  ushort group;\n  BT_INPUT key;\n  \n  fSummon = false;\n  fMember = false;\n  if (((a1 == 0) || (a1 == 1)) || (a1 == 3)) {\n    print_string("Member #[1-");\n    fSummon = false;\n    fMember = true;\n    width = 0;\n    last = find_last_member();\n    print_number((long)last,width);\n    if (((g_characters[g_party_slot_to_char[0]].status & ST_EMPTY) == 0) && (a1 != 0)\n       ) {\n      print_string(",S]");\n      fSummon = true;\n      fMember = true;\n    }\n    else {\n      print_string("]");\n    }\n  }\n  allow = 0;\n  if (((a1 == 2) || (a1 == 3)) || (a1 == 4)) {\n    if (a1 == 4) {\n      allow = 4;\n      top = 1;\n    }\n    else {\n      allow = 8;\n      top = 3;\n    }\n    for (group = (ushort)top;\n        (-1 < (short)group && (g_monster_group_count[(short)group] == 0)); group = group - 1\n        ) {\n    }\n    if ((short)group < 0) {\n      if (a1 == 2) {\n        return FALSE;\n      }\n      if (a1 == 4) {\n        return FALSE;\n      }\n    }\n    if ((group == 0) && ((a1 == 2 || (a1 == 4)))) {\n      g_random_target = 0x80;\n      return TRUE;\n    }\n    print_string("\\n");\n    top = g_text_row;\n    print_monster_groups();\n    if (top != g_text_row) {\n      set_valid_choices((ushort)top,g_text_row - 1);\n    }\n  }\n  g_fMember_prompt = TRUE;\n  key = wait_for_input();\n  g_fMember_prompt = FALSE;\n  clear_valid_choices();\n  if ((((((short)key < 0x31) || (0x36 < (short)key)) || (!fMember)) ||\n      (g_random_target = (byte)(key - 0x30),\n      (g_characters[g_party_slot_to_char[(short)(key - 0x30)]].status & ST_EMPTY)\n      != 0)) &&\n     (((key != INPUT_S || (!fSummon)) ||\n      (g_random_target = 0,\n      (g_characters[g_party_slot_to_char[0]].status & ST_EMPTY) != 0)))) {\n    if ((0x10d < (short)key) && ((short)key < 0x11a)) {\n      key -= INPUT_MENU_1;\n      for (n = 0; n < 4; n++) {\n        if (g_group_keys[(short)n] == key) {\n          key = n + 0x41;\n          break;\n        }\n      }\n    }\n    if ((((((short)key < 0x41) || (0x42 < (short)key)) || (allow == 0)) ||\n        (g_random_target = (byte)(key - 0x41),\n        g_monster_group_count[(short)(key - 0x41)] == 0)) &&\n       ((((short)key < 0x43 || (0x44 < (short)key)) ||\n        (((allow & 8) == 0 ||\n         (g_random_target = (byte)(key - 0x41),\n         g_monster_group_count[(short)(key - 0x41)] == 0)))))) {\n      return FALSE;\n    }\n    g_random_target = g_random_target | 0x80;\n  }\n  return TRUE;\n}',
     '{\n  BT_INPUT key;\n  ushort group;\n  byte flags;\n  byte top;\n  \n  flags = 0;\n  if (((a1 == 0) || (a1 == 1)) || (a1 == 3)) {\n    print_string("Member #[1-");\n    flags |= 1;\n    print_number((long)(find_last_member()),0);\n    if (((g_characters[g_party_slot_to_char[0]].status & ST_EMPTY) == 0) && (a1 != 0)\n       ) {\n      print_string(",S]");\n      flags |= 2;\n    }\n    else {\n      print_string("]");\n    }\n  }\n  if (((a1 == 2) || (a1 == 3)) || (a1 == 4)) {\n    if (a1 == 4) {\n      flags |= 4;\n      top = 1;\n    }\n    else {\n      flags |= 8;\n      top = 3;\n    }\n    for (group = (ushort)top;\n        (0 <= (short)group && (g_monster_group_count[(short)group] == 0)); group--\n        ) {\n    }\n    if ((short)group < 0) {\n      if (a1 == 2) goto no;\n      if (a1 == 4) goto no;\n    }\n    if ((group == 0) && ((a1 == 2 || (a1 == 4)))) {\n      g_random_target = 0x80;\nok:\n      return TRUE;\n    }\n    print_string("\\n");\n    top = g_text_row;\n    print_monster_groups();\n    if (top != g_text_row) {\n      set_valid_choices((ushort)top,g_text_row - 1);\n    }\n  }\n  g_fMember_prompt = TRUE;\n  key = wait_for_input();\n  g_fMember_prompt = FALSE;\n  clear_valid_choices();\n  if ((short)key < 0x31) goto try_summon;\n  if (0x36 < (short)key) goto try_summon;\n  if ((flags & 1) == 0) goto try_summon;\n  if ((g_characters[g_party_slot_to_char[(short)(g_random_target = (short)key - 0x30)]].\n       status & ST_EMPTY) == 0) goto ok;\ntry_summon:\n  if (key != INPUT_S) goto menu;\n  if ((flags & 2) == 0) goto menu;\n  if ((g_characters[g_party_slot_to_char[(short)(g_random_target = 0)]].status & ST_EMPTY)\n      == 0) goto ok;\nmenu:\n  if ((0x10e <= (short)key) && ((short)key <= 0x119)) {\n    key -= INPUT_MENU_1;\n    for (top = 0; top < 4; top++) {\n      if (g_group_keys[(short)top] == key) {\n        key = top + 0x41;\n        break;\n      }\n    }\n  }\n  if ((short)key < 0x41) goto second;\n  if (0x42 < (short)key) goto second;\n  if ((flags & 12) == 0) goto second;\n  if (g_monster_group_count[(short)(g_random_target = (short)key - 0x41)] != 0) {\nyes:\n    g_random_target |= 0x80;\n    goto ok;\n  }\nsecond:\n  if ((short)key < 0x43) goto no;\n  if (0x44 < (short)key) goto no;\n  if ((flags & 8) == 0) goto no;\n  if (g_monster_group_count[(short)(g_random_target = (short)key - 0x41)] != 0) goto yes;\nno:\n  return FALSE;\n}'),
    # regen_spell_points_tick: a plain for over the six slots with
    # continues -- rate, st, item and regen all vanish, the timers
    # and points step in place, and both ceilings compare max > cur
    # so the current value rides the address register.
    ('{\n  BT_STATUS st;\n  uint rate;\n  short regen;\n  ushort item;\n  short n;\n  ushort slot;\n  \n  n = 0;\n  rate = 1;\n  slot = 1;\n  do {\n    if (6 < (short)slot) {\n      if (n != 0) {\n        redraw_status_area();\n      }\n      return;\n    }\n    if (g_characters[g_party_slot_to_char[(short)slot]].dwEffect_timer != 0) {\n      g_characters[g_party_slot_to_char[(short)slot]].dwEffect_timer =\n           g_characters[g_party_slot_to_char[(short)slot]].dwEffect_timer - 1;\n    }\n    regen = find_equipped_item_of_power(slot,2);\n    if ((regen != 0) &&\n       (g_characters[g_party_slot_to_char[(short)slot]].wSp <\n        g_characters[g_party_slot_to_char[(short)slot]].wSp_max)) {\n      g_characters[g_party_slot_to_char[(short)slot]].wSp =\n           g_characters[g_party_slot_to_char[(short)slot]].wSp + 1;\n      n++;\n    }\n    if (((g_song_active == false) || (slot != g_song_bard_slot)) ||\n       (g_song_tune != TUNE_BADHR_KILNFEST)) {\n      item = find_equipped_item_of_power(slot,1);\n      rate = (uint)item;\n      if (item != 0) goto LAB_00019930;\n    }\n    else {\nLAB_00019930:\n      st = g_characters[g_party_slot_to_char[(short)slot]].status &\n              (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY);\n      rate = (uint)st;\n      if ((st == 0) &&\n         (rate = (uint)(ushort)g_characters[g_party_slot_to_char[(short)slot]].\n                                nHp_max,\n         g_characters[g_party_slot_to_char[(short)slot]].nHp <\n         g_characters[g_party_slot_to_char[(short)slot]].nHp_max)) {\n        rate = g_party_slot_to_char[(short)slot] * 100;\n        g_characters[g_party_slot_to_char[(short)slot]].nHp =\n             g_characters[g_party_slot_to_char[(short)slot]].nHp + 1;\n        n++;\n      }\n    }\n    slot++;\n  } while( true );\n}',
     '{\n  short slot;\n  short n;\n  \n  n = 0;\n  for (slot = 1; slot <= 6; slot++) {\n    if (g_characters[g_party_slot_to_char[(short)slot]].dwEffect_timer != 0) {\n      g_characters[g_party_slot_to_char[(short)slot]].dwEffect_timer -= 1;\n    }\n    if (((find_equipped_item_of_power(slot,2)) != 0) &&\n       (g_characters[g_party_slot_to_char[(short)slot]].wSp_max >\n        g_characters[g_party_slot_to_char[(short)slot]].wSp)) {\n      g_characters[g_party_slot_to_char[(short)slot]].wSp += 1;\n      n++;\n    }\n    if (((g_song_active == false) || (slot != g_song_bard_slot)) ||\n       (g_song_tune != TUNE_BADHR_KILNFEST)) {\n      if ((find_equipped_item_of_power(slot,1)) == 0) goto next;\n    }\n    if ((g_characters[g_party_slot_to_char[(short)slot]].status &\n        (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) goto next;\n    if (g_characters[g_party_slot_to_char[(short)slot]].nHp_max >\n        g_characters[g_party_slot_to_char[(short)slot]].nHp) {\n      g_characters[g_party_slot_to_char[(short)slot]].nHp += 1;\n      n++;\n    }\nnext: ;\n  }\n  if (n != 0) {\n    redraw_status_area();\n  }\n}'),
    # wrap_text: the tilde becomes a plain flag tested with tst, the
    # widths read unsigned through a byte pointer and accumulate with
    # +=, the pointer advances with add.w straight into a0, and the
    # tail is the negated && whose else holds i = 0 at the end.
    # One residue stands: the program's addi.w #-5 where our compiler
    # always peepholes to subq.w #5 -- same fold class as
    # clear_to_end_of_line, semantically identical.
    ("{\n  short x;\n  ushort limit;\n  short i;\n  char ch;\n  \n  ch = *str;\n  if (ch == '~') {\n    str++;\n  }\n  x = 0;\n  limit = 20 - (short)(g_text_x + 4) / 6;\n  i = 0;\n  while (str[i] != '\\0') {\n    if ((str[i] == '\\n') || (limit <= (ushort)(g_text_col + i))) {\n      if (str[i] == '\\n') {\n        str += (short)(i + 1);\n      }\n      else {\n        for (; (str[i] != ' ' && (i != 0)); i--) {\n        }\n        for (str = str + i; *str == ' '; str++) {\n        }\n      }\n      g_wrap_line[i] = 0;\n      draw_text_at_cursor(g_wrap_line);\n      newline();\n      i = 0;\n      x = 0;\n      limit = 20;\n    }\n    else {\n      g_wrap_line[i] = str[i];\n      x = (g_font_offsets[(ushort)((byte)str[i] - 0x1f)] -\n                g_font_offsets[(ushort)((byte)str[i] - 0x20)]) + -5 + x;\n      limit = 20 - (short)(x + g_text_x + 4) / 6;\n      i++;\n    }\n  }\n  g_wrap_line[i] = 0;\n  if (((((((ushort)(g_text_col + i) < limit) || (i == 0)) || (ch == '~')) ||\n       ((i = i + -1, g_wrap_line[i] == ' ' || (g_wrap_line[i] == '.')))) ||\n      ((g_wrap_line[i] == ',' || ((g_wrap_line[i] == '!' || (g_wrap_line[i] == '?')))))) ||\n     (g_wrap_line[i] == '<')) {\n    i = 0;\n  }\n  else {\n    for (; (str[i] != ' ' && (i != 0)); i--) {\n    }\n    if (i != 0) {\n      g_wrap_line[i] = 0;\n      draw_text_at_cursor(g_wrap_line);\n      i++;\n    }\n    if (g_wrap_line[i] == ' ') {\n      i++;\n    }\n    newline();\n  }\n  draw_text_at_cursor(g_wrap_line + i);\n}",
     "{\n  short i;\n  ushort limit;\n  short x;\n  char plain;\n  \n  if (*str == '~') {\n    str++;\n    plain = 0;\n  }\n  else {\n    plain = 1;\n  }\n  x = 0;\n  limit = 20 - (short)(g_text_x + 4) / 6;\n  i = 0;\n  while (str[i] != '\\0') {\n    if ((str[i] == '\\n') || (limit <= (ushort)(g_text_col + i))) {\n      if (str[i] == '\\n') {\n        str += (short)(i + 1);\n      }\n      else {\n        for (; (str[i] != ' ' && (i != 0)); i--) {\n        }\n        for (str += i; *str == ' '; str++) {\n        }\n      }\n      g_wrap_line[i] = 0;\n      draw_text_at_cursor(g_wrap_line);\n      newline();\n      i = 0;\n      x = 0;\n      limit = 20;\n    }\n    else {\n      g_wrap_line[i] = str[i];\n      x += g_font_offsets[(ushort)(((byte *)str)[i] - 0x1f)] -\n                g_font_offsets[(ushort)(((byte *)str)[i] - 0x20)] + 0xfffb;\n      limit = 20 - (short)(g_text_x + x + 4) / 6;\n      i++;\n    }\n  }\n  g_wrap_line[i] = 0;\n  if (((limit <= (ushort)(g_text_col + i)) && (i != 0)) && (plain != 0) &&\n      ((i--, g_wrap_line[i] != ' ')) && (g_wrap_line[i] != '.') &&\n      (g_wrap_line[i] != ',') && (g_wrap_line[i] != '!') &&\n      (g_wrap_line[i] != '?') && (g_wrap_line[i] != '<')) {\n    for (; (str[i] != ' ' && (i != 0)); i--) {\n    }\n    if (i != 0) {\n      g_wrap_line[i] = 0;\n      draw_text_at_cursor(g_wrap_line);\n      i++;\n    }\n    if (g_wrap_line[i] == ' ') {\n      i++;\n    }\n    newline();\n  }\n  else {\n    i = 0;\n  }\n  draw_text_at_cursor(g_wrap_line + i);\n}"),
    # step_icon_anim: i in d7, the walker in a5, the target in a4,
    # the screen base in a3. The tick tests its own pre-increment,
    # the frame counter bumps in memory, the positions step by ++ on
    # short pointers, and the four plane xors walk pDst by twos.
    ('{\n  short i;\n  short *pStep;\n  byte *pDst;\n  short *pFrame;\n  short due;\n  void *pScreen;\n  void **pSlot;\n  \n  pScreen = g_screen_base;\n  g_anim_tick++;\n  if ((6 < g_anim_tick) && (g_view_flag != FALSE)) {\n    g_anim_tick = 0;\n    for (i = 0; i < g_anim_count; i++) {\n      pStep = g_anim_pos[i];\n      pFrame = g_anim_frames + i;\n      due = *pFrame;\n      *pFrame = *pFrame + 1;\n      if (due == *pStep) {\n        pSlot = g_anim_pos + i;\n        *pSlot = (void *)((long)*pSlot + 2);\n        for (pStep = *pSlot; 0 < *pStep; pStep += 3) {\n          pDst = (byte *)((long)*pStep + (long)pScreen);\n          *pDst = *(byte *)(pStep + 1) ^ *pDst;\n          pDst[2] = *(byte *)((long)pStep + 3) ^ pDst[2];\n          pDst[4] = *(byte *)(pStep + 2) ^ pDst[4];\n          pDst[6] = *(byte *)((long)pStep + 5) ^ pDst[6];\n        }\n        g_anim_pos[i] = pStep;\n        g_anim_frames[i] = 0;\n        pSlot = g_anim_pos + i;\n        *pSlot = (void *)((long)*pSlot + 2);\n        if (*(short *)*pSlot < 0) {\n          g_anim_pos[i] = g_anim_base[i];\n        }\n      }\n    }\n  }\n}',
     '{\n  short i;\n  short *pStep;\n  byte *pDst;\n  void *pScreen;\n  \n  if ((6 < ++g_anim_tick) && (g_view_flag != FALSE)) {\n    g_anim_tick = 0;\n    pScreen = g_screen_base;\n    for (i = 0; i < g_anim_count; i++) {\n      if (g_anim_frames[i]++ == *g_anim_pos[i]) {\n        for (pStep = ++g_anim_pos[i]; 0 < *pStep; pStep += 3) {\n          pDst = (byte *)((long)pScreen + *pStep);\n          *pDst ^= ((byte *)pStep)[2];\n          pDst += 2;\n          *pDst ^= ((byte *)pStep)[3];\n          pDst += 2;\n          *pDst ^= ((byte *)pStep)[4];\n          pDst += 2;\n          *pDst ^= ((byte *)pStep)[5];\n        }\n        g_anim_pos[i] = pStep;\n        g_anim_frames[i] = 0;\n        if (*++g_anim_pos[i] < 0) {\n          g_anim_pos[i] = g_anim_base[i];\n        }\n      }\n    }\n  }\n}'),
    # input_string: no key, no pText -- the slot's address rides a3
    # across wait_for_input and the raw word compares against 13,
    # the reject chain is an || whose limit arm leads, the special
    # keys live in an all-goto else the block mover ships to the
    # end, and the trim returns straight out of the done block.
    ('{\n  BT_INPUT key;\n  char *pText;\n  short at;\n  \n  print_string("\\n");\n  clear_to_end_of_line(g_input_buffer.pName,-1);\n  g_text_col = 0;\n  g_input_buffer.pName[0] = \'\\0\';\n  print_char(0x5f);\n  at = 0;\n  do {\n    key = wait_for_input();\n    g_input_buffer.pName[at] = (char)key;\n    if (key == INPUT_RETURN) {\nLAB_00012334:\n      g_input_buffer.pName[at] = \'\\0\';\n      if (at == 0) {\n        pText = (char *)0x0;\n      }\n      else {\n        while (at = at + -1, g_input_buffer.pName[at] == \' \') {\n          g_input_buffer.pName[at] = \'\\0\';\n        }\n        pText = g_input_buffer.pName;\n      }\n      return pText;\n    }\n    if ((((((&ctrl_cnts[0x74].bN_intin)[(short)(g_input_buffer.pName[at] + 1)] & 0xb) == 0) &&\n         (g_input_buffer.pName[at] != \' \')) && (g_input_buffer.pName[at] != \'.\')) &&\n       (g_input_buffer.pName[at] != \',\')) {\n      if (g_input_buffer.pName[at] != \'\\b\') {\n        if (g_input_buffer.pName[at] == \'\\x1b\') {\n          at = -1;\n          goto LAB_000122d2;\n        }\n        if (g_input_buffer.pName[at] != \'\\0\') goto LAB_00012302;\n        goto LAB_00012334;\n      }\n      if (0 < at) {\n        at -= 2;\n        goto LAB_000122d2;\n      }\nLAB_00012302:\n      at--;\n    }\n    else {\n      if ((0xd < at) || (0x11 < (ushort)(g_text_x + 4 + g_text_col * 6) / 6))\n      goto LAB_00012302;\nLAB_000122d2:\n      clear_to_end_of_line(g_input_buffer.pName,at);\n    }\n    at++;\n  } while( true );\n}',
     '{\n  short at;\n  \n  print_string("\\n");\n  clear_to_end_of_line(g_input_buffer.pName,-1);\n  g_text_col = 0;\n  g_input_buffer.pName[0] = \'\\0\';\n  print_char(0x5f);\n  at = 0;\n  do {\n    if ((g_input_buffer.pName[at] = wait_for_input()) == INPUT_RETURN) goto done;\n    if (((((((char *)&ctrl_cnts[0x74].bN_intin)[(short)(g_input_buffer.pName[at] + 1)] & 0xb) != 0) ||\n         (g_input_buffer.pName[at] == \' \')) || (g_input_buffer.pName[at] == \'.\')) ||\n       (g_input_buffer.pName[at] == \',\')) {\n      if ((14 <= at) || (0x12 <= (ushort)(g_text_col * 6 + (g_text_x + 4)) / 6))\n      goto shorten;\nredraw:\n      clear_to_end_of_line(g_input_buffer.pName,at);\n    }\n    else {\n      if (g_input_buffer.pName[at] == \'\\b\') {\n        if (0 < at) {\n          at -= 2;\n          goto redraw;\n        }\n      }\n      else {\n        if (g_input_buffer.pName[at] == \'\\x1b\') {\n          at = -1;\n          goto redraw;\n        }\n        if (g_input_buffer.pName[at] != \'\\0\') goto shorten;\n        goto done;\n      }\nshorten:\n      at--;\n    }\n    at++;\n  } while( true );\ndone:\n  g_input_buffer.pName[at] = \'\\0\';\n  if (at != 0) {\n    while (g_input_buffer.pName[--at] == \' \') {\n      g_input_buffer.pName[at] = \'\\0\';\n    }\n    return g_input_buffer.pName;\n  }\n  return (char *)0x0;\n}'),
    # read_char_record: the four checksum bytes fold into one running
    # xor and the expected sum assembles itself by copying straight
    # into the long -- no shifts, no b0..b3, no registers at all.
    ('{\n  byte b0;\n  byte b1;\n  byte b2;\n  byte b3;\n  long res;\n  BOOL16 retry;\n  long sum;\n  uint want;\n  byte *pSrc;\n  byte *pDst;\n  short at;\n  \n  res = (long)index * 100;\n                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */\n  Fseek(res, handle, 0);\n  do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    res = Fread(handle, 100, g_record_buf);\n    if (0 <= res) break;\n    retry = disk_error_retry();\n  } while (retry == FALSE);\n  pDst = buf;\n  pSrc = g_record_buf;\n  for (at = 0; at < 0x60; at++) {\n    *pDst = *pSrc;\n    pSrc++;\n    pDst++;\n  }\n  b0 = pSrc[0];\n  b1 = pSrc[1];\n  b2 = pSrc[2];\n  b3 = pSrc[3];\n  want = ((uint)b0 << 24) | ((uint)b1 << 16) |\n             ((uint)b2 << 8) | (uint)b3;\n  pDst = buf;\n  for (at = 0; at < 0x60; at++) {\n    *pDst = (char)at * 3 ^ (byte)index ^ b3 ^ b2 ^ b1 ^ b0 ^ *pDst;\n    pDst++;\n  }\n  pDst = buf;\n  sum = 0;\n  for (at = 0; at < 0x60; at++) {\n    sum += (uint)*pDst;\n    pDst++;\n  }\n  if (sum != want) {\n    g_fTamper_detected = TRUE;\n  }\n}',
     '{\n  short at;\n  byte *pDst;\n  byte *pSrc;\n  byte chk;\n  uint want;\n  long sum;\n  \n                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */\n  Fseek((long)index * 100, handle, 0);\n  do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    if (0 <= Fread(handle, 100, g_record_buf)) break;\n  } while (disk_error_retry() == FALSE);\n  pDst = buf;\n  pSrc = g_record_buf;\n  for (at = 0; at < 0x60; at++) {\n    *pDst++ = *pSrc++;\n  }\n  pDst = (byte *)&want;\n  chk = *pSrc;\n  *pDst++ = *pSrc++;\n  chk ^= *pSrc;\n  *pDst++ = *pSrc++;\n  chk ^= *pSrc;\n  *pDst++ = *pSrc++;\n  chk ^= *pSrc;\n  *pDst++ = *pSrc++;\n  pDst = buf;\n  for (at = 0; at < 0x60; at++) {\n    *pDst++ ^= (byte)(chk ^ index ^ at * 3);\n  }\n  pDst = buf;\n  sum = 0;\n  for (at = 0; at < 0x60; at++) {\n    sum += *pDst++;\n  }\n  if (sum != want) {\n    g_fTamper_detected = TRUE;\n  }\n}'),
    # move_status_to_back: slot, next and who ride d7, d6 and d5 --
    # no prev -- the donor scan is a while with the swap inline on
    # the first clean slot, and the bard slot moves without a cast.
    ('{\n  uint slot;\n  uint next;\n  uint prev;\n  byte who;\n  \n  slot = 1;\n  do {\n    if (5 < (long)slot) {\n      return;\n    }\n    next = slot;\n    if ((g_characters[g_party_slot_to_char[slot]].status & mask) != 0) {\n      do {\n        prev = next;\n        next = prev + 1;\n        if (6 < (long)next) goto LAB_0001e666;\n      } while ((mask & g_characters[g_party_slot_to_char[prev + 1]].status) != 0);\n      who = g_party_slot_to_char[slot];\n      g_party_slot_to_char[slot] = g_party_slot_to_char[prev + 1];\n      g_party_slot_to_char[prev + 1] = who;\n      g_slot_protection[slot] = g_slot_protection[prev + 1];\n      g_slot_attr_bonus[slot] = g_slot_attr_bonus[prev + 1];\n      g_slot_weapon_bonus[slot] = g_slot_weapon_bonus[prev + 1];\n      g_slot_protection[prev + 1] = 0;\n      g_slot_attr_bonus[prev + 1] = 0;\n      g_slot_weapon_bonus[prev + 1] = 0;\n      if (slot == g_song_bard_slot) {\n        g_song_bard_slot = (byte)next;\n      }\n      else if (next == g_song_bard_slot) {\n        g_song_bard_slot = (byte)slot;\n      }\nLAB_0001e666:\n      if (next == 7) {\n        return;\n      }\n    }\n    slot++;\n  } while( true );\n}',
     '{\n  uint slot;\n  uint next;\n  uint who;\n  \n  slot = 1;\n  do {\n    if (6 <= (long)slot) {\n      return;\n    }\n    if ((mask & g_characters[g_party_slot_to_char[slot]].status) != 0) {\n      next = slot + 1;\n      while( true ) {\n        if (7 <= (long)next) break;\n        if ((g_characters[g_party_slot_to_char[next]].status & mask) == 0) {\n          who = g_party_slot_to_char[slot];\n          g_party_slot_to_char[slot] = g_party_slot_to_char[next];\n          g_party_slot_to_char[next] = who;\n          g_slot_protection[slot] = g_slot_protection[next];\n          g_slot_attr_bonus[slot] = g_slot_attr_bonus[next];\n          g_slot_weapon_bonus[slot] = g_slot_weapon_bonus[next];\n          g_slot_protection[next] = 0;\n          g_slot_attr_bonus[next] = 0;\n          g_slot_weapon_bonus[next] = 0;\n          if (slot == g_song_bard_slot) {\n            g_song_bard_slot = next;\n          }\n          else if (next == g_song_bard_slot) {\n            g_song_bard_slot = slot;\n          }\n          break;\n        }\n        next++;\n      }\n      if (next == 7) {\n        return;\n      }\n    }\n    slot++;\n  } while( true );\n}'),
    # set_cast_row_color: the character number is a long, so every
    # row access goes through lmul -- five of them, no row pointer --
    # and the empty arm leads.
    ('{\n  short ch;\n  TEXT_ELEMENT *row;\n  \n  ch = g_party_slot_to_char[(short)(slot1 + -1)];\n  if ((g_characters[ch].status & ST_EMPTY) == 0) {\n    row = &g_cast_rows[ch];\n    row->bFg = 0xf;\n    row->bBg = 2;\n    draw_element_list(row,0,(slot1 + -1) * 8);\n    row->bFg = 0;\n    row->bBg = 2;\n  }\n  else {\n    g_text_elements[0].bBg = 0;\n    draw_element_list(g_text_elements,0,(slot1 + -1) * 8);\n    g_text_elements[0].bBg = 2;\n  }\n}',
     '{\n  uint ch;\n  \n  ch = g_party_slot_to_char[(short)(slot1 + -1)];\n  if ((g_characters[ch].status & ST_EMPTY) != 0) {\n    g_text_elements[0].bBg = 0;\n    draw_element_list(g_text_elements,0,(slot1 + -1) * 8);\n    g_text_elements[0].bBg = 2;\n  }\n  else {\n    g_cast_rows[ch].bFg = 0xf;\n    g_cast_rows[ch].bBg = 2;\n    draw_element_list(&g_cast_rows[ch],0,(slot1 + -1) * 8);\n    g_cast_rows[ch].bFg = 0;\n    g_cast_rows[ch].bBg = 2;\n  }\n}'),
    # blit_glyph: everything in registers -- x in d7, text in a5,
    # lineav and font in a4/a3, glyph in d6. The face picks itself
    # by ternary, the width chains through the sourcex assignment,
    # the text walks with a fused post-increment, and the Line-A
    # blitter takes no argument at all.
    ('{\n  ushort *pOff;\n  ushort srcx;\n  ushort glyph;\n  FONT_HDR *font;\n  LINEA *lineav;\n  \n  lineav = linea_regs.pLa_vars;\n  if (spacing == 0) {\n    font = linea_regs.pLa_fontbase[1];\n  }\n  else {\n    font = &g_game_font;\n  }\n  (linea_regs.pLa_vars)->pFbase = (short *)font->pDat_table;\n  (linea_regs.pLa_vars)->nFwidth = font->wForm_width;\n  (linea_regs.pLa_vars)->nSourcey = 0;\n  (linea_regs.pLa_vars)->nDely = font->wForm_height;\n  lineav->nClip = 0;\n  lineav->nDesty = y;\n  lineav->nWmode = 7;\n  for (; *text != 0; text++) {\n    glyph = (ushort)(byte)*text - font->wFirst_ade;\n    srcx = font->pOff_table[glyph];\n    lineav->nSourcex = srcx;\n    pOff = font->pOff_table;\n    lineav->nDelx = ((LINEA *)(pOff + (ushort)(glyph + 1)))->nV_planes - srcx;\n    lineav->nDestx = x;\n    linea_text_blt((LINEA *)(pOff + (ushort)(glyph + 1)));\n    x += (short)spacing + lineav->nDelx;\n  }\n}',
     '{\n  LINEA *lineav;\n  FONT_HDR *font;\n  ushort glyph;\n  \n  lineav = linea_regs.pLa_vars;\n  font = spacing != 0 ? &g_game_font : linea_regs.pLa_fontbase[1];\n  (linea_regs.pLa_vars)->pFbase = (short *)font->pDat_table;\n  (linea_regs.pLa_vars)->nFwidth = font->wForm_width;\n  (linea_regs.pLa_vars)->nSourcey = 0;\n  (linea_regs.pLa_vars)->nDely = font->wForm_height;\n  lineav->nClip = 0;\n  lineav->nDesty = y;\n  lineav->nWmode = 7;\n  while (*text != 0) {\n    glyph = (ushort)*text++ - font->wFirst_ade;\n    lineav->nDelx = font->pOff_table[(ushort)(glyph + 1)] -\n         (lineav->nSourcex = font->pOff_table[glyph]);\n    lineav->nDestx = x;\n    linea_text_blt();\n    x += lineav->nDelx + spacing;\n  }\n}'),
    # iron_gate: the Master Key hit owns the TRUE return under an
    # open label the position scan jumps into, the gate table reads
    # as signed chars, and the refusal picks its tower by ternary.
    ('{\n  char *pcMsg;\n  short at;\n  \n                    /* Walks all six party members and all eight inventory slots looking for the\n                       word 0x8078 -- item 0x78 with bit 15, the equipped bit, set.  Item 120 is the\n                       Master Key.  It has to be equipped, not merely carried, and whoever has it\n                       opens every iron gate from any direction.\n                       \n                       Note this compares the item id directly, where mangars_tower_entry goes\n                       through find_equipped_item_of_power instead. */\n  for (g_current_actor = 1; g_current_actor < 7; g_current_actor++) {\n    if ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n        ST_EMPTY) == 0) {\n      for (at = 0; at < 8; at++) {\n        if (g_characters[g_party_slot_to_char[g_current_actor]].pItems\n            [at] == 0x8078) {\n          return TRUE;\n        }\n      }\n    }\n  }\n                    /* Without the item, the gate opens only from the right side.  g_iron_gate_pos\n                       holds four (row, column) pairs -- (2,25), (4,27), (25,2), (27,4) -- and\n                       g_iron_gate_facing, indexed by the pair number, the direction the party must\n                       be facing: 3, 2, 0, 1. */\n  at = 0;\n  while( true ) {\n    if (7 < at) {\n                    /* Draws the gate and says whose tower is beyond it -- "Kylearan\'s" for a row\n                       below 11, "Mangar\'s" otherwise, which is exactly the split between the two\n                       gate pairs at rows 2 and 4 and the two at rows 25 and 27.  Returns FALSE and\n                       the party stays put. */\n      draw_picture_by_name("Iron Gate");\n      load_bpics(BPIC_IRON_GATE);\n      apply_time_of_day_color();\n      clear_requester();\n      print_string("\\nYou stand before an iron gate, beyond which stands ");\n      if (row < 11) {\n        pcMsg = "Kylearan\'s";\n      }\n      else {\n        pcMsg = "Mangar\'s";\n      }\n      print_string(pcMsg);\n      print_string(" tower.");\n      prompt_continue();\n      return FALSE;\n    }\n    if (((row == (char)g_iron_gate_pos[at]) &&\n        (col == (char)g_iron_gate_pos[(short)(at + 1)])) &&\n       ((short)(char)g_iron_gate_facing[at >> 1] == g_city_facing)) break;\n    at += 2;\n  }\n  return TRUE;\n}',
     '{\n  short at;\n  \n                    /* Walks all six party members and all eight inventory slots looking for the\n                       word 0x8078 -- item 0x78 with bit 15, the equipped bit, set.  Item 120 is the\n                       Master Key.  It has to be equipped, not merely carried, and whoever has it\n                       opens every iron gate from any direction.\n                       \n                       Note this compares the item id directly, where mangars_tower_entry goes\n                       through find_equipped_item_of_power instead. */\n  for (g_current_actor = 1; g_current_actor < 7; g_current_actor++) {\n    if ((g_characters[g_party_slot_to_char[g_current_actor]].status &\n        ST_EMPTY) == 0) {\n      for (at = 0; at < 8; at++) {\n        if (g_characters[g_party_slot_to_char[g_current_actor]].pItems\n            [at] == 0x8078) {\nopen:\n          return TRUE;\n        }\n      }\n    }\n  }\n                    /* Without the item, the gate opens only from the right side.  g_iron_gate_pos\n                       holds four (row, column) pairs -- (2,25), (4,27), (25,2), (27,4) -- and\n                       g_iron_gate_facing, indexed by the pair number, the direction the party must\n                       be facing: 3, 2, 0, 1. */\n  for (at = 0; at < 8; at += 2) {\n    if (((row == ((char *)g_iron_gate_pos)[at]) &&\n        (col == ((char *)g_iron_gate_pos)[at + 1])) &&\n       ((long)((char *)g_iron_gate_facing)[at >> 1] == g_city_facing)) goto open;\n  }\n                    /* Draws the gate and says whose tower is beyond it -- "Kylearan\'s" for a row\n                       below 11, "Mangar\'s" otherwise, which is exactly the split between the two\n                       gate pairs at rows 2 and 4 and the two at rows 25 and 27.  Returns FALSE and\n                       the party stays put. */\n  draw_picture_by_name("Iron Gate");\n  load_bpics(BPIC_IRON_GATE);\n  apply_time_of_day_color();\n  clear_requester();\n  print_string("\\nYou stand before an iron gate, beyond which stands ");\n  print_string((10 < row) ? "Mangar\'s" : "Kylearan\'s");\n  print_string(" tower.");\n  prompt_continue();\n  return FALSE;\n}'),
    # fade_palette_to: no from or cur -- both ends are masked to
    # 0x777 up front, and each band steps on the sign of the raw
    # subtraction, riding sub.w's own flags.
    ('{\n  ushort from;\n  ushort to;\n  short cur;\n  ushort mix;\n  short j;\n  short i;\n  \n  for (i = 0; i < 0x10; i++) {\n                    /* short Setcolor(short colornum, short mixture)   [XBIOS $07] */\n    cur = Setcolor(i, -1);\n    g_palette_saved[i] = cur;\n  }\n  for (i = 0; i < 8; i++) {\n    for (j = 0; j < 0x10; j++) {\n      from = g_palette_saved[j];\n      mix = from & 0x777;\n      to = pal[j];\n      if ((from & 0x700) < (to & 0x700)) {\n        mix += 0x100;\n      }\n      else if ((to & 0x700) < (from & 0x700)) {\n        mix -= 0x100;\n      }\n      if ((mix & 0x70) < (to & 0x70)) {\n        mix += 0x10;\n      }\n      else if ((to & 0x70) < (mix & 0x70)) {\n        mix -= 0x10;\n      }\n      if ((mix & 7) < (to & 7)) {\n        mix++;\n      }\n      else if ((to & 7) < (mix & 7)) {\n        mix--;\n      }\n      g_palette_saved[j] = mix;\n    }\n    for (j = 0; j < delay; j++) {\n      while (g_frame_tick != 5) {\n      }\n      while (g_frame_tick == 5) {\n      }\n    }\n    restore_saved_palette();\n  }\n}',
     '{\n  short i;\n  short j;\n  short mix;\n  short to;\n  \n  for (i = 0; i < 0x10; i++) {\n                    /* short Setcolor(short colornum, short mixture)   [XBIOS $07] */\n    g_palette_saved[i] = Setcolor(i, -1);\n  }\n  for (i = 0; i < 8; i++) {\n    for (j = 0; j < 0x10; j++) {\n      mix = g_palette_saved[j] & 0x777;\n      to = pal[j] & 0x777;\n      if ((mix & 0x700) - (to & 0x700) < 0) {\n        mix += 0x100;\n      }\n      else if (0 < (mix & 0x700) - (to & 0x700)) {\n        mix -= 0x100;\n      }\n      if ((mix & 0x70) - (to & 0x70) < 0) {\n        mix += 0x10;\n      }\n      else if (0 < (mix & 0x70) - (to & 0x70)) {\n        mix -= 0x10;\n      }\n      if ((mix & 7) - (to & 7) < 0) {\n        mix++;\n      }\n      else if (0 < (mix & 7) - (to & 7)) {\n        mix--;\n      }\n      g_palette_saved[j] = mix;\n    }\n    for (j = 0; j < delay; j++) {\n      while (g_frame_tick != 5) {\n      }\n      while (g_frame_tick == 5) {\n      }\n    }\n    restore_saved_palette();\n  }\n}'),
    # check_special_slot: no alive local -- the survivor check tests
    # its own call and returns early -- the group scans step their
    # own words, the pointers come off 100-byte rows dst first, and
    # the copy is one fused statement.
    ('{\n  short alive;\n  byte *pSrc;\n  byte *pDst;\n  short n;\n  short dst_group;\n  short src_group;\n  \n  if (((g_characters[g_party_slot_to_char[0]].status & ST_EMPTY) == 0) &&\n     ((((g_summon_expired != 0 ||\n        (g_characters[g_party_slot_to_char[0]].nHp_max == 0)) ||\n       ((g_characters[g_party_slot_to_char[0]].status & ST_DEAD) != 0)) ||\n      ((g_characters[g_party_slot_to_char[0]].status & ST_STONED) != 0)))) {\n    g_slot_protection[0] = 0;\n    g_slot_attr_bonus[0] = 0;\n    g_slot_weapon_bonus[0] = 0;\n    g_summon_expired = 0;\n    g_characters[g_party_slot_to_char[0]].status = ST_EMPTY;\n  }\n  for (src_group = 1; src_group < 7; src_group++) {\n    if (((g_characters[g_party_slot_to_char[src_group]].status &\n         (ST_PARALYSED|ST_STONED|ST_DEAD)) != 0) &&\n       (g_characters[g_party_slot_to_char[src_group]].wIsDoppleganger != 0)) {\n      g_characters[g_party_slot_to_char[src_group]].status = ST_EMPTY;\n    }\n  }\n  alive = find_last_active_member();\n  if (alive != 0) {\n    redraw_screen();\n    while( true ) {\n      for (src_group = 3; (0 < src_group && (g_monster_group_count[src_group] == 0));\n          src_group = src_group + -1) {\n      }\n      if (src_group == 0) break;\n      for (dst_group = 0; (dst_group != src_group && (g_monster_group_count[dst_group] != 0));\n          dst_group = dst_group + 1) {\n      }\n      if (dst_group == src_group) {\n        return 0;\n      }\n      pSrc = g_monster_hp + src_group * 100;\n      pDst = g_monster_hp + dst_group * 100;\n      for (n = 0; n < 100; n++) {\n        *pDst = *pSrc;\n        pSrc++;\n        pDst++;\n      }\n      g_monster_group_count[dst_group] = g_monster_group_count[src_group];\n      g_monster_group_type[dst_group] = g_monster_group_type[src_group];\n      g_monster_group_count[src_group] = 0;\n      g_monster_group_type[src_group] = 0;\n    }\n  }\n  return 0;\n}',
     '{\n  short src_group;\n  short dst_group;\n  short n;\n  byte *pDst;\n  byte *pSrc;\n  \n  if (((g_characters[g_party_slot_to_char[0]].status & ST_EMPTY) == 0) &&\n     ((((g_summon_expired != 0 ||\n        (g_characters[g_party_slot_to_char[0]].nHp_max == 0)) ||\n       ((g_characters[g_party_slot_to_char[0]].status & ST_DEAD) != 0)) ||\n      ((g_characters[g_party_slot_to_char[0]].status & ST_STONED) != 0)))) {\n    g_slot_protection[0] = 0;\n    g_slot_attr_bonus[0] = 0;\n    g_slot_weapon_bonus[0] = 0;\n    g_summon_expired = 0;\n    g_characters[g_party_slot_to_char[0]].status = ST_EMPTY;\n  }\n  for (src_group = 1; src_group < 7; src_group++) {\n    if (((g_characters[g_party_slot_to_char[src_group]].status &\n         (ST_PARALYSED|ST_STONED|ST_DEAD)) != 0) &&\n       (g_characters[g_party_slot_to_char[src_group]].wIsDoppleganger != 0)) {\n      g_characters[g_party_slot_to_char[src_group]].status = ST_EMPTY;\n    }\n  }\n  if ((find_last_active_member()) == 0) {\nnone:\n    return 0;\n  }\n  redraw_screen();\n  while( true ) {\n    for (src_group = 3; (0 < src_group && (g_monster_group_count[src_group] == 0));\n        src_group--) {\n    }\n    if (src_group == 0) goto none;\n    for (dst_group = 0; (dst_group != src_group && (g_monster_group_count[dst_group] != 0));\n        dst_group++) {\n    }\n    if (dst_group == src_group) goto none;\n    pDst = ((byte (*)[100])g_monster_hp)[dst_group];\n    pSrc = ((byte (*)[100])g_monster_hp)[src_group];\n    for (n = 0; n < 100; n++) {\n      *pDst++ = *pSrc++;\n    }\n    g_monster_group_count[dst_group] = g_monster_group_count[src_group];\n    g_monster_group_type[dst_group] = g_monster_group_type[src_group];\n    g_monster_group_count[src_group] = 0;\n    g_monster_group_type[src_group] = 0;\n  }\n}'),
    # draw_city_scene: the blit is fourteen plain *pDst++ = *pSrc++
    # longs riding a5 and a4, the palette zeroing bumps its index in
    # the subscript, and Setcolor reads the sky colour back from the
    # global it was just given.
    ('{\n  byte *pBits;\n  short i;\n  SCENE_ROW *pRow;\n  uint *pDst;\n  short colors [10];\n  \n  pRow = g_scene_buf;\n  pDst = (uint *)((long)g_screen_base + 0x968);\n  load_citytree(handle);\n  huffman_decompress(colors,20);\n  huffman_decompress(g_scene_buf,0x1340);\n  draw_icon_row();\n  for (i = 0; i < 9; i++) {\n    g_dungeon_palette[i] = 0;\n  }\n  mouse_visibility(FALSE);\n  for (i = 0; i < 88; i++) {\n    *pDst = *(uint *)pRow->pPlanes;\n    pDst[1] = *(uint *)(pRow->pPlanes + 4);\n    pDst[2] = *(uint *)(pRow->pPlanes + 8);\n    pDst[3] = *(uint *)(pRow->pPlanes + 0xc);\n    pDst[4] = *(uint *)(pRow->pPlanes + 0x10);\n    pDst[5] = *(uint *)(pRow->pPlanes + 0x14);\n    pDst[6] = *(uint *)(pRow->pPlanes + 0x18);\n    pDst[7] = *(uint *)(pRow->pPlanes + 0x1c);\n    pDst[8] = *(uint *)(pRow->pPlanes + 0x20);\n    pDst[9] = *(uint *)(pRow->pPlanes + 0x24);\n    pDst[10] = *(uint *)(pRow->pPlanes + 0x28);\n    pDst[0xb] = *(uint *)(pRow->pPlanes + 0x2c);\n    pBits = pRow->pPlanes;\n    pDst[0xc] = *(uint *)(pRow->pPlanes + 0x30);\n    pRow++;\n    pDst[0xd] = *(uint *)(pBits + 0x34);\n    pDst += 0x28;\n  }\n  mouse_visibility(TRUE);\n  g_dungeon_palette[0] = colors[0];\n  g_dungeon_palette[1] = colors[1];\n  g_dungeon_palette[2] = colors[2];\n  g_dungeon_palette[3] = colors[3];\n  g_dungeon_palette[4] = colors[4];\n  g_dungeon_palette[5] = colors[5];\n  g_dungeon_palette[6] = colors[6];\n  g_dungeon_palette[7] = colors[7];\n  g_dungeon_palette[8] = colors[8];\n  g_sky_colour = colors[9];\n                    /* short Setcolor(short colornum, short mixture)   [XBIOS $07] */\n  Setcolor(6, colors[9]);\n  g_view_flag = TRUE;\n}',
     '{\n  short i;\n  uint *pDst;\n  uint *pSrc;\n  short colors [10];\n  \n  pSrc = (uint *)g_scene_buf;\n  pDst = (uint *)((long)g_screen_base + 0x968);\n  load_citytree(handle);\n  huffman_decompress(colors,20);\n  huffman_decompress((char *)pSrc,0x1340);\n  draw_icon_row();\n  i = 0;\n  while (i < 9) {\n    g_dungeon_palette[i++] = 0;\n  }\n  mouse_visibility(FALSE);\n  for (i = 0; i < 88; i++) {\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    *pDst++ = *pSrc++;\n    pDst += 0x1a;\n  }\n  mouse_visibility(TRUE);\n  g_dungeon_palette[0] = colors[0];\n  g_dungeon_palette[1] = colors[1];\n  g_dungeon_palette[2] = colors[2];\n  g_dungeon_palette[3] = colors[3];\n  g_dungeon_palette[4] = colors[4];\n  g_dungeon_palette[5] = colors[5];\n  g_dungeon_palette[6] = colors[6];\n  g_dungeon_palette[7] = colors[7];\n  g_dungeon_palette[8] = colors[8];\n  g_sky_colour = colors[9];\n                    /* short Setcolor(short colornum, short mixture)   [XBIOS $07] */\n  Setcolor(6, g_sky_colour);\n  g_view_flag = TRUE;\n}'),
    # garths_shoppe: short, not void -- the night arm returns zero,
    # the exit arm just returns. width goes away: the sell result
    # reuses key, the gold width computes inline, and the stock
    # check compares bytes in place.
    ('{\n  uint value;\n  short party_slot;\n  BT_INPUT key;\n  short width;\n  \n  if (g_fNight) {\n    clear_requester();\n    print_string("\\nThe shoppe is closed at night.");\n    prompt_continue();\n    clear_requester();\n    return;\n  }\n  load_bpics(BPIC_GARTHS);\n  draw_picture_by_name("The Shoppe");\n  do {\n    do {\n      clear_requester();\n      print_string("Welcome to Garth\\\'s Equipment Shoppe, oh wealthy travellers!");\n      print_string("\\nWhich of you is interested in my fine wares?");\n      g_text_row = 10;\n      print_string("~\\n     (EXIT)   ");\n      set_valid_choices(0xb,0xb);\n      g_fMember_prompt = TRUE;\n      key = wait_for_input();\n      g_fMember_prompt = FALSE;\n      clear_valid_choices();\n      if ((key == INPUT_MENU_12) || (key == 0x45)) {\n        clear_requester();\n        return;\n      }\n    } while (((short)key < 0x31) || (0x36 < (short)key));\n    party_slot = key - 0x30;\n                    /* default -- the table\'s last entry, reached by exhausting the search,\n                       garth_menu_top\n                       The top of the per-member menu, and the table\'s default.\n                       \n                       Buy, Sell, Identify, Pool gold, Done are menu lines 5 to 9, but only the\n                       first\n                       four are in the table: \'D\' and menu line 9 are tested before the search and\n                       break\n                       out of the loop.  Anything else lands here and the menu is simply drawn\n                       again.\n                       The loop also ends if the chosen slot turns out to be empty. */\n    while ((g_characters[g_party_slot_to_char[party_slot]].status & ST_EMPTY)\n           == 0) {\n      clear_requester();\n      print_string("Greetings, ");\n      print_cast_list_entry(party_slot);\n      print_string(". Would you like to:");\n      g_text_row = 3;\n      print_string("\\nBuy an item.");\n      print_string("\\nSell an item.");\n      print_string("\\nIdentify item.");\n      print_string("\\nPool gold.");\n      print_string("\\nDone.");\n      print_string("\\n\\nYou have: ");\n      value = g_characters[g_party_slot_to_char[party_slot]].dwGold;\n      width = number_width(value);\n      print_number(value,width);\n      print_string(" gold.");\n      set_valid_choices(4,8);\n      g_fMember_prompt = TRUE;\n      key = wait_for_input();\n      g_fMember_prompt = FALSE;\n      clear_valid_choices();\n      if ((key == 0x44) || (key == INPUT_MENU_9)) break;\n      width = 0xe;\n      switch (key) {\n  case \'B\':\n  case INPUT_MENU_5:\n        buy_item(party_slot);\n        break;\n  case INPUT_S:\n  case INPUT_MENU_6:\n        width = sell_item(party_slot);\n        if (((width != 0) && (width != -1)) && (g_saved_items[width] != 0xff)) {\n          g_saved_items[width]++;\n        }\n        break;\n  case \'I\':\n  case INPUT_MENU_7:\n        identify_item(party_slot);\n        break;\n  case INPUT_P:\n  case INPUT_MENU_8:\n        pool_gold(party_slot);\n        break;\n  case INPUT_PARTY_1:\n  case INPUT_PARTY_2:\n  case INPUT_PARTY_3:\n  case INPUT_PARTY_4:\n  case INPUT_PARTY_5:\n  case INPUT_PARTY_6:\n        view_character(key - 0x30);\n        draw_picture_by_name("The Shoppe");\n        load_bpics(BPIC_GARTHS);\n      }\n    }\n  } while( true );\n}',
     '{\n  BT_INPUT key;\n  short party_slot;\n  uint value;\n  \n  if (g_fNight) {\n    clear_requester();\n    print_string("\\nThe shoppe is closed at night.");\n    prompt_continue();\n    clear_requester();\n    return 0;\n  }\n  load_bpics(BPIC_GARTHS);\n  draw_picture_by_name("The Shoppe");\n  do {\n    do {\n      clear_requester();\n      print_string("Welcome to Garth\\\'s Equipment Shoppe, oh wealthy travellers!");\n      print_string("\\nWhich of you is interested in my fine wares?");\n      g_text_row = 10;\n      print_string("~\\n     (EXIT)   ");\n      set_valid_choices(0xb,0xb);\n      g_fMember_prompt = TRUE;\n      key = wait_for_input();\n      g_fMember_prompt = FALSE;\n      clear_valid_choices();\n      if ((key == INPUT_MENU_12) || (key == 0x45)) goto shop_exit;\n    } while (((short)key < 0x31) || (0x36 < (short)key));\n    party_slot = (short)key - 0x30;\n                    /* default -- the table\'s last entry, reached by exhausting the search,\n                       garth_menu_top\n                       The top of the per-member menu, and the table\'s default.\n                       \n                       Buy, Sell, Identify, Pool gold, Done are menu lines 5 to 9, but only the\n                       first\n                       four are in the table: \'D\' and menu line 9 are tested before the search and\n                       break\n                       out of the loop.  Anything else lands here and the menu is simply drawn\n                       again.\n                       The loop also ends if the chosen slot turns out to be empty. */\n    while ((g_characters[g_party_slot_to_char[party_slot]].status & ST_EMPTY)\n           == 0) {\n      clear_requester();\n      print_string("Greetings, ");\n      print_cast_list_entry(party_slot);\n      print_string(". Would you like to:");\n      g_text_row = 3;\n      print_string("\\nBuy an item.");\n      print_string("\\nSell an item.");\n      print_string("\\nIdentify item.");\n      print_string("\\nPool gold.");\n      print_string("\\nDone.");\n      print_string("\\n\\nYou have: ");\n      value = g_characters[g_party_slot_to_char[party_slot]].dwGold;\n      print_number(value,number_width(value));\n      print_string(" gold.");\n      set_valid_choices(4,8);\n      g_fMember_prompt = TRUE;\n      key = wait_for_input();\n      g_fMember_prompt = FALSE;\n      clear_valid_choices();\n      if ((key == 0x44) || (key == INPUT_MENU_9)) break;\n      switch (key) {\n  case \'B\':\n  case INPUT_MENU_5:\n        buy_item(party_slot);\n        break;\n  case INPUT_S:\n  case INPUT_MENU_6:\n        key = sell_item(party_slot);\n        if (((key != 0) && (key != -1)) &&\n           (((char *)g_saved_items)[(short)key] != -1)) {\n          g_saved_items[(short)key]++;\n        }\n        break;\n  case \'I\':\n  case INPUT_MENU_7:\n        identify_item(party_slot);\n        break;\n  case INPUT_P:\n  case INPUT_MENU_8:\n        pool_gold(party_slot);\n        break;\n  case INPUT_PARTY_1:\n  case INPUT_PARTY_2:\n  case INPUT_PARTY_3:\n  case INPUT_PARTY_4:\n  case INPUT_PARTY_5:\n  case INPUT_PARTY_6:\n        view_character((short)key - 0x30);\n        draw_picture_by_name("The Shoppe");\n        load_bpics(BPIC_GARTHS);\n      }\n    }\n  } while( true );\nshop_exit:\n  clear_requester();\n}'),
    # main: the Malloc and Getrez tests ride their own calls, the
    # heap is carved with the bump pointer -- addi.l straight onto
    # the global -- and the final 1 is the TRUE still sitting in d0.
    ('  short res;\n  char ikbd_cmd [2];\n  short fhandle;\n  short i;\n  \n  ikbd_cmd[0] = 0x13;',
     '  short i;\n  short fhandle;\n  char ikbd_cmd [2];\n  \n  ikbd_cmd[0] = 0x13;'),
    ('  g_pHeap_next = Malloc(186000);\n  if (g_pHeap_next == (void *)0x0) {',
     '  if ((g_pHeap_next = Malloc(186000)) == (void *)0x0) {'),
    ('                    /* short Getrez(void)   [XBIOS $04] */\n  res = Getrez();\n  if (res != 0) {',
     '                    /* short Getrez(void)   [XBIOS $04] */\n  if ((short)(Getrez()) != 0) {'),
    ('  g_pHeap_base = g_pHeap_next;\n  g_pView_buf = (void *)((long)g_pHeap_next + 90000);\n  g_maze_data = (BT_MAZE *)((long)g_pHeap_next + 95320);\n  g_pChant_data = (void *)((long)g_pHeap_next + 97368);\n  *(long *)&g_pHeap_next += 124368;',
     '  g_pHeap_base = g_pHeap_next;\n  *(long *)&g_pHeap_next += 90000;\n  g_pView_buf = g_pHeap_next;\n  *(long *)&g_pHeap_next += 5320;\n  g_maze_data = (BT_MAZE *)g_pHeap_next;\n  *(long *)&g_pHeap_next += 2048;\n  g_pChant_data = g_pHeap_next;\n  *(long *)&g_pHeap_next += 27000;'),
    ('  linea_show_mouse();\n  g_fVbl_palette_enable = TRUE;\n  return 1;\n}',
     '  linea_show_mouse();\n  g_fVbl_palette_enable = TRUE;\n}'),
    # city_building_dispatch: cell is a char tested on its own
    # assignment, both messages print in place, the panels redraw
    # with a post-increment, every tower entry tests its own call,
    # and the developer's default lands last, holding the exit label.
    ('{\n  char *pcMsg;\n  byte cell;                      /* BT_BUILDING << 3 | wall bits */\n  uint roll;\n  BT_CITY_ACTION action;\n  BOOL16 entered;\n  BT_PANEL panel;\n  \n  cell = g_city_map[row][col];\n  if (((short)(char)cell & 0xf8U) == 0) {\n                    /* long Random(void)   [XBIOS $11] */\n    roll = Random();\n    if ((roll & 3) == 0) {\n      g_scripted_fight = 0;\n      g_fixed_encounter = 0;\n      action = combat_round();\n      if (action == CITY_PARTY_LOST) {\n        return CITY_PARTY_LOST;\n      }\n    }\n    load_bpics(BPIC_BUILDING_ALT);\n    draw_picture_by_name("Empty building");\n    clear_requester();\n    if ((col == 4) && ((row == 13 || (row == 14)))) {\n      pcMsg = "\\nSorry, friends, all the horses have been eaten by creatures!";\n    }\n    else {\n      pcMsg = "\\nYou\'re in an empty building.";\n    }\n    print_string(pcMsg);\nLAB_00021e92:\n    prompt_exit();\n    return CITY_STAY;\n  }\n  switch(cell >> 3) {\n  case BUILDING_EXIT_CITY:\n    return CITY_PARTY_LOST;\n  case BUILDING_TAVERN:\n                    /* code 2 -- the tavern, which gets the row and column. */\n    return tavern(row,col);\n  case BUILDING_GARTHS:\n                    /* code 3 -- Garth\'s Equipment Shoppe. */\n    garths_shoppe();\n    break;\n  case BUILDING_TEMPLE:\n                    /* code 4 -- a temple.  Redraws all five panels first, runs temple_healing, then\n                       shows again whichever panels still have turns left, because the temple\'s\n                       picture\n                       covers them. */\n    panel = PANEL_LIGHT;\n    while ((short)panel < 5) {\n      redraw_panel(panel);\n      panel += PANEL_LEVITATION;\n    }\n    temple_healing(row,col);\n    if (g_cLight_turns != \'\\0\') {\n      show_panel(PANEL_LIGHT);\n    }\n    if (g_cLevitation_turns != \'\\0\') {\n      show_panel(PANEL_LEVITATION);\n    }\n    if (g_cCompass_turns != \'\\0\') {\n      show_panel(PANEL_COMPASS);\n    }\n    if (g_cDetect_turns != \'\\0\') {\n      show_panel(PANEL_DETECT);\n    }\n    if (g_cArmor_turns != \'\\0\') {\n      show_panel(PANEL_ARMOR);\n    }\n    break;\n  case BUILDING_REVIEW_BOARD:\n                    /* code 5 -- the Review Board. */\n    review_board();\n    break;\n  default:\n                    /* codes 6 to 11, and anything past 21.\n                       \n                       Prints "I don\'t know. code == " and the number.  Six of the twenty-one slots\n                       in\n                       the table point here, so those codes were never used -- and a developer\'s\n                       message\n                       for them shipped in the retail binary. */\n    print_string("\\n\\nI don\\\'t know. code == ");\n    print_number((long)cell >> 3,2);\n    goto LAB_00021e92;\n  case BUILDING_GUARDIAN_STATUE:\n                    /* code 12 -- the guardian statue. */\n    return guardian_statue(row,col);\n  case BUILDING_IRON_GATE:\n                    /* code 13 -- the iron gate. */\n    return iron_gate(row,col);\n  case BUILDING_MAD_GOD:\n                    /* code 14 -- the Mad God\'s temple. */\n    entered = mad_god_temple();\n    goto LAB_00021e02;\n  case BUILDING_SEWER_ENTRANCE:\n                    /* code 15 -- down into the sewers. */\n    entered = sewer_entrance();\n    goto LAB_00021e02;\n  case BUILDING_TITLE:\n                    /* code 16 -- shows the title screen. */\n    show_title();\n    break;\n  case BUILDING_ROSCOES:\n                    /* code 17 -- Roscoe\'s Energy Emporium. */\n    roscoes_energy_emporium();\n    break;\n  case BUILDING_KYLEARANS_TOWER:\n                    /* code 18 -- Kylearan\'s Tower. */\n    entered = kylearans_tower_entry();\n    goto LAB_00021e02;\n  case BUILDING_HARKYNS_CASTLE:\n                    /* code 19 -- Harkyn\'s Castle. */\n    entered = harkyns_castle_entry();\n    goto LAB_00021e02;\n  case BUILDING_MANGARS_TOWER:\n                    /* code 20 -- Mangar\'s Tower. */\n    entered = mangars_tower_entry();\nLAB_00021e02:\n    if (entered != FALSE) {\n      return CITY_DUNGEON;\n    }\n    break;\n  case BUILDING_CITY_GATE:\n                    /* code 21 -- the city gate, which is always shut: it draws the picture and\n                       prints\n                       g_msg_building_shut. */\n    load_bpics(BPIC_BUILDING);\n    apply_time_of_day_color();\n    draw_picture_by_name("City Gate");\n    print_and_wait_continue(g_msg_building_shut);\n  }\n  return CITY_STAY;\n}',
     '{\n  byte cell;                      /* BT_BUILDING << 3 | wall bits */\n  BT_PANEL panel;\n  \n  if (((cell = (short)((char (*)[30])g_city_map)[row][col]) & 0xf8U) == 0) {\n                    /* long Random(void)   [XBIOS $11] */\n    if ((Random() & 3) == 0) {\n      g_scripted_fight = 0;\n      g_fixed_encounter = 0;\n      if ((combat_round()) == CITY_PARTY_LOST) {\n        return CITY_PARTY_LOST;\n      }\n    }\n    load_bpics(BPIC_BUILDING_ALT);\n    draw_picture_by_name("Empty building");\n    clear_requester();\n    print_string((col == 4) && ((row == 13 || (row == 14))) ?\n                 "\\nSorry, friends, all the horses have been eaten by creatures!" :\n                 "\\nYou\'re in an empty building.");\n    goto shown;\n  }\n  switch(cell >> 3) {\n  case BUILDING_EXIT_CITY:\n    return CITY_PARTY_LOST;\n  case BUILDING_TAVERN:\n                    /* code 2 -- the tavern, which gets the row and column. */\n    return tavern(row,col);\n  case BUILDING_GARTHS:\n                    /* code 3 -- Garth\'s Equipment Shoppe. */\n    garths_shoppe();\n    break;\n  case BUILDING_TEMPLE:\n                    /* code 4 -- a temple.  Redraws all five panels first, runs temple_healing, then\n                       shows again whichever panels still have turns left, because the temple\'s\n                       picture\n                       covers them. */\n    panel = PANEL_LIGHT;\n    while ((short)panel < 5) {\n      redraw_panel(panel++);\n    }\n    temple_healing(row,col);\n    if (g_cLight_turns != \'\\0\') {\n      show_panel(PANEL_LIGHT);\n    }\n    if (g_cLevitation_turns != \'\\0\') {\n      show_panel(PANEL_LEVITATION);\n    }\n    if (g_cCompass_turns != \'\\0\') {\n      show_panel(PANEL_COMPASS);\n    }\n    if (g_cDetect_turns != \'\\0\') {\n      show_panel(PANEL_DETECT);\n    }\n    if (g_cArmor_turns != \'\\0\') {\n      show_panel(PANEL_ARMOR);\n    }\n    break;\n  case BUILDING_REVIEW_BOARD:\n                    /* code 5 -- the Review Board. */\n    review_board();\n    break;\n  case BUILDING_GUARDIAN_STATUE:\n                    /* code 12 -- the guardian statue. */\n    return guardian_statue(row,col);\n  case BUILDING_IRON_GATE:\n                    /* code 13 -- the iron gate. */\n    return iron_gate(row,col);\n  case BUILDING_MAD_GOD:\n                    /* code 14 -- the Mad God\'s temple. */\n    if ((mad_god_temple()) != FALSE) {\n      return CITY_DUNGEON;\n    }\n    break;\n  case BUILDING_SEWER_ENTRANCE:\n                    /* code 15 -- down into the sewers. */\n    if ((sewer_entrance()) != FALSE) {\n      return CITY_DUNGEON;\n    }\n    break;\n  case BUILDING_TITLE:\n                    /* code 16 -- shows the title screen. */\n    show_title();\n    break;\n  case BUILDING_ROSCOES:\n                    /* code 17 -- Roscoe\'s Energy Emporium. */\n    roscoes_energy_emporium();\n    break;\n  case BUILDING_KYLEARANS_TOWER:\n                    /* code 18 -- Kylearan\'s Tower. */\n    if ((kylearans_tower_entry()) != FALSE) {\n      return CITY_DUNGEON;\n    }\n    break;\n  case BUILDING_HARKYNS_CASTLE:\n                    /* code 19 -- Harkyn\'s Castle. */\n    if ((harkyns_castle_entry()) != FALSE) {\n      return CITY_DUNGEON;\n    }\n    break;\n  case BUILDING_MANGARS_TOWER:\n                    /* code 20 -- Mangar\'s Tower. */\n    if ((mangars_tower_entry()) != FALSE) {\n      return CITY_DUNGEON;\n    }\n    break;\n  case BUILDING_CITY_GATE:\n                    /* code 21 -- the city gate, which is always shut: it draws the picture and\n                       prints\n                       g_msg_building_shut. */\n    load_bpics(BPIC_BUILDING);\n    apply_time_of_day_color();\n    draw_picture_by_name("City Gate");\n    print_and_wait_continue(g_msg_building_shut);\n    break;\n  default:\n                    /* codes 6 to 11, and anything past 21.\n                       \n                       Prints "I don\'t know. code == " and the number.  Six of the twenty-one slots\n                       in\n                       the table point here, so those codes were never used -- and a developer\'s\n                       message\n                       for them shipped in the retail binary. */\n    print_string("\\n\\nI don\\\'t know. code == ");\n    print_number((long)cell >> 3,2);\nshown:\n    prompt_exit();\n    return CITY_STAY;\n  }\n  return CITY_STAY;\n}'),
    # check_can_cast_spell: no locals at all -- the refusal leads and
    # carries the cancelled label, every call tests itself, the cost
    # check reads wSp < cost, and each spell arm ends with its own
    # blocked test for MWC to cross-jump.
    ('{\n  char *pcMsg;\n  short res;\n  BOOL16 ok;\n  \n  clear_requester();\n  if ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].status\n      & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0) {\n    res = msg_not_a_spellcaster(g_spell_caster_slot,1);\n    if ((res == -1) || (res = choose_spell_class(), res == 0)) goto LAB_0001182e;\n    if ((g_spell_flags[(short)g_spell_index] & 0x10) == 0) {\n      print_line_delay("\\nYou can only cast that in combat.");\n      return 0;\n    }\n    if (g_spell_cost[(short)g_spell_index] <=\n        g_characters[g_party_slot_to_char[g_spell_caster_slot]].wSp) {\n      g_random_target = g_spell_flags[(short)g_spell_index] & 7;\n      if (g_random_target < 4) {\n        clear_requester();\n        print_string("Use on:\\n");\n        ok = prompt_member_number(g_random_target);\n        if (ok == FALSE) goto LAB_0001182e;\n      }\n      clear_requester();\n      g_current_actor = g_random_target;\n      g_caster_slot = g_spell_caster_slot;\n      pick_party_member(g_spell_caster_slot);\n      if ((g_spell_index < SPELL_ITEM_SUMMON_THOR) || (SPELL_ITEM_SUMMON_MONGO_WAND < g_spell_index)\n         ) {\n        msg_spell_fizzles();\n        redraw_screen();\n      }\n      else {\n        monster_breath_attack();\n      }\n      if (g_spell_blocked == false) {\n        return 1;\n      }\n      return 0xff;\n    }\n    pcMsg = "\\nNot enough magic points.";\n  }\n  else {\n    print_string("\\n\\nSorry, ");\n    print_cast_list_entry(g_spell_caster_slot);\n    pcMsg = " is in no condition to cast a spell.";\n  }\n  print_line_delay(pcMsg);\nLAB_0001182e:\n  clear_requester();\n  return 0;\n}',
     '{\n  clear_requester();\n  if ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].status\n      & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0) {\n    print_string("\\n\\nSorry, ");\n    print_cast_list_entry(g_spell_caster_slot);\n    print_line_delay(" is in no condition to cast a spell.");\ncancelled:\n    clear_requester();\n    return 0;\n  }\n  if ((msg_not_a_spellcaster(g_spell_caster_slot,1)) == -1) goto cancelled;\n  if ((choose_spell_class()) == 0) goto cancelled;\n  if ((g_spell_flags[(short)g_spell_index] & 0x10) == 0) {\n    print_line_delay("\\nYou can only cast that in combat.");\n    return 0;\n  }\n  if (g_characters[g_party_slot_to_char[g_spell_caster_slot]].wSp <\n      g_spell_cost[(short)g_spell_index]) {\n    print_line_delay("\\nNot enough magic points.");\n    return 0;\n  }\n  g_random_target = g_spell_flags[(short)g_spell_index] & 7;\n  if (g_random_target < 4) {\n    clear_requester();\n    print_string("Use on:\\n");\n    if ((prompt_member_number(g_random_target)) == 0) goto cancelled;\n  }\n  clear_requester();\n  g_current_actor = g_random_target;\n  g_caster_slot = g_spell_caster_slot;\n  pick_party_member(g_spell_caster_slot);\n  if ((0x4e < g_spell_index) && (g_spell_index < 0x5a)) {\n    monster_breath_attack();\n    if (g_spell_blocked != 0) {\n      return 0xff;\n    }\n    return 1;\n  }\n  msg_spell_fizzles();\n  redraw_screen();\n  if (g_spell_blocked != 0) {\n    return 0xff;\n  }\n  return 1;\n}'),
    # compact_inventory: i leads in d7, the donor scan is a for from
    # i + 1 breaking on the first find -- no label -- and the walk
    # stops at 7 <= i.
    ("{\n  short at;\n  short i;\n  \n  i = 0;\n  do {\n                    /* The outer walk, slots 0 to 6.  Slot 7 is never examined as a hole, because\n                       there is nothing after it to pull down. */\n    if (6 < i) {\n      return;\n    }\n    at = i;\n    if (g_characters[g_party_slot_to_char[party_slot]].pItems[i] == 0) {\n      do {\n                    /* This slot is empty, so scan forward for the first one that is not. */\n        at++;\n        if (7 < at) goto compact_check_end;\n      } while (g_characters[g_party_slot_to_char[party_slot]].pItems[at] == 0);\n                    /* Move the donor's whole word down, flags and all, and blank the slot it came\n                       from. */\n      g_characters[g_party_slot_to_char[party_slot]].pItems[i] =\n           g_characters[g_party_slot_to_char[party_slot]].pItems[at];\n      g_characters[g_party_slot_to_char[party_slot]].pItems[at] = 0;\ncompact_check_end:\n                    /* If the forward scan ran off the end the rest of the inventory is empty and\n                       there is nothing left to do, so the whole thing stops here rather than\n                       walking the remaining slots. */\n      if (at == 8) {\n        return;\n      }\n    }\n    i++;\n  } while( true );\n}",
     "{\n  short i;\n  short at;\n  \n  i = 0;\n  do {\n                    /* The outer walk, slots 0 to 6.  Slot 7 is never examined as a hole, because\n                       there is nothing after it to pull down. */\n    if (7 <= i) {\n      return;\n    }\n    if (g_characters[g_party_slot_to_char[party_slot]].pItems[i] == 0) {\n                    /* This slot is empty, so scan forward for the first one that is not. */\n      for (at = i + 1; at < 8; at++) {\n        if (g_characters[g_party_slot_to_char[party_slot]].pItems[at] != 0) {\n                    /* Move the donor's whole word down, flags and all, and blank the slot it came\n                       from. */\n          g_characters[g_party_slot_to_char[party_slot]].pItems[i] =\n               g_characters[g_party_slot_to_char[party_slot]].pItems[at];\n          g_characters[g_party_slot_to_char[party_slot]].pItems[at] = 0;\n          break;\n        }\n      }\n                    /* If the forward scan ran off the end the rest of the inventory is empty and\n                       there is nothing left to do, so the whole thing stops here rather than\n                       walking the remaining slots. */\n      if (at == 8) {\n        return;\n      }\n    }\n    i++;\n  } while( true );\n}"),
    # load_party_roster: one 120-byte buffer, a word handle and the
    # slot -- the seek offset reads bSlot through a char pointer, the
    # name offset is a short muls, and both calls test themselves.
    ('{\n  /* acStackY_8807c, auStackY_8806c: not a local, a stack address the decompiler\n     could not place.  See gen_c.py. */\n  short handle;\n  long res;\n  uint found;\n  short handle_00;\n  short mode;\n  short slot;\n  /* One 120-byte buffer the decompiler split in two.  The reads below index\n     names past its own end and on into types, so they have to stay\n     contiguous and in this order -- fp-$7C and fp-$6C in the original. */\n  char names [120];\n  byte *types = (byte *)names + 16;\n  \n  redraw_screen();\n  handle = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);\n  mode = 0;\n  handle_00 = handle;\n  res = ((long)(short)(char)entry->bSlot) * 100;\n                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */\n  Fseek(res, handle_00, mode);\n  slot = 1;\n  while ((slot < 7 &&\n         ((g_characters[g_party_slot_to_char[6]].status & ST_EMPTY) != 0))) {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    res = Fread(handle, 0x10, names + (long)slot * 0x11);\n    if ((res != 0x10) || (names[(long)slot * 0x11] == \'\\0\')) break;\n    types[slot * 0x11] = 1;\n    found = find_party_member_by_name(names + slot * 0x11);\n    if ((short)found == 0) {\n      load_member_from_disk(names + slot * 0x11,6);\n    }\n    slot++;\n  }\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(handle);\n}',
     '{\n  /* acStackY_8807c, auStackY_8806c: not a local, a stack address the decompiler\n     could not place.  See gen_c.py.  The name buffer is 120 bytes; the type\n     bytes live 16 past each name, still inside it -- fp-$78 in the original. */\n  char names [120];\n  short handle;\n  short slot;\n  \n  redraw_screen();\n  handle = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);\n                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */\n  Fseek((long)*(char *)&entry->bSlot * 100, handle, 0);\n  slot = 1;\n  while ((slot < 7 &&\n         ((g_characters[g_party_slot_to_char[6]].status & ST_EMPTY) != 0))) {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    if ((Fread(handle, 0x10, ((char (*)[17])names)[slot]) != 0x10) ||\n       (((char (*)[17])names)[slot][0] == \'\\0\')) break;\n    ((char (*)[17])names)[slot][16] = 1;\n    if ((find_party_member_by_name(((char (*)[17])names)[slot])) == 0) {\n      load_member_from_disk(((char (*)[17])names)[slot],6);\n    }\n    slot++;\n  }\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(handle);\n}'),
    # sample_city_view: flat char reads off g_city_map -- the column
    # rides d3 across the row's lmul call, the centre copies memory
    # to memory, and the two near masks are andi.b in place.
    ('{\n  short dcol;\n  short drow;\n  short i;\n  \n  dcol = 0;\n  drow = 0;\n  for (i = 0; i < 5; i++) {\n    g_city_view[i][0] =\n         g_city_map[drow + side_dy + g_city_row][g_city_col + side_dx + dcol] & 7;\n    g_city_view[i][1] = g_city_map[drow + g_city_row][g_city_col + dcol];\n    g_city_view[i][2] =\n         g_city_map[drow + (g_city_row - side_dy)][dcol + g_city_col - side_dx] & 7;\n    drow += fwd_dy;\n    dcol += fwd_dx;\n  }\n  g_city_view[2][1] = g_city_view[2][1] & 7;\n  g_city_view[3][1] = g_city_view[3][1] & 7;\n}',
     '{\n  short i;\n  short drow;\n  short dcol;\n  \n  dcol = 0;\n  drow = 0;\n  for (i = 0; i < 5; i++) {\n    g_city_view[i][0] =\n         ((char (*)[30])g_city_map)[g_city_row + side_dy + drow]\n                                   [g_city_col + side_dx + dcol] & 7;\n    g_city_view[i][1] =\n         ((char (*)[30])g_city_map)[g_city_row + drow][g_city_col + dcol];\n    g_city_view[i][2] =\n         ((char (*)[30])g_city_map)[g_city_row - side_dy + drow]\n                                   [dcol + (g_city_col - side_dx)] & 7;\n    drow += fwd_dy;\n    dcol += fwd_dx;\n  }\n  g_city_view[2][1] &= 7;\n  g_city_view[3][1] &= 7;\n}'),
    # huffman_decompress: everything lives in registers -- count in
    # d7, done/mask/bits in d6/d5/d4, the node walk in a5, the bit
    # pointer in a4, the buffer end in a3. The right arm leads, the
    # shifted mask tests its own store, and dest walks as a char*.
    ('{\n  byte *pEnd;\n  long res;\n  BOOL16 retry;\n  byte bits;\n  byte mask;\n  long done;\n  byte *pAt;\n  HUFF_NODE *pNode;\n  \n  pEnd = g_res.pBuf_end;\n  bits = *g_res.pBit_pos;\n  done = 0;\n  pAt = g_res.pBit_pos;\n  mask = g_res.bBit_mask;\n  do {\n    if (count == done) {\n      g_res.bBit_mask = mask;\n      g_res.pBit_pos = pAt;\n      return (short)done;\n    }\n    pNode = &g_huff_root;\n    while (pNode->pLeft != (void *)0x0) {\n      if (pAt == pEnd) {\n        do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n          res = Fread(g_res.nFhandle, g_res.nRead_size, g_res.pBuf_start);\n          if (0 <= res) break;\n          retry = disk_error_retry();\n        } while (retry == FALSE);\n        mask = 0x80;\n        bits = *g_res.pBuf_start;\n        pAt = g_res.pBuf_start;\n      }\n      if ((bits & mask) == 0) {\n        pNode = pNode->pLeft;\n      }\n      else {\n        pNode = pNode->pRight;\n      }\n      mask = mask >> 1;\n      if (mask == 0) {\n        mask = 0x80;\n        pAt++;\n        bits = *pAt;\n      }\n    }\n    *(char *)dest = (char)pNode->nValue;\n    done++;\n    dest = (void *)((long)dest + 1);\n  } while( true );\n}',
     '{\n  long done;\n  byte mask;\n  byte bits;\n  HUFF_NODE *pNode;\n  byte *pAt;\n  byte *pEnd;\n  \n  mask = g_res.bBit_mask;\n  pAt = g_res.pBit_pos;\n  bits = *pAt;\n  pEnd = g_res.pBuf_end;\n  done = 0;\n  while (done != count) {\n    pNode = &g_huff_root;\n    while (pNode->pLeft != (void *)0x0) {\n      if (pAt == pEnd) {\n        do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n          if (0 <= Fread(g_res.nFhandle, g_res.nRead_size, g_res.pBuf_start)) break;\n        } while (disk_error_retry() == FALSE);\n        mask = 0x80;\n        pAt = g_res.pBuf_start;\n        bits = *pAt;\n      }\n      if ((mask & (bits)) != 0) {\n        pNode = pNode->pRight;\n      }\n      else {\n        pNode = pNode->pLeft;\n      }\n      if ((mask = mask >> 1) == 0) {\n        mask = 0x80;\n        pAt++;\n        bits = *pAt;\n      }\n    }\n    *dest++ = pNode->nValue;\n    done++;\n  }\n  g_res.bBit_mask = mask;\n  g_res.pBit_pos = pAt;\n  return (short)done;\n}'),
    # format_item_name: the type arm leads and pushes its pointer
    # straight into the shared print call -- no s -- the copy index
    # rides d7, and the tilde lands after the name pointer.
    ('{\n  /* acStackY_802c: not a local, a stack address the decompiler\n     could not place.  See gen_c.py. */\n  short i;\n  char *s;\n  char *pName;\n  char str [40];\n  \n  if ((item & 0xff) != 0) {\n    if ((item & 0x4000) == 0) {\n                    /* Bit 14 clear: build the real name in a 40-byte stack buffer, \'~\' first. */\n      if ((item & 0xff) == 0) {\n        return;\n      }\n      str[0] = \'~\';\n      pName = g_item_name_ptrs[(short)(item & 0xff)];\n                    /* The copy: stops at the name\'s NUL or when i passes width, whichever comes\n                       first, so a long name is truncated to fit the column.\n                       \n                       The bound is one character looser than the buffer.  str[0] holds the \'~\', the\n                       loop may write str[1] to str[width], and the terminator goes at str[width +\n                       1] -- width + 2 bytes in a 40-byte buffer, while print_item_line_short passes\n                       width = 0x28.  A 40-character item name would put its last byte and the NUL\n                       over the saved A6.  It cannot happen with the shipped data: the longest name\n                       in the table is "Leather Armor", 13 characters, and both callers pass the\n                       same 0x28. */\n      for (i = 1; (*pName != \'\\0\' && (i <= width)); i++) {\n        str[i] = *pName;\n        pName++;\n      }\n      str[i] = \'\\0\';\n      s = str;\n    }\n    else {\n                    /* Bit 14 set: print the item\'s *type* name instead of its own --\n                       g_item_type_name_ptrs indexed by g_item_type_by_id masked to four bits, so an\n                       unidentified magic sword reads as "Weapon".  This branch does not prepend the\n                       \'~\'. */\n      s = g_item_type_name_ptrs[g_item_type_by_id[(short)(item & 0xff)] & 0xf];\n    }\n                    /* print_string, reached by both paths -- the built buffer, or the type name\n                       straight from the table. */\n    print_string(s);\n  }\n                    /* An empty slot prints nothing.  The low byte is tested twice, here and again\n                       inside the identified branch, which is dead the second time. */\n}',
     '{\n  short i;\n  char str [40];\n  char *pName;\n  \n  /* acStackY_802c: not a local, a stack address the decompiler\n     could not place.  See gen_c.py. */\n  if ((item & 0xff) != 0) {\n    if ((item & 0x4000) != 0) {\n                    /* Bit 14 set: print the item\'s *type* name instead of its own --\n                       g_item_type_name_ptrs indexed by g_item_type_by_id masked to four bits, so an\n                       unidentified magic sword reads as "Weapon".  This branch does not prepend the\n                       \'~\'. */\n      print_string(g_item_type_name_ptrs[g_item_type_by_id[(short)(item & 0xff)] & 0xf]);\n    }\n    else {\n                    /* Bit 14 clear: build the real name in a 40-byte stack buffer, \'~\' first. */\n      if ((item & 0xff) == 0) {\n        return;\n      }\n      pName = g_item_name_ptrs[(short)(item & 0xff)];\n      str[0] = \'~\';\n                    /* The copy: stops at the name\'s NUL or when i passes width, whichever comes\n                       first, so a long name is truncated to fit the column.\n                       \n                       The bound is one character looser than the buffer.  str[0] holds the \'~\', the\n                       loop may write str[1] to str[width], and the terminator goes at str[width +\n                       1] -- width + 2 bytes in a 40-byte buffer, while print_item_line_short passes\n                       width = 0x28.  A 40-character item name would put its last byte and the NUL\n                       over the saved A6.  It cannot happen with the shipped data: the longest name\n                       in the table is "Leather Armor", 13 characters, and both callers pass the\n                       same 0x28. */\n      for (i = 1; (*pName != \'\\0\' && (i <= width)); i++) {\n        str[i] = *pName++;\n      }\n      str[i] = \'\\0\';\n                    /* print_string, reached by both paths -- the built buffer, or the type name\n                       straight from the table. */\n      print_string(str);\n    }\n  }\n                    /* An empty slot prints nothing.  The low byte is tested twice, here and again\n                       inside the identified branch, which is dead the second time. */\n}'),
    # lookup_spell_by_code: one walker in a5 -- the marker arms are a
    # plain else-if ladder storing the level, never restoring it, and
    # the code compare backs the walker up one and reads through
    # (a5)+ against unsigned input text.
    ('{\n  BOOL8 match;\n  byte *pNext;\n  byte b;\n  byte *pEntry;\n  \n  g_spell_index = SPELL_C_MAFL;\n  pNext = g_spell_code_table;\n  b = g_bSpell_level_req;\n  while( true ) {\n    do {\n      while( true ) {\n        g_bSpell_level_req = b;\n        pEntry = pNext;\n        b = *pEntry;\n        if (b == 0) {\n          return FALSE;\n        }\n        pNext = pEntry + 1;\n        if (b < 0xf0) break;\n        g_magic_class = b & 3;\n        b = g_bSpell_level_req;\n      }\n    } while (b < 8);\n    match = true;\n    for (b = 0; b < 4; b++) {\n      if (g_pInput_text[(short)b] != *pEntry) {\n        match = false;\n      }\n      pEntry++;\n    }\n    if (match) break;\n    g_spell_index += SPELL_C_ARFI;\n    pNext = pEntry;\n    b = g_bSpell_level_req;\n  }\n  return TRUE;\n}',
     '{\n  byte b;\n  byte i;\n  BOOL8 match;\n  byte *pNext;\n  \n  pNext = g_spell_code_table;\n  g_spell_index = SPELL_C_MAFL;\n  while( true ) {\n    b = *pNext++;\n    if (b == 0) {\n      return FALSE;\n    }\n    if (0xf0 <= b) {\n      g_magic_class = b & 3;\n    }\n    else if (b < 8) {\n      g_bSpell_level_req = b;\n    }\n    else {\n      match = true;\n      pNext--;\n      for (i = 0; i <= 3; i++) {\n        if (((byte *)g_pInput_text)[(short)i] != *pNext++) {\n          match = false;\n        }\n      }\n      if (match) {\n        return TRUE;\n      }\n      g_spell_index += SPELL_C_ARFI;\n    }\n  }\n}'),
    # eye_statue_teleport: the socket search is a plain for-break,
    # the statue block follows the loop -- no label, no result --
    # and the two ones ride a single moveq through a chain.
    ('{\n  short result;\n  short i;\n  \n  clear_requester();\n  print_string("An Eye levitates from ");\n  pick_party_member(g_current_actor);\n  print_line_delay(" and goes into the statue\\\'s empty socket.");\n  print_and_wait_continue("\\n\\nThe statue comes to life!\\n\\n");\n  i = 0;\n  do {\n    if (7 < i) {\nLAB_00029f42:\n      g_monster_group_type[0] = 0x71;\n      g_monster_group_count[0] = 1;\n      g_fixed_encounter = 1;\n      g_group_count = 0;\n      result = combat_round();\n      if (result == 0xff) {\n        result = 0xff;\n      }\n      else if (g_combat_over == 0) {\n        clear_requester();\n        print_line_delay("You are being teleported!");\n        g_city_row = 2;\n        g_city_col = 28;\n        result = 5;\n      }\n      else {\n        result = 6;\n      }\n      return result;\n    }\n    if ((g_characters[g_party_slot_to_char[g_current_actor]].pItems[i]\n        & 0xff) == 0x77) {\n      g_characters[g_party_slot_to_char[g_current_actor]].pItems[i] =\n           0;\n      compact_inventory(g_current_actor);\n      goto LAB_00029f42;\n    }\n    i++;\n  } while( true );\n}',
     '{\n  short i;\n  \n  clear_requester();\n  print_string("An Eye levitates from ");\n  pick_party_member(g_current_actor);\n  print_line_delay(" and goes into the statue\\\'s empty socket.");\n  print_and_wait_continue("\\n\\nThe statue comes to life!\\n\\n");\n  for (i = 0; i < 8; i++) {\n    if ((g_characters[g_party_slot_to_char[g_current_actor]].pItems[i]\n        & 0xff) == 0x77) {\n      g_characters[g_party_slot_to_char[g_current_actor]].pItems[i] =\n           0;\n      compact_inventory(g_current_actor);\n      break;\n    }\n  }\n  g_monster_group_type[0] = 0x71;\n  g_fixed_encounter = g_monster_group_count[0] = 1;\n  g_group_count = 0;\n  if ((combat_round()) == 0xff) {\n    return 0xff;\n  }\n  if (g_combat_over != 0) {\n    return 6;\n  }\n  clear_requester();\n  print_line_delay("You are being teleported!");\n  g_city_row = 2;\n  g_city_col = 28;\n  return 5;\n}'),
    # load_font: the handle is a word, every read and retry tests its
    # own call, and the checksum walks ride d7 and a5 -- counter
    # bumped at the top of the loop, pointer through (a5)+.
    ('{\n  long res;\n  BOOL16 retry;\n  short i;\n  byte *pFont;\n  \n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n  res = Fopen("font.bin", 2);\n  i = (short)res;\n  do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    res = Fread(i, 0x58, &g_game_font);\n    if (0 <= res) break;\n    retry = disk_error_retry();\n  } while (retry == FALSE);\n  do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    res = Fread(i, 0x580, g_font_data);\n    if (0 <= res) break;\n    retry = disk_error_retry();\n  } while (retry == FALSE);\n  do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    res = Fread(i, 0x1c0, g_font_offsets);\n    if (0 <= res) break;\n    retry = disk_error_retry();\n  } while (retry == FALSE);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(i);\n  g_game_font.pDat_table = (ushort *)g_font_data;\n  g_game_font.pOff_table = (ushort *)g_font_offsets;\n  pFont = g_font_data;\n  for (i = 0; i < 0x580; i++) {\n    g_font_checksum += (uint)*pFont;\n    pFont++;\n  }\n  pFont = (byte *)g_font_offsets;\n  for (i = 0; i < 0xe0; i++) {\n    g_font_checksum += (uint)*pFont;\n    pFont++;\n  }\n  pFont = g_icons_data;\n  for (i = 0; i < 0x1cfc; i++) {\n    g_font_checksum += (uint)*pFont;\n    pFont++;\n  }\n}',
     '{\n  short i;\n  byte *pFont;\n  short handle;\n  \n                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */\n  handle = Fopen("font.bin", 2);\n  do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    if (0 <= Fread(handle, 0x58, &g_game_font)) break;\n  } while (disk_error_retry() == FALSE);\n  do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    if (0 <= Fread(handle, 0x580, g_font_data)) break;\n  } while (disk_error_retry() == FALSE);\n  do {\n                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */\n    if (0 <= Fread(handle, 0x1c0, g_font_offsets)) break;\n  } while (disk_error_retry() == FALSE);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n  Fclose(handle);\n  g_game_font.pDat_table = (ushort *)g_font_data;\n  g_game_font.pOff_table = (ushort *)g_font_offsets;\n  pFont = g_font_data;\n  i = 0;\n  while (i < 0x580) {\n    i++;\n    g_font_checksum += (uint)*pFont++;\n  }\n  pFont = (byte *)g_font_offsets;\n  i = 0;\n  while (i < 0xe0) {\n    i++;\n    g_font_checksum += (uint)*pFont++;\n  }\n  pFont = g_icons_data;\n  i = 0;\n  while (i < 0x1cfc) {\n    i++;\n    g_font_checksum += (uint)*pFont++;\n  }\n}'),
    # save_member_to_disk: short, not void -- the empty slot returns
    # zero inline. Both lookups test their own assignment, the found
    # arm passes bSlot straight to the writer, and MWC merges the
    # write tails and the two message tails -- no pcMsg, no goto.
    ('{\n  char *pcMsg;\n  BT_DIRENT *pFound;\n  short slot;\n  short handle;\n  \n  if ((ch->status & ST_EMPTY) != 0) {\n    return;\n  }\n  pFound = find_dir_entry_by_name(name);\n  if (pFound == (BT_DIRENT *)0x0) {\n    ((BT_DIRENT *)name)->type = DIRENT_CHARACTER;\n    slot = read_name_list((BT_DIRENT *)name);\n    if (-1 < slot) {\n      handle = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);\n      goto LAB_0001c1fa;\n    }\n    clear_requester();\n    pcMsg = "No room left";\n  }\n  else {\n    if (pFound->type == DIRENT_CHARACTER) {\n      handle = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);\n      slot = (short)(char)pFound->bSlot;\nLAB_0001c1fa:\n      ((long (*)())g_pfnWrite_record)(handle,slot,ch);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n      Fclose(handle);\n      return;\n    }\n    clear_requester();\n    pcMsg = "\\n\\nSame name as party";\n  }\n  print_and_wait_continue(pcMsg);\n}',
     '{\n  short slot;\n  short handle;\n  BT_DIRENT *pFound;\n  \n  if ((ch->status & ST_EMPTY) != 0) {\n    return 0;\n  }\n  if ((pFound = find_dir_entry_by_name(name)) != (BT_DIRENT *)0x0) {\n    if (pFound->type == DIRENT_CHARACTER) {\n      handle = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);\n      ((long (*)())g_pfnWrite_record)(handle,*(char *)&pFound->bSlot,ch);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n      Fclose(handle);\n      return;\n    }\n    clear_requester();\n    print_and_wait_continue("\\n\\nSame name as party");\n  }\n  else {\n    ((BT_DIRENT *)name)->type = DIRENT_CHARACTER;\n    if (0 <= (slot = read_name_list((BT_DIRENT *)name))) {\n      handle = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);\n      ((long (*)())g_pfnWrite_record)(handle,slot,ch);\n                    /* long Fclose(short handle)   [GEMDOS $3E] */\n      Fclose(handle);\n      return;\n    }\n    clear_requester();\n    print_and_wait_continue("No room left");\n  }\n}'),
    # roll_dice: the array leads the frame, and each roll lands in
    # one chained statement -- the slot's address rides a3 across
    # the Random call, the total takes the value straight off d0.
    ('{\n  /* asStackY_10194: not a local, a stack address the decompiler\n     could not place.  See gen_c.py. */\n  long divisor;\n  uint rand;\n  long roll;\n  short value;\n  short lowest;\n  short j;\n  short i;\n  short diceValue;\n  short rolls [200];\n  \n  diceValue = 0;\n  if (199 < sides) {\n    sides = 199;\n  }\n  for (i = 0; i < sides; i++) {\n    divisor = (long)count;\n                    /* long Random(void)   [XBIOS $11] */\n    rand = Random();\n    roll = (rand & 0x7fff) % divisor;\n    value = (short)roll + 1;\n    rolls[i] = value;\n    diceValue += value;\n  }\n  for (j = 0; j < bonus; j++) {\n    lowest = 0;\n    for (i = 1; i < sides; i++) {\n      if (rolls[i] < rolls[lowest]) {\n        lowest = i;\n      }\n    }\n    diceValue -= rolls[lowest];\n    rolls[lowest] = 0xff;\n  }\n  return diceValue;\n}',
     '{\n  /* asStackY_10194: not a local, a stack address the decompiler\n     could not place.  See gen_c.py. */\n  short rolls [200];\n  short diceValue;\n  short i;\n  short j;\n  short lowest;\n  long divisor;\n  uint rand;\n  \n  diceValue = 0;\n  if (199 < sides) {\n    sides = 199;\n  }\n  for (i = 0; i < sides; i++) {\n    divisor = (long)count;\n                    /* long Random(void)   [XBIOS $11] */\n    rand = Random();\n    diceValue += rolls[i] = (rand & 0x7fff) % divisor + 1;\n  }\n  for (j = 0; j < bonus; j++) {\n    lowest = 0;\n    for (i = 1; i < sides; i++) {\n      if (rolls[i] < rolls[lowest]) {\n        lowest = i;\n      }\n    }\n    diceValue -= rolls[lowest];\n    rolls[lowest] = 0xff;\n  }\n  return diceValue;\n}'),
    # format_number: no digit or ok local -- the remainder rides d0
    # long into its store through a3, the digit arm leads, at - 1 is
    # a subq, and the overflow test is an || returning inline.
    ("{\n  long digit;\n  BOOL16 ok;\n  char pad;\n  long at;\n  \n  pad = ' ';\n  if (width == 0) {\n    width = number_width(value);\n  }\n  if (value < 0) {\n    value = -value;\n    pad = '-';\n  }\n  if (terminate != 0) {\n    buf[width] = '\\0';\n  }\n  digit = value % 10;\n  buf[(short)(width + -1)] = (char)digit + '0';\n  for (at = (long)(short)(width + -1); 0 < at; at--) {\n    value = value / 10;\n    if (value == 0) {\n      buf[at + -1] = pad;\n      pad = ' ';\n    }\n    else {\n      digit = value % 10;\n      buf[at + -1] = (char)digit + '0';\n    }\n  }\n  if ((value < 10) && (pad != '-')) {\n    ok = FALSE;\n  }\n  else {\n    for (at = 0; at < width; at++) {\n      *buf = '*';\n      buf++;\n    }\n    ok = TRUE;\n  }\n  return ok;\n}",
     "{\n  long at;\n  char pad;\n  \n  pad = ' ';\n  if (width == 0) {\n    width = number_width(value);\n  }\n  if (value < 0) {\n    value = -value;\n    pad = '-';\n  }\n  if (terminate != 0) {\n    buf[width] = '\\0';\n  }\n  buf[(short)(width + -1)] = value % 10 + '0';\n  for (at = (long)(short)(width + -1); 0 < at; at--) {\n    value = value / 10;\n    if (value != 0) {\n      buf[at - 1] = value % 10 + '0';\n    }\n    else {\n      buf[at - 1] = pad;\n      pad = ' ';\n    }\n  }\n  if ((10 <= value) || (pad == '-')) {\n    for (at = 0; at < width; at++) {\n      *buf++ = '*';\n    }\n    return TRUE;\n  }\n  return FALSE;\n}"),
    # msg_not_a_spellcaster: the refusal leads under a negated class
    # chain and returns -1 inline; each arm reads its level straight
    # into the local -- no pLevel -- and MWC merges the deref tails.
    ('{\n  ushort level;\n  ushort *pLevel;\n  \n  if ((((g_characters[g_party_slot_to_char[a1]].cls == CLASS_CONJURER) ||\n       (g_characters[g_party_slot_to_char[a1]].cls == CLASS_MAGICIAN)) ||\n      (g_characters[g_party_slot_to_char[a1]].cls == CLASS_SORCERER)) ||\n     (g_characters[g_party_slot_to_char[a1]].cls == CLASS_WIZARD)) {\n    if (g_characters[g_party_slot_to_char[a1]].cls == CLASS_CONJURER) {\n      pLevel = g_characters[g_party_slot_to_char[a1]].pSpell_level + 1;\n    }\n    else if (g_characters[g_party_slot_to_char[a1]].cls == CLASS_MAGICIAN) {\n      pLevel = g_characters[g_party_slot_to_char[a1]].pSpell_level + 2;\n    }\n    else if (g_characters[g_party_slot_to_char[a1]].cls == CLASS_SORCERER) {\n      pLevel = g_characters[g_party_slot_to_char[a1]].pSpell_level;\n    }\n    else {\n      pLevel = g_characters[g_party_slot_to_char[a1]].pSpell_level + 3;\n    }\n    level = *pLevel;\n  }\n  else {\n    if (a2 != 0) {\n      clear_requester();\n      print_line_delay("\\n\\nThou art not a spell caster!\\n");\n    }\n    level = 0xffff;\n  }\n  return level;\n}',
     '{\n  ushort level;\n  \n  if ((((g_characters[g_party_slot_to_char[a1]].cls != CLASS_CONJURER) &&\n       (g_characters[g_party_slot_to_char[a1]].cls != CLASS_MAGICIAN)) &&\n      (g_characters[g_party_slot_to_char[a1]].cls != CLASS_SORCERER)) &&\n     (g_characters[g_party_slot_to_char[a1]].cls != CLASS_WIZARD)) {\n    if (a2 != 0) {\n      clear_requester();\n      print_line_delay("\\n\\nThou art not a spell caster!\\n");\n    }\n    return 0xffff;\n  }\n  if (g_characters[g_party_slot_to_char[a1]].cls == CLASS_CONJURER) {\n    level = g_characters[g_party_slot_to_char[a1]].pSpell_level[1];\n  }\n  else if (g_characters[g_party_slot_to_char[a1]].cls == CLASS_MAGICIAN) {\n    level = g_characters[g_party_slot_to_char[a1]].pSpell_level[2];\n  }\n  else if (g_characters[g_party_slot_to_char[a1]].cls == CLASS_SORCERER) {\n    level = g_characters[g_party_slot_to_char[a1]].pSpell_level[0];\n  }\n  else {\n    level = g_characters[g_party_slot_to_char[a1]].pSpell_level[3];\n  }\n  return level;\n}'),
    # give_item_to: the key window runs 0x31..0x36 inclusive, every
    # offset subtracts off a signed key, the add tests its own call
    # with the hand-over arm first, and added goes away.
    ('{\n  BT_INPUT key;\n  BOOL16 added;\n  \n  clear_requester();\n  print_string("\\nWho does ");\n  print_cast_list_entry(from_slot);\n  print_string(" want to give the ");\n  print_item_name(g_characters[g_party_slot_to_char[(short)from_slot]].pItems\n                  [item_index]);\n  print_string(" to?");\n  g_fMember_prompt = TRUE;\n  g_text_row = 10;\n  print_string("~\\n    (CANCEL)");\n  set_valid_choices(0xb,0xb);\n  key = wait_for_input();\n  clear_valid_choices();\n  g_fMember_prompt = FALSE;\n                    /* Four tests on the key: it must be \'1\' to \'6\', it must not be the giver\'s own\n                       slot, and that member must not be empty.  A failed test simply falls out --\n                       the item stays put and nothing is said. */\n  if ((((0x30 < (short)key) && ((short)key < 0x37)) && ((BT_INPUT)(key - 0x30) != from_slot))\n     && ((g_characters[g_party_slot_to_char[(short)(key - 0x30)]].status & ST_EMPTY\n         ) == 0)) {\n                    /* add_item_to_inventory on the recipient, passing the whole inventory word.\n                       Note the order: the item is offered before it is taken away, so a full\n                       recipient costs nothing. */\n    added = add_item_to_inventory\n                      (key - 0x30,\n                       g_characters[g_party_slot_to_char[(short)from_slot]].pItems\n                       [item_index]);\n    if (added == FALSE) {\n                    /* " has no room for that item!" -- the recipient\'s eight slots are full. */\n      clear_requester();\n      print_cast_list_entry(key - 0x30);\n      print_string(" has no room for that item!");\n      scroll_delay(6);\n    }\n    else {\n                    /* It went in, so take it off the giver: unequip_item first (which is what stops\n                       a song if the giver was a bard handing over their last instrument), then\n                       clear the slot and compact_inventory to close the gap. */\n      unequip_item(item_index,from_slot);\n      g_characters[g_party_slot_to_char[(short)from_slot]].pItems[item_index] = 0;\n      compact_inventory(from_slot);\n      redraw_status_area();\n    }\n  }\n}',
     '{\n  BT_INPUT key;\n  \n  clear_requester();\n  print_string("\\nWho does ");\n  print_cast_list_entry(from_slot);\n  print_string(" want to give the ");\n  print_item_name(g_characters[g_party_slot_to_char[(short)from_slot]].pItems\n                  [item_index]);\n  print_string(" to?");\n  g_fMember_prompt = TRUE;\n  g_text_row = 10;\n  print_string("~\\n    (CANCEL)");\n  set_valid_choices(0xb,0xb);\n  key = wait_for_input();\n  clear_valid_choices();\n  g_fMember_prompt = FALSE;\n                    /* Four tests on the key: it must be \'1\' to \'6\', it must not be the giver\'s own\n                       slot, and that member must not be empty.  A failed test simply falls out --\n                       the item stays put and nothing is said. */\n  if ((((0x31 <= (short)key) && ((short)key <= 0x36)) && (((short)key - 0x30) != from_slot))\n     && ((g_characters[g_party_slot_to_char[(short)key - 0x30]].status & ST_EMPTY\n         ) == 0)) {\n                    /* add_item_to_inventory on the recipient, passing the whole inventory word.\n                       Note the order: the item is offered before it is taken away, so a full\n                       recipient costs nothing. */\n    if ((add_item_to_inventory\n                      ((short)key - 0x30,\n                       g_characters[g_party_slot_to_char[(short)from_slot]].pItems\n                       [item_index])) != 0) {\n                    /* It went in, so take it off the giver: unequip_item first (which is what stops\n                       a song if the giver was a bard handing over their last instrument), then\n                       clear the slot and compact_inventory to close the gap. */\n      unequip_item(item_index,from_slot);\n      g_characters[g_party_slot_to_char[(short)from_slot]].pItems[item_index] = 0;\n      compact_inventory(from_slot);\n      redraw_status_area();\n    }\n    else {\n                    /* " has no room for that item!" -- the recipient\'s eight slots are full. */\n      clear_requester();\n      print_cast_list_entry((short)key - 0x30);\n      print_string(" has no room for that item!");\n      scroll_delay(6);\n    }\n  }\n}'),
    # calc_hit_rating: both dice arms add straight into rating and
    # MWC merges their tails, the paladin row folds through a 2D
    # cast, and the luck bonus tests its own assignment.
    ('{\n  long rand;\n  short item;\n  byte *pDice;\n  ushort rating;\n  ushort bonus;\n  \n  if (party_slot == 0) {\n    rating = g_characters[g_party_slot_to_char[0]].race >> 3;\n                    /* long Random(void)   [XBIOS $11] */\n    rand = Random();\n    bonus = ((ushort)rand & 7) + (byte)g_eff_hit_bonus + 1;\n  }\n  else {\n    rating = g_characters[g_party_slot_to_char[party_slot]].wLevel >> 1;\n    if (0x12 < rating) {\n      rating = 0x12;\n    }\n    item = find_equipped_item_of_power(party_slot,6);\n    if (item != 0) {\n      rating += 2;\n    }\n    if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_PALADIN) {\n      bonus = g_characters[g_party_slot_to_char[party_slot]].wLevel >> 1;\n      if (0xf < bonus) {\n        bonus = 0xf;\n      }\n      pDice = g_class_hit_dice + (short)bonus + 10;\n    }\n    else {\n      pDice = g_class_hit_dice +\n               g_class_row\n                              [g_characters[g_party_slot_to_char[party_slot]].cls];\n    }\n    rating += *pDice;\n    bonus = g_characters[g_party_slot_to_char[party_slot]].wLk - 0xf;\n    if ((short)bonus < 0) {\n      bonus = 0;\n    }\n  }\n  return bonus + rating;\n}',
     '{\n  ushort bonus;\n  ushort rating;\n  \n  if (party_slot == 0) {\n    rating = g_characters[g_party_slot_to_char[0]].race >> 3;\n                    /* long Random(void)   [XBIOS $11] */\n    rating += ((byte)g_eff_hit_bonus + 1) + (Random() & 7);\n  }\n  else {\n    rating = g_characters[g_party_slot_to_char[party_slot]].wLevel >> 1;\n    if (0x12 < (short)rating) {\n      rating = 0x12;\n    }\n    if ((find_equipped_item_of_power(party_slot,6)) != 0) {\n      rating += 2;\n    }\n    if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_PALADIN) {\n      bonus = g_characters[g_party_slot_to_char[party_slot]].wLevel >> 1;\n      if (0xf < (short)bonus) {\n        bonus = 0xf;\n      }\n      rating += ((byte (*)[10])g_class_hit_dice)[1][(short)bonus];\n    }\n    else {\n      rating += g_class_hit_dice[(short)g_class_row\n                              [g_characters[g_party_slot_to_char[party_slot]].cls]];\n    }\n    if ((short)(bonus = g_characters[g_party_slot_to_char[party_slot]].wLk - 0xf) < 0) {\n      bonus = 0;\n    }\n    rating += bonus;\n  }\n  return rating;\n}'),
    # doppleganger_joins_party: full party leaves early, the slot
    # assignment carries the retry loop's flags, and the coin flip
    # sets both flags in each arm -- MWC merges the hostile tails.
    ('{\n  BOOL16 joined;\n  short slot;\n  uint rand;\n  short i;\n  \n  i = 1;\n  while ((i < 7 && ((g_characters[g_party_slot_to_char[i]].status & ST_EMPTY) == 0)))\n  {\n    i++;\n  }\n  if (i < 7) {\n    do {\n      slot = pick_random_party_target();\n    } while (slot == 0);\n    memcpy((byte *)(g_characters + g_party_slot_to_char[slot]),\n           (byte *)(g_characters + g_party_slot_to_char[i]),100);\n    memcpy((byte *)g_cast_rows[g_party_slot_to_char[slot]].pText,\n           (byte *)g_cast_rows[g_party_slot_to_char[i]].pText,0x24);\n                    /* long Random(void)   [XBIOS $11] */\n    rand = Random();\n    if ((rand & 1) == 0) {\n      g_characters[g_party_slot_to_char[i]].wIsDoppleganger = 1;\n    }\n    else {\n      g_characters[g_party_slot_to_char[slot]].wIsDoppleganger = 1;\n      i = slot;\n    }\n    g_characters[g_party_slot_to_char[i]].wIsHostile = 1;\n    g_monster_group_count[g_attacker_group] = 0;\n    print_string("A Doppleganger jumps into your party!\\n\\n");\n    redraw_status_area();\n    restore_scroll_speed();\n    joined = TRUE;\n  }\n  else {\n    joined = FALSE;\n  }\n  return joined;\n}',
     '{\n  short i;\n  short slot;\n  \n  i = 1;\n  while ((i <= 6 && ((g_characters[g_party_slot_to_char[i]].status & ST_EMPTY) == 0)))\n  {\n    i++;\n  }\n  if (6 < i) {\n    return FALSE;\n  }\n  do {\n  } while ((slot = pick_random_party_target()) == 0);\n  memcpy((byte *)(g_characters + g_party_slot_to_char[slot]),\n         (byte *)(g_characters + g_party_slot_to_char[i]),100);\n  memcpy((byte *)g_cast_rows[g_party_slot_to_char[slot]].pText,\n         (byte *)g_cast_rows[g_party_slot_to_char[i]].pText,0x24);\n                    /* long Random(void)   [XBIOS $11] */\n  if ((Random() & 1) != 0) {\n    g_characters[g_party_slot_to_char[slot]].wIsDoppleganger = 1;\n    g_characters[g_party_slot_to_char[slot]].wIsHostile = 1;\n  }\n  else {\n    g_characters[g_party_slot_to_char[i]].wIsDoppleganger = 1;\n    g_characters[g_party_slot_to_char[i]].wIsHostile = 1;\n  }\n  g_monster_group_count[g_attacker_group] = 0;\n  print_string("A Doppleganger jumps into your party!\\n\\n");\n  redraw_status_area();\n  restore_scroll_speed();\n  return TRUE;\n}'),
    # pick_random_target: the mask rides d3 as a long, the whole
    # test is one negated if returning pick inline, --tries carries
    # its own flags, and the wrap clamps by > 6 and mask <= 3.
    ("{\n  long rand;\n  ushort pick;\n  short tries;\n  \n                    /* long Random(void)   [XBIOS $11] */\n  rand = Random();\n  pick = mask & (ushort)rand;\n  if (pick == 7) {\n    pick = 3;\n  }\n  tries = 7;\n  while (((((g_characters[g_party_slot_to_char[(short)pick]].status & ST_EMPTY) !=\n            0 || ((pick == 0 &&\n                  ((g_characters[g_party_slot_to_char[0]].status & 0x8000) != 0))))\n          || (((g_characters[g_party_slot_to_char[0]].status & 0x4000) != 0 &&\n              (g_summon_expired != 0)))) ||\n         (((*(char *)((long)vdi_ptsin + (short)pick + 0x100) != '\\0' ||\n           ((g_characters[g_party_slot_to_char[(short)pick]].status & ST_DEAD) !=\n            0)) || ((g_characters[g_party_slot_to_char[(short)pick]].status &\n                    ST_STONED) != 0))))) {\n    tries--;\n    if (tries == 0) {\n      return 1;\n    }\n    pick++;\n    if ((6 < (short)pick) || ((mask < 4 && (3 < (short)pick)))) {\n      pick = 0;\n    }\n  }\n  return pick;\n}",
     "{\n  short tries;\n  ushort pick;\n  \n                    /* long Random(void)   [XBIOS $11] */\n  pick = (ulong)mask & Random();\n  if (pick == 7) {\n    pick = 3;\n  }\n  tries = 7;\n  while( true ) {\n    if ((((g_characters[g_party_slot_to_char[(short)pick]].status & ST_EMPTY) == 0\n         && ((pick != 0) ||\n            ((g_characters[g_party_slot_to_char[0]].status & 0x8000) == 0)))\n        && (((g_characters[g_party_slot_to_char[0]].status & 0x4000) == 0) ||\n           (g_summon_expired == 0)))\n        && ((((char (*)[0x100])vdi_ptsin)[1][(short)pick] == '\\0'\n         && ((g_characters[g_party_slot_to_char[(short)pick]].status & ST_DEAD) == 0))\n        && ((g_characters[g_party_slot_to_char[(short)pick]].status & ST_STONED) == 0))) {\n      return pick;\n    }\n    if (--tries == 0) {\n      return 1;\n    }\n    pick++;\n    if ((short)pick > 6) {\n      pick = 0;\n    }\n    else if ((mask <= 3) && ((short)pick > 3)) {\n      pick = 0;\n    }\n  }\n}"),
    # mangars_tower_entry: the mouth leads under 7 <= actor, the key
    # test rides the loop's if, the leave label lives in the menu's
    # exit arm, and both returns go straight out -- no entered local.
    ('  BOOL16 entered;\n  ushort first;\n  BT_INPUT key;\n  \n  clear_requester();\n                    /* Walks the party for an equipped item of power 14',
     '  BT_INPUT key;\n  ushort first;\n  \n  clear_requester();\n                    /* Walks the party for an equipped item of power 14'),
    ('  clear_requester();\n                    /* Walks the party for an equipped item of power 14 -- the Onyx Key, item 112,\n                       the only item in g_item_power_by_id with that power.  It has to be equipped,\n                       not just carried. */\n  for (g_current_actor = 1; g_current_actor < 7; g_current_actor++) {\n    entered = find_equipped_item_of_power(g_current_actor,0xe);\n    if (entered != 0) break;\n  }\n  if (g_current_actor < 7) {\n                    /* With the key: the tower picture, the entry text and the one-line menu. */\n    load_bpics(BPIC_TOWER);\n    draw_picture_by_name("The Tower");\n    print_string("This is the entry chamber to Mangar\\\'s Tower. A stairwell leads up to the ");\n    print_string("first level of traps and terrors. You can:\\n\\nTake stairs");\n    first = g_text_row;\n    g_text_row = 10;\n    print_string("~\\n     (EXIT)   ");\n    do {\n                    /* The menu.  Anything but \'T\' or \'E\' comes back here. */\n      set_valid_choices(first,first);\n      set_valid_choices(0xb,0xb);\n      key = wait_for_input();\n      clear_valid_choices();\n      if ((key == L\'E\') || (key == INPUT_MENU_12)) goto mangar_leave;\n    } while ((key != INPUT_T) && ((BT_INPUT)(first + INPUT_MENU_1) != key));\n                    /* \'T\' or the menu line -- PICSET_MANGAR and g_dungeon_number 1, then 1, which\n                       city_building_dispatch turns into 3. */\n    clear_requester();\n    g_picture_set = PICSET_MANGAR;\n    g_dungeon_number = 1;\n    entered = TRUE;\n  }\n  else {\n                    /* Without the key a magic mouth says "Despised ones, none save Mangar may enter\n                       his demesne" and the party is turned away.  Falls into the same zero return\n                       as the (EXIT) line. */\n    load_bpics(BPIC_MAGIC_MOUTH);\n    draw_picture_by_name("Magic mouth");\n    print_string("A magic mouth on the wall speaks to you: \\"Depised ");\n    print_string("ones, none save Mangar may enter his demesne.\\"");\n    prompt_continue();\nmangar_leave:\n                    /* Return 0 -- reached by \'E\', by menu line 12, and by mangar_refused. */\n    entered = FALSE;\n  }\n  return entered;\n}',
     '  clear_requester();\n                    /* Walks the party for an equipped item of power 14 -- the Onyx Key, item 112,\n                       the only item in g_item_power_by_id with that power.  It has to be equipped,\n                       not just carried. */\n  for (g_current_actor = 1; g_current_actor < 7; g_current_actor++) {\n    if ((find_equipped_item_of_power(g_current_actor,0xe)) != 0) break;\n  }\n  if (7 <= g_current_actor) {\n                    /* Without the key a magic mouth says "Despised ones, none save Mangar may enter\n                       his demesne" and the party is turned away.  Falls into the same zero return\n                       as the (EXIT) line. */\n    load_bpics(BPIC_MAGIC_MOUTH);\n    draw_picture_by_name("Magic mouth");\n    print_string("A magic mouth on the wall speaks to you: \\"Depised ");\n    print_string("ones, none save Mangar may enter his demesne.\\"");\n    prompt_continue();\n    goto mangar_leave;\n  }\n                    /* With the key: the tower picture, the entry text and the one-line menu. */\n  load_bpics(BPIC_TOWER);\n  draw_picture_by_name("The Tower");\n  print_string("This is the entry chamber to Mangar\\\'s Tower. A stairwell leads up to the ");\n  print_string("first level of traps and terrors. You can:\\n\\nTake stairs");\n  first = g_text_row;\n  g_text_row = 10;\n  print_string("~\\n     (EXIT)   ");\n  do {\n                    /* The menu.  Anything but \'T\' or \'E\' comes back here. */\n    set_valid_choices(first,first);\n    set_valid_choices(0xb,0xb);\n    key = wait_for_input();\n    clear_valid_choices();\n    if ((key == L\'E\') || (key == INPUT_MENU_12)) {\nmangar_leave:\n                    /* Return 0 -- reached by \'E\', by menu line 12, and by mangar_refused. */\n      return FALSE;\n    }\n  } while ((key != INPUT_T) && ((BT_INPUT)(first + INPUT_MENU_1) != key));\n                    /* \'T\' or the menu line -- PICSET_MANGAR and g_dungeon_number 1, then 1, which\n                       city_building_dispatch turns into 3. */\n  clear_requester();\n  g_picture_set = PICSET_MANGAR;\n  g_dungeon_number = 1;\n  return TRUE;\n}'),
    # The wall drawers: the sprite lookup tests inside its if, the
    # door discount is a ternary joining in d0, the feature flags
    # lead with their set arm, and every offset add puts the walker
    # first -- MWC commutes the simple operand into d0 either way,
    # and only this order gives the program's registers.
    ("""  sprite = g_feature_sprite[col][depth];
  if (sprite < 0) {
    return;
  }""",
     """  if ((sprite = g_feature_sprite[col][depth]) < 0) {
    return;
  }"""),
    ("""  sprite = g_side_wall_sprite[col][depth];
  if (sprite < 0) {
    return;
  }""",
     """  if ((sprite = g_side_wall_sprite[col][depth]) < 0) {
    return;
  }"""),
    ("""  sprite = g_ahead_wall_sprite[col][depth];
  if (sprite < 0) {
    return;
  }""",
     """  if ((sprite = g_ahead_wall_sprite[col][depth]) < 0) {
    return;
  }"""),
    ("""  if ((cell & 0x40) == 0) {
    dst_dy = 0;
    src_dx = 0;
  }
  else {
    src_dx = g_feature_src_dx[sprite];
    dst_dy = g_feature_dst_dy[sprite];
  }""",
     """  if ((cell & 0x40) != 0) {
    src_dx = g_feature_src_dx[sprite];
    dst_dy = g_feature_dst_dy[sprite];
  }
  else {
    dst_dy = 0;
    src_dx = 0;
  }"""),
    ("""  if (is_door) {
    src_dx = 0;
  }
  else {
    src_dx = g_side_wall_src_dx[sprite];
  }""",
     """  src_dx = is_door ? 0 : g_side_wall_src_dx[sprite];"""),
    ("""  if (is_door) {
    src_dx = 0;
  }
  else {
    src_dx = g_ahead_wall_src_dx[sprite];
  }""",
     """  src_dx = is_door ? 0 : g_ahead_wall_src_dx[sprite];"""),
    ("""  pDst = pxy;
  pSrc = &g_feature_src[sprite].nX1;
  *pDst++ = src_dx + *pSrc++;
  *pDst++ = *pSrc++;
  *pDst++ = src_dx + *pSrc++;
  *pDst++ = *pSrc;
  pSrc = &g_feature_dst[sprite].nX1;
  *pDst++ = dst_dx + *pSrc++;
  *pDst++ = *pSrc++ - dst_dy;
  *pDst++ = dst_dx + *pSrc++;
  *pDst = *pSrc - dst_dy;""",
     """  pDst = pxy;
  pSrc = &g_feature_src[sprite].nX1;
  *pDst++ = *pSrc++ + src_dx;
  *pDst++ = *pSrc++;
  *pDst++ = *pSrc++ + src_dx;
  *pDst++ = *pSrc;
  pSrc = &g_feature_dst[sprite].nX1;
  *pDst++ = *pSrc++ + dst_dx;
  *pDst++ = *pSrc++ - dst_dy;
  *pDst++ = *pSrc++ + dst_dx;
  *pDst = *pSrc - dst_dy;"""),
    ("""  pDst = pxy;
  pSrc = &g_side_wall_src[sprite].nX1;
  *pDst++ = src_dx + *pSrc++;
  *pDst++ = *pSrc++;
  *pDst++ = src_dx + *pSrc++;
  *pDst++ = *pSrc;
  pSrc = &g_side_wall_dst[sprite].nX1;
  *pDst++ = dst_dx + *pSrc++;
  *pDst++ = *pSrc++;
  *pDst++ = dst_dx + *pSrc++;
  *pDst = *pSrc;""",
     """  pDst = pxy;
  pSrc = &g_side_wall_src[sprite].nX1;
  *pDst++ = *pSrc++ + src_dx;
  *pDst++ = *pSrc++;
  *pDst++ = *pSrc++ + src_dx;
  *pDst++ = *pSrc;
  pSrc = &g_side_wall_dst[sprite].nX1;
  *pDst++ = *pSrc++ + dst_dx;
  *pDst++ = *pSrc++;
  *pDst++ = *pSrc++ + dst_dx;
  *pDst = *pSrc;"""),
    ("""  pDst = pxy;
  pSrc = &g_ahead_wall_src[sprite].nX1;
  *pDst++ = src_dx + *pSrc++;
  *pDst++ = *pSrc++;
  *pDst++ = src_dx + *pSrc++;
  *pDst++ = *pSrc;
  pSrc = &g_ahead_wall_dst[sprite].nX1;
  *pDst++ = dst_dx + *pSrc++;
  *pDst++ = *pSrc++;
  *pDst++ = dst_dx + *pSrc++;
  *pDst = *pSrc;""",
     """  pDst = pxy;
  pSrc = &g_ahead_wall_src[sprite].nX1;
  *pDst++ = *pSrc++ + src_dx;
  *pDst++ = *pSrc++;
  *pDst++ = *pSrc++ + src_dx;
  *pDst++ = *pSrc;
  pSrc = &g_ahead_wall_dst[sprite].nX1;
  *pDst++ = *pSrc++ + dst_dx;
  *pDst++ = *pSrc++;
  *pDst++ = *pSrc++ + dst_dx;
  *pDst = *pSrc;"""),
    # draw_picture_by_name: the plural arm leads, both scans ride *++name
    # through the assignment's value register, and the copy index bumps in
    # the subscript.
    ("""    if (*name == '^') {
      if (g_fPlural == 0) {
        while ((name = name + 1, *name != '^' && (i < 0x10))) {
          g_title_element.pText[i] = *name;
          i++;
        }
        do {
          name++;
        } while (*name != '^');
      }
      else {
        do {
          name++;
        } while (*name != '^');
        while ((name = name + 1, *name != '^' && (i < 0x10))) {
          g_title_element.pText[i] = *name;
          i++;
        }
      }
      name++;
      i--;
    }""",
     """    if (*name == '^') {
      if (g_fPlural != 0) {
        while (*++name != '^') ;
        while ((*++name != '^') && (i < 0x10)) {
          g_title_element.pText[i++] = *name;
        }
      }
      else {
        while ((*++name != '^') && (i < 0x10)) {
          g_title_element.pText[i++] = *name;
        }
        while (*++name != '^') ;
      }
      name++;
      i--;
    }"""),
    # draw_picture_by_name: the width comes off 0x66, not onto it.
    ("""  draw_element_list(&g_title_element,(short)(i * -6 + 0x66) >> 1,0);""",
     """  draw_element_list(&g_title_element,(short)(0x66 - i * 6) >> 1,0);"""),
    # trap_triggered: the mask rides the long before the byte store.
    ("""  rand = Random();
  g_trap_type = (BT_CHEST_TRAP)rand & CHEST_MINDTRAP;""",
     """  rand = Random();
  g_trap_type = rand & CHEST_MINDTRAP;"""),
    # trap_triggered: the die roll stays long until the add.
    ("""    rand = Random();
    damage += ((ushort)rand & 3) + 1;""",
     """    rand = Random();
    damage += (rand & 3) + 1;"""),
    # trap_triggered: a dead store the decompiler dropped -- the trap's
    # attack effect goes in before the loop overwrites it -- the damage
    # rides signed, the hit test leads with its nonzero arm, the miss
    # returns inline, and the round closes as a do-while under seven.
    ("""  while( true ) {
    g_caster_slot = 0x80;
    g_damage_total = (uint)damage;
    g_monster_group_type[0] = g_dungeon_level * '\\x10' + 1;
    g_monster_special = MATK_NONE;
    hit = resolve_hit_check();
    if ((short)hit == 0) {
      if (g_close_call != 0) {
        g_damage_total = (long)g_damage_total >> 1;
      }
    }
    else {
      g_damage_total = 0;
    }
    result = apply_status_effect(g_current_actor);
    if (result == 0xff) break;
    if ((g_trap_is_area[(short)g_trap_type] == 0) ||
       (g_current_actor = g_current_actor + 1, 6 < g_current_actor)) {
      redraw_status_area();
      clear_requester();
      return 0;
    }
  }
  return 0xff;
}""",
     """  g_monster_special = g_floor_trap_effect[(short)g_trap_type];
  do {
    g_caster_slot = 0x80;
    g_damage_total = (long)damage;
    g_monster_group_type[0] = g_dungeon_level * '\\x10' + 1;
    g_monster_special = MATK_NONE;
    hit = resolve_hit_check();
    if ((short)hit != 0) {
      g_damage_total = 0;
    }
    else if (g_close_call != 0) {
      g_damage_total = (long)g_damage_total >> 1;
    }
    result = apply_status_effect(g_current_actor);
    if (result == 0xff) {
      return 0xff;
    }
    if (g_trap_is_area[(short)g_trap_type] == 0) break;
    g_current_actor++;
  } while (g_current_actor < 7);
  redraw_status_area();
  clear_requester();
  return 0;
}"""),
    ("""  pHp = g_monster_hp;
  for (i = 0; i < 400; i++) {
    *pHp = 0;
    pHp++;
  }
  for (i = 0; i < 7; i++) {
    g_slot_weapon_bonus[i] = 0;
    g_slot_attr_bonus[i] = 0;
    g_slot_protection[i] = 0;
  }
  for (i = 0; i < 4; i++) {
    g_actor_effect[1] = 0;
    g_group_song_effect[i] = 0;
    g_monster_ac_mod[i] = 0;
    g_group_blind[i] = 0;
    g_monster_hit_bonus[i] = 0;
    g_group_summoned[i] = 0;
  }
  for (i = 0; i < 0x10; i++) {
    g_kill_count[i] = 0;
    g_kill_type[i] = 0;
  }""",
     """  pHp = g_monster_hp;
  for (i = 0; i < 400; i++) {
    *pHp++ = '\\0';
  }
  for (i = 0; i < 7; i++) {
    g_slot_weapon_bonus[i] = g_slot_attr_bonus[i] = g_slot_protection[i] = '\\0';
  }
  for (i = 0; i < 4; i++) {
    g_group_song_effect[i] = g_monster_ac_mod[i] = g_group_blind[i] =
         g_monster_hit_bonus[i] = g_group_summoned[i] = (g_actor_effect[1] = '\\0');
  }
  for (i = 0; i < 0x10; i++) {
    g_kill_count[i] = g_kill_type[i] = '\\0';
  }"""),
    ("""  BOOL8 fStairs;
  BOOL8 fTrap;
  BOOL8 fSpecial;
  BT_MAZE_CELL cell;
  short n;
  short dcol;
  short drow;
  
  dcol = 0;
  drow = 0;""",
     """  short drow;
  short dcol;
  short n;
  short flags;
  BT_MAZE_CELL cell;
  
  dcol = 0;
  drow = 0;"""),
    ("""  fSpecial = false;
  fTrap = false;
  fStairs = false;
  for (n = 0; n < 3; n++) {
    a1 = wrap_maze_coord(a1 + drow);
    a2 = wrap_maze_coord(a2 + dcol);
    cell = get_maze_cell(a1,a2);
    if (cell != 0) {
      if (((cell & MC_STAIRS_MASK) != 0) && (g_bDetect_level != 0)) {
        fStairs = true;
      }
      if (((cell & MC_TRAP) != 0) && (g_bDetect_level != 1)) {
        fTrap = true;
      }
      if (((cell & MC_SPECIAL) != 0) && (g_bDetect_level == 2)) {
        fSpecial = true;
      }
    }
  }""",
     """  n = 0;
  flags = 0;
  for (; n < 3; n++) {
    a1 = wrap_maze_coord(a1 + drow);
    a2 = wrap_maze_coord(a2 + dcol);
    if ((cell = get_maze_cell(a1,a2)) != 0) {
      if (((cell & MC_STAIRS_MASK) != 0) && (g_bDetect_level != 0)) {
        flags |= 1;
      }
      if (((cell & MC_TRAP) != 0) && (g_bDetect_level != 1)) {
        flags |= 2;
      }
      if (((cell & MC_SPECIAL) != 0) && (g_bDetect_level == 2)) {
        flags |= 4;
      }
    }
  }"""),
    ("""  if (fStairs) {""",
     """  if ((flags & 1) != 0) {"""),
    ("""  if (fTrap) {""",
     """  if ((flags & 2) != 0) {"""),
    ("""  if (fSpecial) {""",
     """  if ((flags & 4) != 0) {"""),
    ("""  char *pcMsg;
  long got;
  short c;
  uint i;
  long ready;
  
  i = 0;
  do {
    if (ticks < i) {
LAB_0001f434:
      return (short)i;
    }
    delay_ticks(3);
    while( true ) {
                    /* long Bconstat(short dev)   [BIOS $01] */
      ready = Bconstat(2);
      if (ready == 0) break;
                    /* long Bconin(short dev)   [BIOS $02] */
      got = Bconin(2);
      c = (short)got;
      if ((c == '>') || (c == '.')) {
        if (g_scroll_speed != 0) {
          g_scroll_speed--;
          print_string("\\n<Faster...>\\n");
        }
      }
      else {
        if ((c != '<') && (c != ',')) {
          i = 0;
          goto LAB_0001f434;
        }
        if (g_scroll_speed < 9) {
          g_scroll_speed++;
          print_string("\\n<Slower...>\\n");
        }
      }
    }
    i++;
  } while( true );
}""",
     """  long i;
  short c;
  
  i = 0;
  do {
    if (i > ticks) break;
    delay_ticks(3);
                    /* long Bconstat(short dev)   [BIOS $01] */
    while (Bconstat(2) != 0) {
                    /* long Bconin(short dev)   [BIOS $02] */
      c = Bconin(2);
      if ((c == '>') || (c == '.')) {
        if (g_scroll_speed-- == 0) {
          g_scroll_speed = 0;
        }
        else {
          print_string("\\n<Faster...>\\n");
        }
      }
      else if ((c == '<') || (c == ',')) {
        if (9 <= g_scroll_speed++) {
          g_scroll_speed = 9;
        }
        else {
          print_string("\\n<Slower...>\\n");
        }
      }
      else {
        return 0;
      }
    }
    i++;
  } while( true );
}"""),
    ("""    print_char(10);
    key = g_characters[g_party_slot_to_char[party_slot]].pItems[nItems];
    if (key == ITEMID_NONE) break;
    print_item_entry(key,party_slot,9);
    reset_text_x();
    g_text_col = 0xb;""",
     """    print_char(10);
    if ((key = g_characters[g_party_slot_to_char[party_slot]].pItems[nItems]) ==
        ITEMID_NONE) break;
    print_item_entry(key,party_slot,9);
    reset_text_x();
    g_text_col = 0xb;"""),
    ("""    price = get_item_price(key);
    print_number(price >> 1,7);
  }""",
     """    print_number(get_item_price(key) >> 1,7);
  }"""),
    ("""  if (7 < nItems) {
    nItems = 7;
  }""",
     """  if (8 <= nItems) {
    nItems = 7;
  }"""),
    ("""  if (((short)key < 0x31) || ((short)(nItems + 0x31) < (short)key)) {
    if (((short)key < 0x110) || ((short)(nItems + 0x110) < (short)key)) {
                    /* -1 for anything else, which is what sell_item and identify_item read as a
                       cancel. */
      chosen = -1;
    }
    else {
                    /* Or the equivalent menu line, folded to the same 0-based index. */
      chosen = key - INPUT_MENU_3;
    }
  }
  else {
    chosen = key - INPUT_PARTY_1;
  }
  return chosen;
}""",
     """  if (((short)key < 0x31) || ((short)(nItems + 0x31) < (short)key)) goto menu_keys;
  return (short)key - INPUT_PARTY_1;
menu_keys:
  if (((short)key < 0x110) || ((short)(nItems + 0x110) < (short)key)) goto no_item;
  return (short)key - INPUT_MENU_3;
no_item:
  return -1;
}"""),
    ("""  short res;
  BT_RACE kind;
  short at;
  byte n;
  
  if ((g_current_actor == 0) || (0x7f < g_current_actor)) {
    if (g_current_actor == 0) {
      kind = g_characters[g_party_slot_to_char[0]].race;
    }
    else {
      kind = (BT_RACE)g_monster_group_type[g_current_actor & 0x7f];
    }
    if (g_spell_index < SPELL_W_DEBA) {
      at = 0;
    }
    else {
      at = 0xb;
    }
    for (n = 0; n < 0xb; n++) {
      if (kind == g_undead_types[at]) {
        if ((g_spell_index == SPELL_W_REDE) || (g_spell_index == SPELL_W_DMST)) {
          spell_damage_group();
        }
        else {
          spell_spectre_touch();
        }
        if (g_spell_blocked != false) {
          return 0xff;
        }
        goto LAB_00017bae;
      }
      at++;
    }
    print_string(" but it fizzles!\\n\\n");
    refresh_cast_row(g_caster_slot);
    res = restore_scroll_speed();
  }
  else {
    print_string(" but it fizzles!\\n\\n");
    refresh_cast_row(g_caster_slot);
    restore_scroll_speed();
LAB_00017bae:
    res = 0;
  }
  return res;
}""",
     """  byte n;
  BT_RACE kind;
  short at;
  
  if ((g_current_actor != 0) && (g_current_actor < 0x80)) {
    print_string(" but it fizzles!\\n\\n");
    refresh_cast_row(g_caster_slot);
    restore_scroll_speed();
ret0:
    return 0;
  }
  if (g_current_actor == 0) {
    kind = g_characters[g_party_slot_to_char[0]].race;
  }
  else {
    kind = (BT_RACE)g_monster_group_type[g_current_actor & 0x7f];
  }
  if (g_spell_index < SPELL_W_DEBA) {
    at = 0;
  }
  else {
    at = 0xb;
  }
  for (n = 0; n <= 10; n++) {
    if (kind == g_undead_types[at]) {
      if ((g_spell_index != SPELL_W_REDE) && (g_spell_index != SPELL_W_DMST)) goto spectre;
      spell_damage_group();
      goto blocked;
    }
    at++;
  }
  print_string(" but it fizzles!\\n\\n");
  refresh_cast_row(g_caster_slot);
  return restore_scroll_speed();
spectre:
  spell_spectre_touch();
blocked:
  if (g_spell_blocked != false) {
    return 0xff;
  }
  goto ret0;
}"""),
    ("""  ushort i;
  ushort *pDst;
  ushort *pSrc;
  byte *pTail;
  ushort height;
  
  pSrc = g_panel_desc[(short)panel].pPapFrames[frame];
  pDst = (ushort *)((long)g_screen_base + (short)(g_panel_desc[(short)panel].nY * 160) + 0x40);
  height = g_panel_desc[(short)panel].nHeight;
  for (i = 0; i < height; i++) {
    *pDst = *pSrc;
    pDst[1] = pSrc[1];
    pDst[2] = pSrc[2];
    pDst[3] = pSrc[3];
    pDst[4] = pSrc[4];
    pDst[5] = pSrc[5];
    pDst[6] = pSrc[6];
    pDst[7] = pSrc[7];
    *(byte *)(pDst + 8) = *(byte *)(pSrc + 8);
    *(byte *)(pDst + 9) = *(byte *)((long)pSrc + 0x11);
    pTail = (byte *)((long)pSrc + 0x13);
    *(byte *)(pDst + 10) = *(byte *)(pSrc + 9);
    pSrc += 10;
    *(byte *)(pDst + 0xb) = *pTail;
    pDst += 80;
  }
}""",
     """  ushort rows;
  ushort height;
  ushort *pSrc;
  ushort *pDst;
  
  pSrc = g_panel_desc[(short)panel].pPapFrames[frame];
  pDst = (ushort *)((long)g_screen_base + (short)(g_panel_desc[(short)panel].nY * 160) + 0x40);
  height = g_panel_desc[(short)panel].nHeight;
  for (rows = 0; rows < height; rows++) {
    *pDst++ = *pSrc++;
    *pDst++ = *pSrc++;
    *pDst++ = *pSrc++;
    *pDst++ = *pSrc++;
    *pDst++ = *pSrc++;
    *pDst++ = *pSrc++;
    *pDst++ = *pSrc++;
    *pDst++ = *pSrc++;
    *(byte *)pDst++ = *(byte *)pSrc;
    pSrc = (ushort *)((byte *)pSrc + 1);
    *(byte *)pDst++ = *(byte *)pSrc;
    pSrc = (ushort *)((byte *)pSrc + 1);
    *(byte *)pDst++ = *(byte *)pSrc;
    pSrc = (ushort *)((byte *)pSrc + 1);
    *(byte *)pDst++ = *(byte *)pSrc;
    pSrc = (ushort *)((byte *)pSrc + 1);
    pDst += 68;
  }
}"""),
    ("""  char c;
  char *out;
  
  out = g_print_buf;
  do {
    if (*s == '^') {
      if (g_fPlural == 0) {
        while (s = s + 1, *s != '^') {
          *out = *s;
          out++;
        }
        do {
          s++;
        } while (*s != '^');
      }
      else {
        do {
          s++;
        } while (*s != '^');
        while (s = s + 1, *s != '^') {
          *out = *s;
          out++;
        }
      }
      out--;
    }
    else {
      *out = *s;
    }
    s++;
    c = *out;
    out++;
  } while (c != '\\0');
  wrap_text(g_print_buf);
}""",
     """  char *out;
  
  out = g_print_buf;
  do {
    if (*s == '^') {
      if (g_fPlural != 0) {
        do {
          s++;
        } while (*s != '^');
        while (s++, *s != '^') {
          *out++ = *s;
        }
      }
      else {
        while (s++, *s != '^') {
          *out++ = *s;
        }
        do {
          s++;
        } while (*s != '^');
      }
      s++;
      out--;
    }
    else {
      *out = *s++;
    }
  } while (*out++ != '\\0');
  wrap_text(g_print_buf);
}"""),
    ("""  short res;
  byte n;
  byte slot;
  char *pSrc;
  char *pDst;
  
  if (g_caster_slot < 0x80) {
    g_eff_disbelieve = g_spell_param[(short)g_spell_index];""",
     """  char *pDst;
  char *pSrc;
  byte slot;
  byte n;
  
  if (0x7f < g_caster_slot) {
    g_summon_expired++;
    redraw_status_area2();
    return 0;
  }
  {
    g_eff_disbelieve = g_spell_param[(short)g_spell_index];"""),
    ("""      for (slot = 1; slot < 7; slot++) {""",
     """      for (slot = 1; slot <= 6; slot++) {"""),
    ("""          pSrc = "DOPPLEGANGER   ";
          pDst = g_cast_rows[g_party_slot_to_char[(short)slot]]
                    .pText;
          for (n = 0; n < 0xf; n++) {
            *pDst = *pSrc;
            pSrc++;
            pDst++;
          }""",
     """          pDst = g_cast_rows[g_party_slot_to_char[(short)slot]]
                    .pText;
          pSrc = "DOPPLEGANGER   ";
          for (n = 0; n < 0xf; n++) {
            *pDst++ = *pSrc++;
          }"""),
    ("""    res = redraw_status_area2();
  }
  else {
    g_summon_expired++;
    redraw_status_area2();
    res = 0;
  }
  return res;
}""",
     """    return redraw_status_area2();
  }
}"""),
    ("""  short tick;
  uint *pRow;
  
  pRow = (uint *)((long)g_screen_base + 0x968);
  while (g_frame_tick != 4) {
  }
  while (g_frame_tick == 4) {
  }
  for (tick = 0; tick < 0x58; tick++) {
    *pRow = 0;
    pRow[1] = 0;
    pRow[2] = 0;
    pRow[3] = 0;
    pRow[4] = 0;
    pRow[5] = 0;
    pRow[6] = 0;
    pRow[7] = 0;
    pRow[8] = 0;
    pRow[9] = 0;
    pRow[10] = 0;
    pRow[0xb] = 0;
    pRow[0xc] = 0;
    pRow[0xd] = 0;
    pRow += 0x28;
  }
}""",
     """  ulong zero;
  short tick;
  uint *pRow;
  
  pRow = g_screen_base;
  pRow += 0x25a;
  zero = 0;
  while (g_frame_tick != 4) {
  }
  while (g_frame_tick == 4) {
  }
  for (tick = 0; tick < 0x58; tick++) {
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    *pRow++ = zero;
    pRow += 0x1a;
  }
}"""),
    ("""  ushort item;
  short at;
  
  at = 0;
  while( true ) {
    if (7 < at) {
      return 0;
    }
    item = g_characters[g_party_slot_to_char[party_slot]].pItems[at];
    if (((g_item_type_by_id[(short)(item & 0xff)] == ITEM_INSTRUMENT) && ((item & 0x8000) != 0))
       && ((item & 0x3000) == 0)) break;
    at++;
  }
  return item & 0xff;
}""",
     """  short at;
  ushort item;
  
  for (at = 0; at < 8; at++) {
    if (((g_item_type_by_id
          [(short)((item = g_characters[g_party_slot_to_char[party_slot]].pItems[at]) &
                  0xff)] == ITEM_INSTRUMENT) && ((item & 0x8000) != 0))
       && ((item & 0x3000) == 0)) {
      return item & 0xff;
    }
  }
  return 0;
}"""),
    ("""  uint hit;
  short res;
  
  hit = check_hit_with_retry();
  if ((short)hit == 0) {
    if (g_caster_slot < 0x80) {
      g_actor_effect[g_current_actor & 0x7f] =
           g_freeze_amount[g_spell_param[(short)g_spell_index]] +
           g_actor_effect[g_current_actor & 0x7f];
    }
    else {
      g_eff_freeze = g_freeze_amount[g_spell_param[(short)g_spell_index]] +
                     g_eff_freeze;
    }
    res = redraw_status_area2();
  }
  else {
    print_string(" but it had no effect!\\n\\n");
    refresh_after_message();
    res = 0;
  }
  return res;
}""",
     """  byte amt;
  
  if ((short)check_hit_with_retry() != 0) {
    print_string(" but it had no effect!\\n\\n");
    refresh_after_message();
    return 0;
  }
  amt = g_spell_param[(short)g_spell_index];
  if (g_caster_slot < 0x80) {
    g_actor_effect[(ushort)(g_current_actor & 0x7f)] += g_freeze_amount[amt];
  }
  else {
    g_eff_freeze += g_freeze_amount[amt];
  }
  return redraw_status_area2();
}"""),
    ("""  byte stats;
  byte mask;
  long rand;
  ushort hp;
  
  stats = g_monster_stats[type];
  mask = g_group_size_mask[(short)(g_monster_flags[type] >> 4)];
                    /* long Random(void)   [XBIOS $11] */
  rand = Random();
  hp = (ushort)(stats >> 4) + ((ushort)mask & (ushort)rand);
  if (0xff < hp) {
    hp = 0xff;
  }
  return hp;
}""",
     """  short hi;
  short mask;
  short hp;
  
  hi = g_monster_stats[type] >> 4;
  mask = g_monster_flags[type] >> 4;
  mask = g_group_size_mask[mask];
                    /* long Random(void)   [XBIOS $11] */
  hp = (Random() & mask) + hi;
  if (0xff < hp) {
    hp = 0xff;
  }
  return hp;
}"""),
    ("""  byte *pCell;
  short col;
  short row;
  short n;
  short dcol;
  short drow;
  
  if (g_picture_set != PICSET_CITY) {
    dcol = 0;
    drow = 0;
    row = g_party_row;
    col = g_party_col;""",
     """  short drow;
  short dcol;
  short n;
  short row;
  short col;
  
  if (g_picture_set == PICSET_CITY) {
    return 0;
  }
  dcol = 0;
  drow = 0;
  row = g_party_row;
  col = g_party_col;
  {"""),
    ("""    for (n = 0; n < 3; n++) {
      row = wrap_maze_coord(row + drow);
      col = wrap_maze_coord(col + dcol);
      pCell = &g_maze_data->cell[row][col];
      *pCell = *pCell & 0xef;
    }
  }
}""",
     """    for (n = 0; n < 3; n++) {
      row = wrap_maze_coord(row + drow);
      col = wrap_maze_coord(col + dcol);
      ((byte *)g_maze_data)[row * 0x16 + col + 0x200] &= 0xef;
    }
  }
}"""),
    ("""    print_line_delay("\\n\\nHe has no instrument to play.");
  }""",
     """    print_line_delay("\\n\\nHe has no instrument to play.");
    return 0;
  }"""),
    ("""  BOOL16 again;
  char cmd_pause [2];
  BT_INPUT key;
  
  cmd_pause[0] = '\\x13';""",
     """  BT_INPUT key;
  char cmd_pause [2];
  
  cmd_pause[0] = '\\x13';"""),
    ("""    print_string("Would you like to:\\n\\nRetry\\nIgnore");
    set_valid_choices(g_text_row - 1,g_text_row);""",
     """    print_string("Would you like to:\\n\\nRetry\\nIgnore");
retry:
    set_valid_choices(g_text_row - 1,g_text_row);"""),
    ("""    if (((key == INPUT_RETURN) || (key == 0x52)) ||
       ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key)) {
      again = FALSE;
    }
    else {
      again = TRUE;
    }
    return again;
  }""",
     """    if (((key == INPUT_RETURN) || (key == 0x52)) ||
       ((BT_INPUT)(g_text_row + INPUT_MENU_1) == key)) {
      return FALSE;
    }
    if ((key = 0x49) == 0) {
      if ((key = (BT_INPUT)(g_text_row + 0x10d)) == 0) goto retry;
    }
    return TRUE;
  }"""),
    ("""      g_song_bard_slot = g_spell_caster_slot;""",
     """      g_song_bard_slot = (ushort)g_spell_caster_slot;"""),
    ("""      row = (ushort)(0x33 < (short)key);""",
     """      row = (short)key <= 0x33 ? 0 : 1;"""),
    ("""          (key = (BT_INPUT)
                      "CPBAD?NUT***LO"[(short)row * 6 + (long)col],
          key == 0x2a)))) {""",
     """          (key = (BT_INPUT)
                      "CPBAD?NUT***LO"[(long)((short)row * 6) + col],
          key == 0x2a)))) {"""),
    ("""    outcome = combat_round();
    if (outcome == 0xff) {
      return CITY_PARTY_LOST;
    }""",
     """    if (combat_round() == 0xff) {
      return CITY_PARTY_LOST;
    }"""),
    ("""      bard_slot = find_instrument(g_spell_caster_slot);
      start_bard_song(tune,bard_slot);""",
     """      start_bard_song(tune,find_instrument(g_spell_caster_slot));"""),
    ("""  long i;
  
  i = 0;
  while( true ) {
    if (list[i] == (HOTSPOT *)0x0) {
      return INPUT_NONE;
    }
    if ((((list[i]->nX1 <= (long)x) && ((long)x <= list[i]->nX2)) &&
        (list[i]->nY1 <= (long)(short)(y + 2))) && ((long)(short)(y + 2) <= list[i]->nY2)) break;
    i++;
  }
  return list[i]->nCode;
}""",
     """  long i;
  
  y += 2;
  for (i = 0; list[i] != (HOTSPOT *)0x0; i++) {
    if ((((long)x >= list[i]->nX1) && ((long)x <= list[i]->nX2)) &&
       (((long)y >= list[i]->nY1) && ((long)y <= list[i]->nY2))) {
      return list[i]->nCode;
    }
  }
  return INPUT_NONE;
}"""),
    ("""    key = guarded_gate(29 - row,col);
    g_random_target = (byte)key;
    g_monster_group_type[0] = g_statue_monster[(short)(key & 0xff)];
    if ((short)(char)g_gate_facing[(short)(key & 0xff)] == g_city_facing) break;""",
     """    g_random_target = guarded_gate(29 - row,col);
    g_monster_group_type[0] = g_statue_monster[g_random_target];
    if (((char *)g_gate_facing)[g_random_target] == g_city_facing) break;"""),
    ("""  g_city_map[row][col] = g_city_map[row][col] & 7;""",
     """  g_city_map[row][col] &= 7;"""),
    ("""  char *pcMsg;
  short item_slot;
  long price;
  
  item_slot = prompt_which_item(party_slot);
  if (item_slot != -1) {""",
     """  short item_slot;
  long price;
  
  item_slot = prompt_which_item(party_slot);
  if (item_slot != -1) {"""),
    ("""    if ((g_characters[g_party_slot_to_char[party_slot]].pItems[item_slot] & 0x4000) == 0)
    {
                    /* "That item is known already." -- bit 14 was clear, and nothing is charged. */
      pcMsg = "\\nThat item is known already.";
    }
    else {""",
     """    if ((g_characters[g_party_slot_to_char[party_slot]].pItems[item_slot] & 0x4000) != 0)
    {"""),
    ("""      price = get_item_price(g_characters[g_party_slot_to_char[party_slot]].pItems
                             [item_slot]);
      if ((uint)(price >> 1) <= g_characters[g_party_slot_to_char[party_slot]].dwGold
         ) {""",
     """      price = get_item_price(g_characters[g_party_slot_to_char[party_slot]].pItems
                             [item_slot]) >> 1;
      if (g_characters[g_party_slot_to_char[party_slot]].dwGold >= (uint)price) {"""),
    ("""        g_characters[g_party_slot_to_char[party_slot]].dwGold =
             g_characters[g_party_slot_to_char[party_slot]].dwGold - (price >> 1);
        g_characters[g_party_slot_to_char[party_slot]].pItems[item_slot] =
             g_characters[g_party_slot_to_char[party_slot]].pItems[item_slot] & 0xbfff;
        return;
      }
                    /* "You don't have enough gold." */
      pcMsg = "\\nYou don't have enough gold.";
    }
    print_string(pcMsg);
    prompt_continue();
  }
}""",
     """        g_characters[g_party_slot_to_char[party_slot]].dwGold -= price;
        g_characters[g_party_slot_to_char[party_slot]].pItems[item_slot] &= 0xbfff;
        return 0;
      }
      print_string("\\nYou don't have enough gold.");
    }
    else {
      print_string("\\nThat item is known already.");
    }
    prompt_continue();
  }
}"""),
    ("""  char *pcMsg;
  
  clear_requester();
  print_string("You face ");
  if (g_picture_set == PICSET_CITY) {
    print_string(g_apszCompass_names[g_city_facing]);
    pcMsg = " and are in Skara Brae.";
  }
  else {
    print_string(g_apszCompass_names[(short)g_facing]);
    print_string(", and are ");
    g_fPlural = g_dungeon_number - 1;
    "  level^^s^"[0] = g_dungeon_number + 0x30;
    print_string("  level^^s^");
    if (g_maze_data->level[0x15] == '\\0') {
      pcMsg = " below,\\n";
    }
    else {
      pcMsg = " above,\\n";
    }
    print_string(pcMsg);
    g_fPlural = (char)g_party_row - 1;
    print_number((long)g_party_row,0);
    print_string(" square^^s^ north\\n");
    g_fPlural = (char)g_party_col - 1;
    print_number((long)g_party_col,0);
    pcMsg = " square^^s^ east of the entry stairs.";
  }
  print_and_wait_continue(pcMsg);
  clear_requester();
}""",
     """  clear_requester();
  print_string("You face ");
  if (g_picture_set != PICSET_CITY) {
    print_string(g_apszCompass_names[(short)g_facing]);
    print_string(", and are ");
    g_fPlural = g_dungeon_number - 1;
    "  level^^s^"[0] = g_dungeon_number + 0x30;
    print_string("  level^^s^");
    if (g_maze_data->level[0x15] == '\\0') {
      print_string(" below,\\n");
    }
    else {
      print_string(" above,\\n");
    }
    g_fPlural = g_party_row - 1;
    print_number((long)g_party_row,0);
    print_string(" square^^s^ north\\n");
    g_fPlural = g_party_col - 1;
    print_number((long)g_party_col,0);
    print_and_wait_continue(" square^^s^ east of the entry stairs.");
  }
  else {
    print_string(g_apszCompass_names[g_city_facing]);
    print_and_wait_continue(" and are in Skara Brae.");
  }
  clear_requester();
}"""),
    ("""        switch(g_wind_msg_arg) {
        case -8:
        case -6:""",
     """        switch(g_wind_msg_arg) {
        case -7:
        case -5:"""),
    ("""          g_scroll_speed--;
          break;
        case -7:
        case -5:""",
     """          g_scroll_speed++;
          break;
        case -8:
        case -6:"""),
    ("""          g_scroll_speed++;
        }
      }
      else {
        g_scroll_speed = 9 - (char)(g_wind_msg_arg / 0x6f);
      }""",
     """          g_scroll_speed--;
        }
      }
      else {
        g_scroll_speed = 9 - g_wind_msg_arg / 0x6f;
      }"""),
    ("""  short item;
  BT_TUNE2 tune;
  ushort bard_slot;
  
  item = find_instrument(g_spell_caster_slot);
  if (item == 0) {""",
     """  BT_TUNE2 tune;
  ushort bard_slot;
  
  if (find_instrument(g_spell_caster_slot) == 0) {"""),
    ("""      print_cast_list_entry(g_spell_caster_slot);
      item = find_equipped_item_of_power(g_spell_caster_slot,5);
      if (item == 0) {""",
     """      print_cast_list_entry(g_spell_caster_slot);
      if (find_equipped_item_of_power(g_spell_caster_slot,5) == 0) {"""),
    ("""        g_characters[g_party_slot_to_char[g_spell_caster_slot]].
        wSongs_left = g_characters
                      [g_party_slot_to_char[g_spell_caster_slot]].
                      wSongs_left - 1;""",
     """        g_characters[g_party_slot_to_char[g_spell_caster_slot]].wSongs_left -= 1;"""),
    ("""      if ((long)g_characters[g_party_slot_to_char[g_spell_caster_slot]]
               .dwEffect_timer < 0x15) {
        music_restore_vibrato();
      }
      else {
        music_set_deep_vibrato();
      }""",
     """      if (0x14 < (long)g_characters[g_party_slot_to_char[g_spell_caster_slot]]
                .dwEffect_timer) {
        music_set_deep_vibrato();
      }
      else {
        music_restore_vibrato();
      }"""),
    ("""  show_panel(PANEL_COMPASS);
  facing = g_city_facing;
  if (g_picture_set != PICSET_CITY) {
    facing = g_facing;
  }
  update_compass_panel(facing);""",
     """  show_panel(PANEL_COMPASS);
  facing = g_picture_set != PICSET_CITY ? g_facing : g_city_facing;
  update_compass_panel(facing);"""),
    ("""  n = 0;
  do {
    n++;
    do {
                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */
      res = Fread(handle, 0x11, rec);
      if (0 <= res) break;
      retry = disk_error_retry();
    } while (retry == FALSE);
  } while ((n < 100) && (rec[0] != '\\0'));
  if (rec[0] == '\\0') {
    n--;
                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */
    Fseek(-0x11, handle, 1);
    entry->bSlot = (byte)n;
    do {
                    /* long Fwrite(short handle, long count, void *buf)   [GEMDOS $40] */
      res = Fwrite(handle, 0x11, entry);
      if (0 <= res) break;
      retry = disk_error_retry();
    } while (retry == FALSE);
                    /* long Fclose(short handle)   [GEMDOS $3E] */
    Fclose(handle);
    add_dir_entry(entry);
  }
  else {
                    /* long Fclose(short handle)   [GEMDOS $3E] */
    Fclose(handle);
    n = -1;
  }
  return n;
}""",
     """  n = 0;
  do {
    n++;
    do {
                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */
      if (0 <= Fread(handle, 0x11, rec)) break;
    } while (disk_error_retry() == FALSE);
  } while ((n < 100) && (rec[0] != '\\0'));
  if (rec[0] == '\\0') {
    n--;
                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */
    Fseek(-0x11, handle, 1);
    entry->bSlot = (char)n;
    do {
                    /* long Fwrite(short handle, long count, void *buf)   [GEMDOS $40] */
      if (0 <= Fwrite(handle, 0x11, entry)) break;
    } while (disk_error_retry() == FALSE);
                    /* long Fclose(short handle)   [GEMDOS $3E] */
    Fclose(handle);
    add_dir_entry(entry);
    return n;
  }
                    /* long Fclose(short handle)   [GEMDOS $3E] */
  Fclose(handle);
  return -1;
}"""),
    ("""  short n;
  uint *pDst;
  
                    /* void * Physbase(void)   [XBIOS $02] */
  pDst = Physbase();
  for (n = 0; n < 32000; n++) {
    *pDst = 0;
    pDst++;
  }
}""",
     """  ulong zero;
  short n;
  uint *pDst;
  
                    /* void * Physbase(void)   [XBIOS $02] */
  g_screen_base = Physbase();
  pDst = g_screen_base;
  zero = 0;
  for (n = 0; n < 32000; n++) {
    *pDst++ = zero;
  }
}"""),
    ("""  g_valid_choice_mask =
       (ushort)(0xffff << (first & 0x3f)) & (ushort)(0xffff >> (0xf - last & 0x3f)) |
       g_valid_choice_mask;""",
     """  ushort a;
  
  a = 0xffffL >> (0xf - last);
  a &= 0xffffL << first;
  g_valid_choice_mask |= a;"""),
    ("""  short item;
  BOOL8 enough;
  ushort cost;
  
  cost = g_spell_cost[(short)g_spell_index];
  item = find_equipped_item_of_power(g_caster_slot,4);
  if (item != 0) {
    cost = (short)cost >> 1;
  }
  enough = cost <=
          g_characters[g_party_slot_to_char[g_caster_slot]].wSp;
  if (enough) {
    g_characters[g_party_slot_to_char[g_caster_slot]].wSp =
         g_characters[g_party_slot_to_char[g_caster_slot]].wSp -
         cost;
  }
  return (ushort)enough;
}""",
     """  short cost;
  
  cost = g_spell_cost[(short)g_spell_index];
  if (find_equipped_item_of_power(g_caster_slot,4) != 0) {
    cost >>= 1;
  }
  if (g_characters[g_party_slot_to_char[g_caster_slot]].wSp >= cost) goto enough;
  return 0;
enough:
  g_characters[g_party_slot_to_char[g_caster_slot]].wSp -= cost;
  return 1;
}"""),
    ("""  byte who;
  uint at;
  ushort i;
  
  at = (uint)from;
  who = g_party_slot_to_char[at];
  if (from < to) {
    for (i = from; i != to; i++) {
      g_party_slot_to_char[(short)i] = g_party_slot_to_char[(short)(i + 1)];
    }
  }
  else {
    for (i = from; i != to; i--) {
      g_party_slot_to_char[(short)i] = g_party_slot_to_char[(short)(i - 1)];
    }
  }
  at = (uint)to;
  g_party_slot_to_char[at] = who;
  redraw_screen();
}""",
     """  ushort i;
  ushort who;
  
  who = g_party_slot_to_char[from];
  if (from < to) {
    for (i = from; i != to; i++) {
      g_party_slot_to_char[(short)i] = g_party_slot_to_char[(short)i + 1];
    }
  }
  else {
    for (i = from; i != to; i--) {
      g_party_slot_to_char[(short)i] = g_party_slot_to_char[(short)i - 1];
    }
  }
  g_party_slot_to_char[to] = who;
  redraw_screen();
}"""),
    ("""  TEXT_ELEMENT *list;
  short slot;
  
  refresh_cast_list();
  for (slot = 0; slot < 7; slot++) {
    if ((g_characters[g_party_slot_to_char[slot]].status & ST_EMPTY) == 0) {
      list = g_cast_rows + g_party_slot_to_char[slot];
    }
    else {
      list = g_text_elements;
    }
    draw_element_list(list,0,slot << 3);
  }
}""",
     """  short slot;
  
  refresh_cast_list();
  for (slot = 0; slot < 7; slot++) {
    if ((g_characters[g_party_slot_to_char[slot]].status & ST_EMPTY) != 0) {
      draw_element_list(g_text_elements,0,slot << 3);
    }
    else {
      draw_element_list(g_cast_rows + g_party_slot_to_char[slot],0,slot << 3);
    }
  }
}"""),
    ("""  byte turns;
  long rand;
  BT_FACING facing;
  
  turns = g_spell_param[(short)g_spell_index];
  if (turns == 0xff) {
    g_cCompass_turns = -1;
  }
  else {
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cCompass_turns = turns + ((byte)rand & 0xf) + '\\x01';
  }""",
     """  short turns;
  BT_FACING facing;
  
  turns = g_spell_param[(short)g_spell_index];
                    /* long Random(void)   [XBIOS $11] */
  g_cCompass_turns = turns != 0xff ? (Random() & 0xf) + turns + 1 : -1;"""),
    ("""  short dy;
  short dx;
  BT_WALL_DIR shift_left;
  BT_WALL_DIR shift_ahead;
  BT_WALL_DIR shift_right;
  
  if (g_facing == FACE_NORTH) {
    shift_right = WALLDIR_EAST;
    shift_ahead = WALLDIR_NORTH;
    shift_left = WALLDIR_WEST;
    dx = 1;
LAB_000268ec:
    dy = 0;
  }
  else {
    if (g_facing == FACE_SOUTH) {
      shift_right = WALLDIR_WEST;
      shift_ahead = WALLDIR_SOUTH;
      shift_left = WALLDIR_EAST;
      dx = -1;
      goto LAB_000268ec;
    }
    if (g_facing == FACE_EAST) {
      shift_right = WALLDIR_SOUTH;
      shift_ahead = WALLDIR_EAST;
      shift_left = WALLDIR_NORTH;
      dy = 1;
    }
    else {
      if (g_facing != FACE_WEST) goto LAB_00026948;
      shift_right = WALLDIR_NORTH;
      shift_ahead = WALLDIR_WEST;
      shift_left = WALLDIR_SOUTH;
      dy = -1;
    }
    dx = 0;
  }
  draw_dungeon_view(dx,dy,shift_left,shift_ahead,shift_right);
LAB_00026948:
  if (g_bPhase_door != false) {
    g_view_cells[3] = 0;
  }
}""",
     """  short dy;
  short dx;
  
  if (g_facing == FACE_NORTH) {
    draw_dungeon_view(1,0,WALLDIR_WEST,WALLDIR_NORTH,WALLDIR_EAST);
  }
  else if (g_facing == FACE_SOUTH) {
    draw_dungeon_view(-1,0,WALLDIR_EAST,WALLDIR_SOUTH,WALLDIR_WEST);
  }
  else if (g_facing == FACE_EAST) {
    draw_dungeon_view(0,1,WALLDIR_NORTH,WALLDIR_EAST,WALLDIR_SOUTH);
  }
  else if (g_facing == FACE_WEST) {
    draw_dungeon_view(0,-1,WALLDIR_SOUTH,WALLDIR_WEST,WALLDIR_NORTH);
  }
  if (g_bPhase_door != false) {
    g_view_cells[3] = 0;
  }
}"""),
    ("""  byte bit;
  long res;
  BOOL16 retry;
""",
     """  BOOL16 bit;
  long res;
  BOOL16 retry;
"""),
    ("""  bit = *g_res.pBit_pos & g_res.bBit_mask;
  g_res.bBit_mask = g_res.bBit_mask >> 1;
  if (g_res.bBit_mask == 0) {
    g_res.bBit_mask = 0x80;
    g_res.pBit_pos++;
  }
  return (ushort)(bit != 0);
}""",
     """  bit = (*g_res.pBit_pos & g_res.bBit_mask) != 0;
  if ((g_res.bBit_mask >>= 1) == 0) {
    g_res.bBit_mask = 0x80;
    g_res.pBit_pos++;
  }
  return bit;
}"""),
    ("""        g_monster_special = MATK_STONE;
        apply_status_effect(group | 0x80);""",
     """        g_monster_special = MATK_STONE;
        apply_status_effect(chance);"""),
    ("""  byte ch;
  short len;
  long scaled;
  long at;
  long value;
  
  print_char(10);
  len = prompt_name_input();
  if (len == 0) {
LAB_00012f66:
    value = 0;
  }
  else {
    value = 0;
    for (at = 0; g_pInput_text[at] != '\\0'; at++) {
      if (((byte)g_pInput_text[at] < 0x30) || (0x39 < (byte)g_pInput_text[at]))
      goto LAB_00012f66;
      ch = g_pInput_text[at];
      scaled = value * 10;
      value = (ulong)ch + scaled + -0x30;
    }
  }
  return value;
}""",
     """  long value;
  short at;
  
  print_char(10);
  if (prompt_name_input() == 0) goto no_number;
  value = 0;
  for (at = 0; g_pInput_text[at] != '\\0'; at++) {
    if ((((byte *)g_pInput_text)[at] < 0x30) || (0x39 < ((byte *)g_pInput_text)[at]))
    goto no_number;
    value = ((byte *)g_pInput_text)[at] + value * 10 - 0x30;
  }
  return value;
no_number:
  return 0;
}"""),
    ("""    str[(short)i] = *pName;
    pName++;""",
     """    str[(short)i] = *pName++;"""),
    ("""  group = 3;
  do {
    if ((short)group < 0) {
      chance = (ushort)(byte)g_eff_disbelieve;
      if (0x80 < chance) {
        g_eff_disbelieve = '\\0';
      }
      return chance;
    }""",
     """  group = 3;
  do {
    if ((short)group < 0) goto settle;
    chance = group | 0x80;"""),
    ("""      g_caster_slot = 1;
      g_current_actor = (byte)(group | 0x80);
      g_random_target = (byte)resolve_hit_check();""",
     """      g_caster_slot = 1;
      g_current_actor = chance;
      g_random_target = resolve_hit_check();"""),
    ("""    group--;
  } while( true );
}""",
     """    group--;
  } while( true );
settle:
  if (0x80 < (ushort)(byte)g_eff_disbelieve) {
    g_eff_disbelieve = '\\0';
  }
}"""),
    ("""  row = g_text_row;
  (linea_regs.pLa_vars)->nX1 = g_text_x + 0xaf + g_text_col * 6;
  (linea_regs.pLa_vars)->nY1 = row * 8 + 0xf;
  (linea_regs.pLa_vars)->nX2 = 0x130;
  (linea_regs.pLa_vars)->nY2 = row * 8 + 0x17;""",
     """  row = g_text_row * 8 + 0xf;
  (linea_regs.pLa_vars)->nX1 = g_text_col * 6 + ((short)(0xad + g_text_x) + 2);
  (linea_regs.pLa_vars)->nY1 = row;
  (linea_regs.pLa_vars)->nX2 = 0x130;
  (linea_regs.pLa_vars)->nY2 = row + 8;"""),
    ("""  long a;
  HUFF_NODE *pNode;
  ulong off;
  
  a = g_huff_node_count;
  if (g_huff_node_count < 0x300) {
    g_huff_node_count++;
    off = a * 10;
    pNode = (HUFF_NODE *)((long)&g_huff_nodes[0].pLeft + off);
    *(uint *)((long)&g_huff_nodes[0].pRight + off) = 0;
    pNode->pLeft = (void *)0x0;
  }
  else {
    print_string("\\nout of nodes for Huffman");
                    /* long Cconin(void)   [GEMDOS $01] */
    Cconin();
    pNode = (HUFF_NODE *)0x0;
  }
  return pNode;
}""",
     """  HUFF_NODE *pNode;
  
                    /* long Cconin(void)   [GEMDOS $01] */
  if (0x300 <= g_huff_node_count) {
    print_string("\\nout of nodes for Huffman");
    Cconin();
    return (HUFF_NODE *)0x0;
  }
  pNode = &g_huff_nodes[g_huff_node_count++];
  pNode->pRight = (void *)0x0;
  pNode->pLeft = (void *)0x0;
  return pNode;
}"""),
    ("""  ushort *pLevel;
  
  if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_CONJURER) {
    pLevel = g_characters[g_party_slot_to_char[party_slot]].pSpell_level + 1;
  }
  else if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_MAGICIAN) {
    pLevel = g_characters[g_party_slot_to_char[party_slot]].pSpell_level + 2;
  }
  else if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_SORCERER) {
    pLevel = g_characters[g_party_slot_to_char[party_slot]].pSpell_level;
  }
  else {
    if (g_characters[g_party_slot_to_char[party_slot]].cls != CLASS_WIZARD) {
      return;
    }
    pLevel = g_characters[g_party_slot_to_char[party_slot]].pSpell_level + 3;
  }
  *pLevel = *pLevel + 1;
}""",
     """  if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_CONJURER) {
    g_characters[g_party_slot_to_char[party_slot]].pSpell_level[1]++;
  }
  else if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_MAGICIAN) {
    g_characters[g_party_slot_to_char[party_slot]].pSpell_level[2]++;
  }
  else if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_SORCERER) {
    g_characters[g_party_slot_to_char[party_slot]].pSpell_level[0]++;
  }
  else if (g_characters[g_party_slot_to_char[party_slot]].cls == CLASS_WIZARD) {
    g_characters[g_party_slot_to_char[party_slot]].pSpell_level[3]++;
  }
}"""),
    ("""      g_characters[g_party_slot_to_char[slot]].wSp =
           g_characters[g_party_slot_to_char[slot]].wSp + 1;
      n++;""",
     """      g_characters[g_party_slot_to_char[slot]].wSp += 1;
      n++;"""),
    ("""  byte min;
  short value;
  
  min = (&g_race_attr_min[race].bSt)[attrib];
  value = roll_dice(7,2,1);
  value += (char)min;
  if (0x12 < value) {""",
     """  char min;
  short value;
  
  min = ((char (*)[5])g_race_attr_min)[race][attrib];
  value = roll_dice(7,2,1) + min;
  if (0x12 < value) {"""),
    ("""  long rand;
  ushort type;
  
  type = g_monster_group_type[(short)(monster & 0x7f)];
  if (type == 0) {
    type = 0x20;
  }
                    /* long Random(void)   [XBIOS $11] */
  rand = Random();
  return ((ushort)rand & 7) + ((short)type >> 3);
}""",
     """  short type;
  
  monster &= 0x7f;
  type = g_monster_group_type[(short)monster];
  if (type == 0) {
    type = 0x20;
  }
  type = type >> 3;
                    /* long Random(void)   [XBIOS $11] */
  type += Random() & 7;
  return type;
}"""),
    ("""  gate = 0;
  while ((gate < 0x15 &&
         ((mirror_row != (char)g_gate_id[gate] ||
          (col != (char)g_gate_id[(short)(gate + 1)]))))) {
    gate += 2;
  }
  if (0x14 < gate) {
    gate = 0;
  }
  gate = gate >> 1;
  if (g_city_facing != (short)(char)g_gate_facing[gate]) {""",
     """  gate = 0;
  while ((gate < 0x15 &&
         ((mirror_row != ((char *)g_gate_id)[gate] ||
          (col != ((char *)g_gate_id)[(short)(gate + 1)]))))) {
    gate += 2;
  }
  if (0x15 <= gate) {
    gate = 0;
  }
  gate >>= 1;
  if (g_city_facing != ((char *)g_gate_facing)[gate]) {"""),
    ("""    huffman_decompress(&len,2);
    if (len < 1) break;""",
     """    huffman_decompress(&len,2);
    if (len <= 0) break;"""),
    ("""    g_anim_base[n] = dest;
    dest += (len / 2) * 2;
    n++;""",
     """    g_anim_base[n++] = dest;
    dest += (long)(len / 2) * 2;"""),
    ("""  BT_PANEL panel;
  char cmd_pause [2];
  char cmd_resume [2];
  short k;
  BT_PANEL j;
""",
     """  char cmd_pause [2];
  char cmd_resume [2];
  short k;
  BT_PANEL j;
"""),
    ("""    j = PANEL_LIGHT;
    while (panel = j, (short)j < 5) {
      j += PANEL_LEVITATION;
      redraw_panel(panel);
    }""",
     """    j = PANEL_LIGHT;
    while ((short)j < 5) {
      redraw_panel(j++);
    }"""),
    ("""  short at;
  char *pSrc;
  
  if ((g_characters[g_party_slot_to_char[party_slot]].status & ST_EMPTY) == 0) {
    pSrc = g_cast_rows[g_party_slot_to_char[party_slot]].pText;
    for (at = 0; at < 0x10; at++) {
      out[at] = *pSrc;
      pSrc++;
    }
    while (at = at + -1, out[at] == ' ') {
      out[at] = '\\0';
    }
  }
  else {
    *out = '\\0';
  }
}""",
     """  char *pSrc;
  short at;
  
  if ((g_characters[g_party_slot_to_char[party_slot]].status & ST_EMPTY) != 0) {
    *out = '\\0';
  }
  else {
    pSrc = g_cast_rows[g_party_slot_to_char[party_slot]].pText;
    for (at = 0; at < 0x10; at++) {
      out[at] = *pSrc++;
    }
    while (out[--at] == ' ') {
      out[at] = '\\0';
    }
  }
}"""),
    ("""  byte *pBonus;
  
  if (g_caster_slot < 0x80) {
    pBonus = g_slot_attr_bonus + (g_current_actor & 0x7f);
  }
  else {
    pBonus = g_monster_hit_bonus + (g_current_actor & 0x7f);
  }
  *pBonus = g_boost_amount[g_spell_param[(short)g_spell_index]] + *pBonus;
  redraw_status_area2();
}""",
     """  short param;
  
  param = g_spell_param[(short)g_spell_index];
  if (0x7f < g_caster_slot) {
    g_monster_hit_bonus[(ushort)(g_current_actor & 0x7f)] += g_boost_amount[param];
  }
  else {
    g_slot_attr_bonus[(ushort)(g_current_actor & 0x7f)] += g_boost_amount[param];
  }
  redraw_status_area2();
}"""),
    ("""  BT_DIRENT *entry;
  short res;
  char *s;
  
  redraw_screen();
  a1->type = DIRENT_PARTY;
  a1->pName[0xe] = '\\0';
  entry = find_dir_entry_by_name(a1->pName);
  if (entry == (BT_DIRENT *)0x0) {
    res = read_name_list(a1);
    entry = a1;
    if (res < 0) {
      clear_requester();
      s = "No room left";
      goto LAB_0001c40a;
    }
  }
  else if (entry->type != DIRENT_PARTY) {
    s = "\\n\\nThere is a character with that same name.";
LAB_0001c40a:
    print_and_wait_continue(s);
    return;
  }
  save_party_roster(entry);
}""",
     """  char *s;
  short res;
  BT_DIRENT *entry;
  
  redraw_screen();
  a1->type = DIRENT_PARTY;
  a1->pName[0xe] = '\\0';
  if ((entry = find_dir_entry_by_name(a1->pName)) != (BT_DIRENT *)0x0) {
    if (entry->type == DIRENT_PARTY) {
      save_party_roster(entry);
      return;
    }
    print_and_wait_continue("\\n\\nThere is a character with that same name.");
    return;
  }
  if ((res = read_name_list(a1)) < 0) goto no_room;
  save_party_roster(a1);
  return;
no_room:
  clear_requester();
  print_and_wait_continue("No room left");
}"""),
    ("""  uint cmp;
  short slot;
  char name_buf [20];
  
  cmp = 0;
  slot = 1;
  while( true ) {
    if (6 < slot) {
      return cmp & 0xffff0000;
    }
    format_char_name(slot,name_buf);
    cmp = strcmp(name,name_buf);
    if ((short)cmp == 0) break;
    slot++;
  }
  return 1;
}""",
     """  char name_buf [20];
  short slot;
  
  for (slot = 1; slot < 7; slot++) {
    format_char_name(slot,name_buf);
    if ((short)strcmp(name,name_buf) == 0) {
      return 1;
    }
  }
  return 0;
}"""),
    ("""  short handle;
  long res;
  BT_DIRENT *buf;
  BOOL16 retry;
  short mode;
  char name [18];
  short slot;
  short fhandle;
  
  handle = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);
  mode = 0;
  fhandle = handle;
  res = ((long)(short)(char)entry->bSlot) * 100;
                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */
  Fseek(res, handle, mode);
  slot = 1;
  do {
    if (6 < slot) {
                    /* long Fclose(short handle)   [GEMDOS $3E] */
      Fclose(fhandle);
      return;
    }
    format_char_name(slot,name);
    buf = find_dir_entry_by_name(name);
    do {
                    /* long Fwrite(short handle, long count, void *buf)   [GEMDOS $40] */
      res = Fwrite(fhandle, 0x10, buf);
      if (0 <= res) break;
      retry = disk_error_retry();
    } while (retry == FALSE);""",
     """  short handle;
  short slot;
  char name [18];
  BT_DIRENT *buf;
  long res;
  BOOL16 retry;
  
  handle = open_file_with_disk_prompt("nmatt",DISK_CHARACTER);
                    /* long Fseek(long offset, short handle, short mode)   [GEMDOS $42] */
  Fseek(((long)(short)*(char *)&entry->bSlot) * 100, handle, 0);
  for (slot = 1; slot < 7; slot++) {
    format_char_name(slot,name);
    buf = find_dir_entry_by_name(name);
    do {
                    /* long Fwrite(short handle, long count, void *buf)   [GEMDOS $40] */
      res = Fwrite(handle, 0x10, buf);
      if (0 <= res) break;
      retry = disk_error_retry();
    } while (retry == FALSE);"""),
    ("""      retry = disk_error_retry();
    } while (retry == FALSE);
    slot++;
  } while( true );
}""",
     """      retry = disk_error_retry();
    } while (retry == FALSE);
  }
                    /* long Fclose(short handle)   [GEMDOS $3E] */
  Fclose(handle);
}"""),
    ("""  short init;
  short result;
  short rating;
  
  if (g_caster_slot < 0x80) {
    rating = calc_hit_rating(g_caster_slot);
    rating += 2;
    init = roll_monster_initiative(g_current_actor);
  }
  else {
    rating = roll_monster_initiative(g_caster_slot);
    init = calc_hit_rating(g_current_actor);
    init += 2;
  }
  if (rating < init) {
    g_close_call = (short)(init + -4) <= rating;
    result = 1;
  }
  else {
    result = 0;
  }
  return result;
}""",
     """  short rating;
  short init;
  
  if (g_caster_slot < 0x80) {
    rating = calc_hit_rating(g_caster_slot) + 2;
    init = roll_monster_initiative(g_current_actor);
  }
  else {
    rating = roll_monster_initiative(g_caster_slot);
    init = calc_hit_rating(g_current_actor) + 2;
  }
  if (rating < init) {
    init -= 4;
    g_close_call = FALSE;
    if (rating >= init) {
      g_close_call = TRUE;
    }
    return 1;
  }
  return 0;
}"""),
    ("""  i = 0;
  while (i < 0x10) {
    palette[i] = 0;
    i++;
  }""",
     """  i = 0;
  while (i < 0x10) {
    palette[i++] = 0;
  }"""),
    ("""  short len;
  BOOL16 found;
  char *s;
  
  clear_requester();
  print_string("\\nSpell to cast:\\n");
  len = prompt_name_input();
  if (len == 4) {
    found = lookup_spell_by_code();
    if (found == FALSE) {
      s = "No spell by that name.";
    }
    else {
      if (((((g_magic_class == 0) &&
            (g_bSpell_level_req <=
             g_characters[g_party_slot_to_char[g_spell_caster_slot]].
             pSpell_level[0])) ||
           ((g_magic_class == 1 &&
            (g_bSpell_level_req <=
             g_characters[g_party_slot_to_char[g_spell_caster_slot]].
             pSpell_level[1])))) ||
          ((g_magic_class == 2 &&
           (g_bSpell_level_req <=
            g_characters[g_party_slot_to_char[g_spell_caster_slot]].
            pSpell_level[2])))) ||
         ((g_magic_class == 3 &&
          (g_bSpell_level_req <=
           g_characters[g_party_slot_to_char[g_spell_caster_slot]].
           pSpell_level[3])))) {
        return TRUE;
      }
      s = "You don\\'t know this spell";
    }
    print_line_delay(s);
  }
  return FALSE;
}""",
     """
  
  clear_requester();
  print_string("\\nSpell to cast:\\n");
  if (prompt_name_input() != 4) {
    return FALSE;
  }
  if (lookup_spell_by_code() == FALSE) {
    print_line_delay("No spell by that name.");
    return FALSE;
  }
  if (((((g_magic_class == 0) &&
        (g_bSpell_level_req <=
         g_characters[g_party_slot_to_char[g_spell_caster_slot]].
         pSpell_level[0])) ||
       ((g_magic_class == 1 &&
        (g_bSpell_level_req <=
         g_characters[g_party_slot_to_char[g_spell_caster_slot]].
         pSpell_level[1])))) ||
      ((g_magic_class == 2 &&
       (g_bSpell_level_req <=
        g_characters[g_party_slot_to_char[g_spell_caster_slot]].
        pSpell_level[2])))) ||
     ((g_magic_class == 3 &&
      (g_bSpell_level_req <=
       g_characters[g_party_slot_to_char[g_spell_caster_slot]].
       pSpell_level[3])))) {
    goto knows;
  }
  print_line_delay("You don\\'t know this spell");
  return FALSE;
knows:
  return TRUE;
}"""),
    ("""    match = strcmp(g_pInput_text,"TARJAN");
    if ((short)match == 0) {
                    /* The password is TARJAN -- the name of the game's own final enemy, which the
                       priest immediately tells you not to say so loudly.  Sets g_dungeon_number 1
                       and PICSET_MAD_GOD and returns TRUE, which city_building_dispatch turns into
                       3: leave the city for the catacombs. */
      print_line_delay(
                      "\\n\\"Speak not the name of the High One so loudly, lest he awaken,\\" the priest says. \\"Enter the catacombs, believer.\\""
                      );
      g_dungeon_number = 1;
      g_picture_set = PICSET_MAD_GOD;
      return TRUE;
    }
                    /* Any other answer: "Quit thy babbling," a six-tick delay, and back to the
                       prompt.  Unlimited attempts, no penalty. */
    print_string("\\n\\"Quit thy babbling,\\" the priest says.");
    scroll_delay(6);
  } while( true );
}""",
     """    match = strcmp(g_pInput_text,"TARJAN");
    if ((short)match == 0) goto believer;
                    /* Any other answer: "Quit thy babbling," a six-tick delay, and back to the
                       prompt.  Unlimited attempts, no penalty. */
    print_string("\\n\\"Quit thy babbling,\\" the priest says.");
    scroll_delay(6);
  } while( true );
believer:
                  /* The password is TARJAN -- the name of the game's own final enemy, which the
                     priest immediately tells you not to say so loudly.  Sets g_dungeon_number 1
                     and PICSET_MAD_GOD and returns TRUE, which city_building_dispatch turns into
                     3: leave the city for the catacombs. */
    print_line_delay(
                    "\\n\\"Speak not the name of the High One so loudly, lest he awaken,\\" the priest says. \\"Enter the catacombs, believer.\\""
                    );
    g_dungeon_number = 1;
    g_picture_set = PICSET_MAD_GOD;
  return TRUE;
}"""),
    ("""  uint found;
  
  found = find_party_member_by_name(a1->pName);
  if ((short)found == 0) {
    if (a1->type == DIRENT_CHARACTER) {
      load_member_from_disk(a1->pName,6);
    }
    else {
      load_party_roster(a1);
    }
  }
  else {
    clear_requester();
    print_string("\\n\\nThat member is already in the party.");
    prompt_continue2(1);
  }""",
     """  if (find_party_member_by_name(a1->pName) != 0) {
    clear_requester();
    print_string("\\n\\nThat member is already in the party.");
    prompt_continue2(1);
  }
  else if (a1->type == DIRENT_CHARACTER) {
    load_member_from_disk(a1->pName,6);
  }
  else {
    load_party_roster(a1);
  }"""),
    ("""    if (g_city_facing != 1) {
      sample_city_view(1,0,0,-1);""",
     """    if (g_city_facing == 1) {
      sample_city_view(-1,0,0,1);
    }
    else {
      sample_city_view(1,0,0,-1);"""),
    ("""      clear_city_view_row(2);
      return;
    }
    sample_city_view(-1,0,0,1);
  }""",
     """      clear_city_view_row(2);
      return;
    }
  }"""),
    ("""  BT_INPUT key;
  short tune;
""",
     """  BT_INPUT key;
"""),
    ("""  if (((short)key < 0x31) || (0x36 < (short)key)) {
    if (((short)key < 0x110) || (0x115 < (short)key)) {
      tune = -1;
    }
    else {
      tune = key - INPUT_MENU_3;
    }
  }
  else {
    tune = key - INPUT_PARTY_1;
  }
  return tune;
}""",
     """  if (((short)key < 0x31) || (0x36 < (short)key)) goto menu_keys;
  return (short)key - INPUT_PARTY_1;
no_tune:
  return -1;
menu_keys:
  if (((short)key < 0x110) || (0x115 < (short)key)) goto no_tune;
  return (short)key - INPUT_MENU_3;
}"""),
    ("""        if ((g_characters[g_party_slot_to_char[(short)(key - 0x30)]].status &
            ST_EMPTY) == 0) {
          view_character(key - 0x30);
          goto mad_god_redraw;
        }""",
     """        if ((g_characters[g_party_slot_to_char[(short)key - 0x30]].status &
            ST_EMPTY) == 0) {
          view_character((short)key - 0x30);
          goto mad_god_redraw;
        }"""),
    ("""  short chosen;
  short i;
  
  chosen = prompt_cancel_only(g_dir_count,print_dir_entry,0L,0L);
  if (chosen == -1) {
    chosen = 0;
  }
  else {
    i = 0;
    while (i < 17) {
      *out = g_dir_entries[chosen].pName[i];
      out++;
      i++;
    }
    chosen++;
  }
  return chosen;
}""",
     """  short i;
  short chosen;
  
  chosen = prompt_cancel_only(g_dir_count,print_dir_entry,0L,0L);
  if (chosen == -1) goto none;
  i = 0;
  while (i < 17) {
    *out++ = ((char (*)[17])g_dir_entries)[chosen][i++];
  }
  return chosen + 1;
none:
  return 0;
}"""),
    ("""  turns = g_spell_param[(short)g_spell_index];
  if (turns == 0xff) {
    g_cDetect_turns = -1;
  }
  else {
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cDetect_turns = turns + ((byte)rand & 0xf) + 1;
  }""",
     """  turns = g_spell_param[(short)g_spell_index];
  if (turns != 0xff) {
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cDetect_turns = (rand & 0xf) + turns + 1;
  }
  else {
    g_cDetect_turns = 0xff;
  }"""),
    ("""  turns = g_spell_param[(short)g_spell_index];
  if (turns == 0xff) {
    g_cArmor_turns = -1;
  }
  else {
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cArmor_turns = turns + ((byte)rand & 0xf) + '\\x01';
  }""",
     """  turns = g_spell_param[(short)g_spell_index];
  if (turns != 0xff) {
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cArmor_turns = (rand & 0xf) + turns + 1;
  }
  else {
    g_cArmor_turns = 0xff;
  }"""),
    ("""  byte turns;
  long rand;
  
  g_bDetect_level""",
     """  short turns;
  long rand;
  
  g_bDetect_level"""),
    ("""  byte turns;
  long rand;
  
  turns = g_spell_param[(short)g_spell_index];
  if (turns != 0xff) {
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cArmor_turns""",
     """  short turns;
  long rand;
  
  turns = g_spell_param[(short)g_spell_index];
  if (turns != 0xff) {
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cArmor_turns"""),
    ("""  byte turns;
  long rand;
  
  if (g_levit_turns[g_spell_param[(short)g_spell_index]] == 0xff) {
    g_cLevitation_turns = -1;
  }
  else {
    turns = g_levit_turns[g_spell_param[(short)g_spell_index]];
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cLevitation_turns = turns + ((byte)rand & 0xf) + 1;
  }""",
     """  byte turns;
  short param;
  long rand;
  
  param = g_spell_param[(short)g_spell_index];
  if (g_levit_turns[param] != 0xff) {
    turns = g_levit_turns[param];
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cLevitation_turns = (rand & 0xf) + 1 + turns;
  }
  else {
    g_cLevitation_turns = 0xff;
  }"""),
    ("""  long at;
  
  at = 0;
  while( true ) {
    if (n <= at) {
      return 1;
    }
    if ((short)*a != (short)*b) break;
    at++;
    b++;
    a++;
  }
  return 0;
}""",
     """  long at;
  
  for (at = 0; at < n; at++) {
    if (*a++ != *b++) {
      return 0;
    }
  }
  return 1;
}"""),
    ("""  ushort item;
  short at;
  uint slot;
  
  at = 0;
  while( true ) {
    if (7 < at) {
      return 0;
    }
    slot = (uint)b;
    item = g_characters[g_party_slot_to_char[slot]].pItems[at];
    if (((g_item_type_by_id[(short)(item & 0xff)] & 0xf) == a) && ((item & 0x8000) != 0)) break;
    at++;
  }
  return item & 0xff;
}""",
     """  short at;
  ushort item;
  uint slot;
  
  for (at = 0; at < 8; at++) {
    slot = (uint)b;
    item = g_characters[g_party_slot_to_char[slot]].pItems[at];
    if (((g_item_type_by_id[(short)(item & 0xff)] & 0xf) == a) && ((item & 0x8000) != 0)) {
      return item & 0xff;
    }
  }
  return 0;
}"""),
    ("""  while( true ) {
    if (count < 1) {
      return 0xff;
    }
    if ((g_party_row == (ushort)g_maze_data->level[offset]) &&
       (g_party_col == (ushort)g_maze_data->level[offset + 1])) break;
    offset += 2;
    count--;
  }
  return offset;
}""",
     """  while( true ) {
    if (count <= 0) goto no_match;
    if ((g_party_row == (ushort)((byte *)g_maze_data)[offset + 0x400]) &&
       (g_party_col == (ushort)((byte *)g_maze_data)[offset + 0x401])) {
      return offset;
    }
    offset += 2;
    count--;
  }
no_match:
  return 0xff;
}"""),
    ("""  long cmp;
  ushort i;
  
  i = 0;
  while( true ) {
    if (g_dir_count <= i) {
      return (BT_DIRENT *)0x0;
    }
    cmp = strcmp(g_dir_entries[(short)i].pName,name);
    if ((short)cmp == 0) break;
    i++;
  }
  return g_dir_entries + (short)i;
}""",
     """  long cmp;
  ushort i;
  
  for (i = 0; i < g_dir_count; i++) {
    cmp = strcmp(((char (*)[17])g_dir_entries)[(short)i],name);
    if ((short)cmp == 0) {
      return (BT_DIRENT *)(((char (*)[17])g_dir_entries) + (short)i);
    }
  }
  return (BT_DIRENT *)0x0;
}"""),
    ("""  char *name;
  
  switch(tavern_index) {
  case 1:
                    /* index 1, city row 28 -- "Archmage Inn" */
    name = "Archmage Inn";
    break;
  default:
                    /* The default -- "Tavern".  Twelve of the nineteen indices land here, and so
                       does anything out of range, so an unnamed tavern is the common case and the
                       seven named ones are the exception. */
    name = "Tavern";
    break;
  case 5:
                    /* index 5, city row 24 -- "Scarlet Bard" */
    name = "Scarlet Bard";
    break;
  case 6:
                    /* index 6, city row 23 -- "Ask Y'Mother" */
    name = "Ask Y\\'Mother";
    break;
  case 7:
                    /* index 7, city row 22 -- "Dragonbreath" */
    name = "Dragonbreath";
    break;
  case 8:
                    /* index 8, city row 21 -- "Skull Tavern" */
    name = "Skull Tavern";
    break;
  case 0x12:
                    /* index 18, city row 11 -- "Drawnblade" */
    name = "Drawnblade";
    break;
  case 0x13:
                    /* index 19, city row 10 -- "Sinister Inn" */
    name = "Sinister Inn";
  }
  draw_picture_by_name(name);
}""",
     """  switch(tavern_index) {
  case 1:
                    /* index 1, city row 28 -- "Archmage Inn" */
    draw_picture_by_name("Archmage Inn");
    break;
  default:
                    /* The default -- "Tavern".  Twelve of the nineteen indices land here, and so
                       does anything out of range, so an unnamed tavern is the common case and the
                       seven named ones are the exception. */
    draw_picture_by_name("Tavern");
    break;
  case 5:
                    /* index 5, city row 24 -- "Scarlet Bard" */
    draw_picture_by_name("Scarlet Bard");
    break;
  case 6:
                    /* index 6, city row 23 -- "Ask Y'Mother" */
    draw_picture_by_name("Ask Y\\'Mother");
    break;
  case 7:
                    /* index 7, city row 22 -- "Dragonbreath" */
    draw_picture_by_name("Dragonbreath");
    break;
  case 8:
                    /* index 8, city row 21 -- "Skull Tavern" */
    draw_picture_by_name("Skull Tavern");
    break;
  case 0x12:
                    /* index 18, city row 11 -- "Drawnblade" */
    draw_picture_by_name("Drawnblade");
    break;
  case 0x13:
                    /* index 19, city row 10 -- "Sinister Inn" */
    draw_picture_by_name("Sinister Inn");
  }
}"""),
    ("""  clear_requester();
  g_dungeon_number = 1;
  g_picture_set = PICSET_HARKYN;
  return TRUE;
}""",
     """  clear_requester();
  g_picture_set = PICSET_HARKYN;
  g_dungeon_number = 1;
  return TRUE;
}"""),
    ("""  index = a1 + (char)g_picset_level_base[(short)g_picture_set] + -1;""",
     """  index = ((char *)g_picset_level_base)[(short)g_picture_set] + a1 + -1;"""),
    ("""  short res;
  ushort at;
  
  at = (ushort)g_spell_index;
  if (0x4e < at) {
    at -= 0xb;
  }
  if (0x50 < (short)at) {
    at = 0x51;
  }
  res = ((long (*)())g_spell_handlers[(short)at])();
  if (g_spell_blocked != false) {
    res = 0xff;
  }
  return res;
}""",
     """  short at;
  
  at = g_spell_index;
  if (0x4f <= at) {
    at -= 0xb;
  }
  if (0x51 <= at) {
    at = 0x51;
  }
  ((long (*)())g_spell_handlers[at])();
  if (g_spell_blocked != false) {
    return 0xff;
  }
}"""),
    ("""  short result;
  short i;
  
  clear_requester();
  load_bpics_wrapper(BPIC_ROBED_MEN);""",
     """  short i;
  
  clear_requester();
  load_bpics_wrapper(BPIC_ROBED_MEN);"""),
    ("""  g_fixed_encounter = 1;
  g_group_count = 3;
  result = combat_round();
  if (result == 0xff) {
    result = 0xff;
  }
  else if (g_combat_over == 0) {
    clear_current_cell_bits(0xfb);
    result = 1;
  }
  else {
    result = 6;
  }
  return result;
}""",
     """  g_fixed_encounter = 1;
  g_group_count = 3;
  if (combat_round() == 0xff) {
    return 0xff;
  }
  if (g_combat_over != 0) {
    return 6;
  }
  clear_current_cell_bits(0xfb);
  return 1;
}"""),
    ("""  char *pcMsg;
  short group;
  
  if (g_monster_group_count[0] == 0) {
    pcMsg = "\\nhostile party members!\\n\\n";
  }
  else {""",
     """  short group;
  
  if (g_monster_group_count[0] == 0) {
    print_string("\\nhostile party members!\\n\\n");
  }
  else {"""),
    ("""      if (group != 0) {
        if ((group == 3) || (g_monster_group_count[(short)(group + 1)] == 0)) {
          pcMsg = ", and ";
        }
        else {
          pcMsg = ", ";
        }
        print_string(pcMsg);
      }""",
     """      if (group != 0) {
        if ((group == 3) || (g_monster_group_count[(short)(group + 1)] == 0)) {
          print_string(", and ");
        }
        else {
          print_string(", ");
        }
      }"""),
    ("""    if (group < 4) {
      return;
    }
    pcMsg = ".\\n\\n";
  }
  print_string(pcMsg);
}""",
     """    if (group < 4) {
      return;
    }
    print_string(".\\n\\n");
  }
}"""),
    ("""    *pSrc++ ^= (char)at * 3 ^ (byte)index ^ check;""",
     """    *pSrc++ ^= (check ^ index ^ at * 3) & 0xff;"""),
    ("""        return BVar2 + g_list_sel - 0x10e;""",
     """        return g_list_sel + (short)BVar2 - 0x10e;"""),
    ("""      switch(g_wind_msg_arg) {
      case -4:
        g_list_sel++;
        break;
      case -3:
        g_list_sel--;
        break;
      case -2:
        g_list_sel += 9;
        break;
      case -1:
        g_list_sel -= 9;
      }""",
     """      switch(g_wind_msg_arg) {
      case -1:
        g_list_sel -= 9;
        break;
      case -2:
        g_list_sel += 9;
        break;
      case -3:
        g_list_sel--;
        break;
      case -4:
        g_list_sel++;
      }"""),
    ("""  byte bVar2;
  BOOL16 BVar1;
  
  bVar2 = (byte)g_characters[g_party_slot_to_char[party_slot]].wLevel;
  if (bVar2 < 0xd) {
                    /* Levels 1 to 12 come straight from the packed table at class * 13 + level. */
    BVar1 = check_xp_threshold(g_class_row
                                       [(ushort)((g_characters
                                                  [g_party_slot_to_char[party_slot]].
                                                  wLevel & 0xff) +
                                                g_characters
                                                [g_party_slot_to_char[party_slot]].
                                                cls * 0xd) + 10],
                               &g_characters[g_party_slot_to_char[party_slot]].
                                dwExperience);
  }
  else {""",
     """  byte bVar2;
  
  bVar2 = g_characters[g_party_slot_to_char[party_slot]].wLevel;
  if (bVar2 < 0xd) {
                    /* Levels 1 to 12 come straight from the packed table at class * 13 + level. */
    return (long)(short)check_xp_threshold
                        ((&g_class_row[10])
                         [(ushort)(bVar2 +
                                  g_characters[g_party_slot_to_char[party_slot]].
                                  cls * 0xd)],
                         &g_characters[g_party_slot_to_char[party_slot]].
                          dwExperience);
  }
  else {"""),
    ("""    check_xp_threshold(g_class_row
                               [(ushort)(g_characters
                                         [g_party_slot_to_char[party_slot]].cls * 0xd
                                        + 0xc) + 10],
                       &g_characters[g_party_slot_to_char[party_slot]].dwExperience);""",
     """    check_xp_threshold((&g_class_row[10])
                       [(ushort)(g_characters
                                 [g_party_slot_to_char[party_slot]].cls * 0xd + 0xc)],
                       &g_characters[g_party_slot_to_char[party_slot]].dwExperience);"""),
    ("""    BVar1 = has_enough_xp(&g_characters[g_party_slot_to_char[party_slot]].
                           dwExperience);
  }
  return (long)(short)BVar1;
}""",
     """    return (long)(short)has_enough_xp
                        (&g_characters[g_party_slot_to_char[party_slot]].
                          dwExperience);
  }
}"""),
    ("""  BOOL16 played;
  short action;
  
  do {
    g_spell_blocked = false;
    g_pfnRead_record = read_char_record;
    g_pfnWrite_record = write_char_record;
    for (action = PANEL_LIGHT; (short)action < 5; action = action + PANEL_LEVITATION) {
      close_panel(action);
    }
    played = adventurers_guild_menu();
    if (played == TRUE) {
      g_view_flag = FALSE;
      stop_song();
      return;
    }""",
     """  short action;
  
  do {
    g_spell_blocked = false;
    g_pfnRead_record = read_char_record;
    g_pfnWrite_record = write_char_record;
    for (action = PANEL_LIGHT; action < 5; action++) {
      close_panel(action);
    }
    if (adventurers_guild_menu() == TRUE) break;"""),
    ("""    do {
      action = city_main_loop();
      if ((action == 0) || (action == 0xff)) break;
      action = dungeon_loop();""",
     """    do {
      if (((action = city_main_loop()) == 0) || (action == 0xff)) break;
      action = dungeon_loop();"""),
    ("""    start_bard_song(TUNE_FALKENS_FURY,0x14);
  } while( true );
}""",
     """    start_bard_song(TUNE_FALKENS_FURY,0x14);
  } while( true );
  g_view_flag = FALSE;
  stop_song();
}"""),
    ("""  char *pcMsg;
  
  load_bpics(BPIC_TEMPLE);
  switch (city_row) {
  case 4:
    pcMsg = "1OO Blessings";
    break;
  case 11:
    pcMsg = "Great gods";
    break;
  case 17:
    pcMsg = "Greater gods";
    break;
  case 20:
    pcMsg = "Thief Temple";
    break;
  case 26:
    pcMsg = "Tmpl of Kiosk";
    break;
  default:
    pcMsg = "Greatest gods";
  }
  draw_picture_by_name(pcMsg);
}""",
     """  load_bpics(BPIC_TEMPLE);
  switch (city_row) {
  case 4:
    draw_picture_by_name("1OO Blessings");
    break;
  case 11:
    draw_picture_by_name("Great gods");
    break;
  case 17:
    draw_picture_by_name("Greater gods");
    break;
  case 20:
    draw_picture_by_name("Thief Temple");
    break;
  case 26:
    draw_picture_by_name("Tmpl of Kiosk");
    break;
  default:
    draw_picture_by_name("Greatest gods");
  }
}"""),
    ("""  BOOL16 bit;
  char n;""",
     """  byte acc;
  byte n;"""),
    ("""  byte acc;
  
  for (n = '\\0'; n != '\\b'; n = n + '\\x01') {
    bit = huffman_read_bit();
    acc = (byte)bit | acc << 1;
  }
  return acc;
}""",
     """  
  for (n = '\\0'; n != '\\b'; n++) {
    acc = acc << 1 | huffman_read_bit();
  }
  return acc;
}"""),
    ("""  if (g_light_turns[param] == 0xff) {
    g_cLight_turns = -1;
  }
  else {
    turns = g_light_turns[param];
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cLight_turns = turns + ((byte)rand & 0xf) + 1;
  }""",
     """  if (g_light_turns[param] != 0xff) {
    turns = g_light_turns[param];
                    /* long Random(void)   [XBIOS $11] */
    rand = Random();
    g_cLight_turns = (rand & 0xf) + 1 + turns;
  }
  else {
    g_cLight_turns = 0xff;
  }"""),
    ("""  long start;
  long now;
  
  start = read_system_timer();
  do {
    now = read_system_timer();
  } while (now < (short)(n * 7) + start);
}""",
     """  short ticks;
  long deadline;
  
  ticks = n * 7;
  deadline = read_system_timer() + ticks;
  do {
  } while (read_system_timer() < deadline);
}"""),
    ("""  ushort uVar1;
  short local_6;
  long iVar2;
  
  uVar1 = 0;
  iVar2 = 0;
  if ((g_characters[g_party_slot_to_char[party_slot]].status & ST_EMPTY) == 0) {
    for (local_6 = 0; uVar1 = (ushort)((uint)iVar2 >> 0x10), local_6 < 8; local_6++) {
      iVar2 = local_6 * 2 + g_party_slot_to_char[party_slot] * 100;
      if (g_characters[g_party_slot_to_char[party_slot]].pItems[local_6] == 0) {
        g_characters[g_party_slot_to_char[party_slot]].pItems[local_6] = item;
        return 1;
      }
    }
  }
  return 0;
}""",
     """  short at;
  
  if ((g_characters[g_party_slot_to_char[party_slot]].status & ST_EMPTY) == 0) {
    for (at = 0; at < 8; at++) {
      if (g_characters[g_party_slot_to_char[party_slot]].pItems[at] == 0) {
        g_characters[g_party_slot_to_char[party_slot]].pItems[at] = item;
        return 1;
      }
    }
  }
  return 0;
}"""),
    ("""  short n;
  uint *pOdd;
  uint *pRow;
  
  pRow = g_pView_buf;
  for (n = 0; n < 0x13b; n++) {
    pOdd = pRow + 1;
    *pRow = 0xffff;
    pRow += 2;
    *pOdd = 0xffff0000;
  }
  for (n = 0; n < 0x12d; n++) {
    pOdd = pRow + 1;
    *pRow = 0xffffffff;
    pRow += 2;
    *pOdd = 0xffff0000;
  }
}""",
     """  short n;
  uint *pRow;
  
  pRow = g_pView_buf;
  for (n = 0; n < 0x13b; n++) {
    *pRow++ = 0xffffL;
    *pRow++ = 0xffff0000;
  }
  for (n = 0; n < 0x12d; n++) {
    *pRow++ = 0xffffffff;
    *pRow++ = 0xffff0000;
  }
}"""),
    ("""      g_characters[g_party_slot_to_char[slot]].nHp =
           g_characters[g_party_slot_to_char[slot]].nHp -
           g_level_poison[g_dungeon_level];
      fAny = true;
      if (g_characters[g_party_slot_to_char[slot]].nHp < 1) {
        g_characters[g_party_slot_to_char[slot]].nHp = 0;
        g_characters[g_party_slot_to_char[slot]].status =
             g_characters[g_party_slot_to_char[slot]].status | ST_DEAD;
      }""",
     """      g_characters[g_party_slot_to_char[slot]].nHp -= g_level_poison[g_dungeon_level];
      fAny = true;
      if (g_characters[g_party_slot_to_char[slot]].nHp <= 0) {
        g_characters[g_party_slot_to_char[slot]].nHp = 0;
        g_characters[g_party_slot_to_char[slot]].status |= ST_DEAD;
      }"""),
    ("""  do {
    if (7 <= g_current_actor) {
      redraw_status_area();
      return 0;
    }
  } while (apply_status_effect(g_current_actor++) != 0xff);
  return 0xff;
}""",
     """  do {
    if (7 <= g_current_actor) goto done;
  } while (apply_status_effect(g_current_actor++) != 0xff);
  return 0xff;
done:
  redraw_status_area();
  return 0;
}"""),
    ("""  g_spell_caster_slot = party_slot;
  kind = (char)g_characters[g_party_slot_to_char[(short)party_slot]].cls;
  if (kind == '\\x03') {
    bard_play_tune_combat();
  }
  else if (('\\x05' < kind) && (kind < '\\n')) {
    return check_can_cast_spell();
  }
  return 0;
}""",
     """  g_spell_caster_slot = party_slot;
  kind = g_characters[g_party_slot_to_char[g_spell_caster_slot]].cls;
  if (kind == '\\x03') {
    bard_play_tune_combat();
  }
  else if (('\\x06' <= kind) && (kind <= '\\t')) {
    return check_can_cast_spell();
  }
  return 0;
}"""),
    ("""  if ((0x30 < key) && (key < 0x37)) {
    clear_requester();
    save_party_members(key - 0x30);
    g_characters[g_party_slot_to_char[(ushort)(key - 0x30)]].status =
         g_characters[g_party_slot_to_char[(ushort)(key - 0x30)]].status | ST_EMPTY
    ;
    redraw_screen();
  }""",
     """  if ((0x31 <= key) && (key <= 0x36)) {
    clear_requester();
    save_party_members(key - 0x30);
    g_characters[g_party_slot_to_char[(ushort)(key - 0x30)]].status |= ST_EMPTY;
    redraw_screen();
  }"""),
    ("""  short c;
  
  if (g_dir_entries[index].type == DIRENT_CHARACTER) {
    c = L' ';
  }
  else if (g_dir_entries[index].type == DIRENT_PARTY) {
    c = L'*';
  }
  else {
    c = L'@';
  }
  print_char(c);
  print_string(g_dir_entries[index].pName);
}""",
     """  print_char(((char (*)[17])g_dir_entries)[index][0x10] == DIRENT_CHARACTER ? L' ' :
             ((char (*)[17])g_dir_entries)[index][0x10] == DIRENT_PARTY ? L'*' : L'@');
  print_string(((char (*)[17])g_dir_entries)[index]);
}"""),
    ("""  clear_requester();
  print_string("Who will play?");
  g_spell_caster_slot = (byte)prompt_cancel();
  if (g_spell_caster_slot == 0) {
    clear_requester();
  }
  else {
    clear_requester();
    if ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].cls
         == CLASS_BARD) &&
       ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].
         status & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0)) {
      bard_play_tune_combat();
    }
    else {
      print_line_delay("\\n\\nHe can\\'t sing.");
      return 0;
    }
  }
}""",
     """  clear_requester();
  print_string("Who will play?");
  if ((g_spell_caster_slot = prompt_cancel()) == 0) goto cancelled;
  clear_requester();
  if ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].cls
       != CLASS_BARD) ||
     ((g_characters[g_party_slot_to_char[g_spell_caster_slot]].
       status & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) != 0)) {
    print_line_delay("\\n\\nHe can\\'t sing.");
    return 0;
  }
  bard_play_tune_combat();
  return;
cancelled:
  clear_requester();
}"""),
    ("""  ushort level;
  short res;
  ushort n;
  
  if ((g_caster_slot == 0) || (0x7f < g_caster_slot)) {
    spell_spectre_touch();
    if (g_spell_blocked == false) {
      return 0;
    }
  }
  else {
    g_damage_total = 0;
    g_monster_special = MATK_NONE;
    level = g_characters[g_party_slot_to_char[g_caster_slot]].wLevel;
    for (n = 1; n <= g_spell_param[(short)g_spell_index]; n++)
    {
      res = roll_dice(4,level + 1,0);
      g_damage_total += (long)res;
    }
    res = report_attack_damage();
    if (g_spell_blocked == false) {
      return res;
    }
  }
  return 0xff;
}""",
     """  ushort level;
  ushort n;
  
  if ((g_caster_slot == 0) || (0x7f < g_caster_slot)) {
    spell_spectre_touch();
    if (g_spell_blocked != false) goto blocked_ff;
    return 0;
  }
  g_damage_total = 0;
  g_monster_special = MATK_NONE;
  level = g_characters[g_party_slot_to_char[g_caster_slot]].wLevel;
  for (n = 1; n <= g_spell_param[(short)g_spell_index]; n++)
  {
    g_damage_total += (long)roll_dice(4,level + 1,0);
  }
  report_attack_damage();
  if (g_spell_blocked == false) goto answered;
blocked_ff:
  return 0xff;
answered:
  return;
}"""),
    ("""  short i;
  
  if (g_dir_count < 100) {
    i = 0;
    while (i < 17) {
      g_dir_entries[g_dir_count].pName[i] = *name;
      name++;
      i++;
    }
    g_dir_count++;
  }
}""",
     """  short i;
  
  if (g_dir_count < 100) {
    i = 0;
    while (i < 17) {
      ((char (*)[17])g_dir_entries)[g_dir_count][i++] = *name++;
    }
    g_dir_count++;
  }
}"""),
    ("""  g_anim_frame++;
  if (0xb < g_anim_frame) {
    g_anim_frame = 0;
    if (g_anPanel_active[0] != 0) {
      frame = g_anPanel_frame[0] + 1;
      if (g_anim_seq_light[frame] < 0) {
        frame = 0;
      }
      if (g_anim_seq_light[frame] != g_anim_seq_light[g_anPanel_frame[0]]) {
        draw_panel(PANEL_LIGHT,g_anim_seq_light[frame]);
      }
      g_anPanel_frame[0] = frame;
    }
    if (g_anPanel_active[1] != 0) {
      frame = g_anPanel_frame[1] + 1;
      if (g_anim_seq_levit[frame] < 0) {
        frame = 0;
      }
      if (g_anim_seq_levit[frame] != g_anim_seq_levit[g_anPanel_frame[1]]) {
        draw_panel(PANEL_LEVITATION,g_anim_seq_levit[frame]);
      }
      g_anPanel_frame[1] = frame;
    }
    if (g_anPanel_active[3] != 0) {
      frame = g_anPanel_frame[3] + 1;
      if (g_anim_seq_detect[frame] < 0) {
        frame = 0;
      }
      if (g_anim_seq_detect[frame] != g_anim_seq_detect[g_anPanel_frame[3]]) {
        draw_panel(PANEL_DETECT,g_anim_seq_detect[frame]);
      }
      g_anPanel_frame[3] = frame;
    }
  }
}""",
     """  if ((g_anim_frame += 1) < 12) {
    return 0;
  }
  g_anim_frame = 0;
  if (g_anPanel_active[0] != 0) {
    frame = g_anPanel_frame[0] + 1;
    if (g_anim_seq_light[frame] < 0) {
      frame = 0;
    }
    if (g_anim_seq_light[frame] != g_anim_seq_light[g_anPanel_frame[0]]) {
      draw_panel(PANEL_LIGHT,g_anim_seq_light[frame]);
    }
    g_anPanel_frame[0] = frame;
  }
  if (g_anPanel_active[1] != 0) {
    frame = g_anPanel_frame[1] + 1;
    if (g_anim_seq_levit[frame] < 0) {
      frame = 0;
    }
    if (g_anim_seq_levit[frame] != g_anim_seq_levit[g_anPanel_frame[1]]) {
      draw_panel(PANEL_LEVITATION,g_anim_seq_levit[frame]);
    }
    g_anPanel_frame[1] = frame;
  }
  if (g_anPanel_active[3] != 0) {
    frame = g_anPanel_frame[3] + 1;
    if (g_anim_seq_detect[frame] < 0) {
      frame = 0;
    }
    if (g_anim_seq_detect[frame] != g_anim_seq_detect[g_anPanel_frame[3]]) {
      draw_panel(PANEL_DETECT,g_anim_seq_detect[frame]);
    }
    g_anPanel_frame[3] = frame;
  }
}"""),
    ("""  byte ch;
  byte *pDst;
  byte buf [200];
  
  pDst = buf;
  while( true ) {
    ch = *msg & 0x7f;
    if (ch == 0x5c) break;
    if (ch == 0) {
      ch = 10;
    }
    *pDst = ch;
    pDst++;
    msg++;
  }
  *pDst = 0;
  print_string((char *)buf);
}""",
     """  char ch;
  char *pDst;
  char buf [200];
  
  pDst = buf;
  while( true ) {
    if ((ch = *msg++ & 0x7f) == 0x5c) break;
    *pDst++ = ch != '\\0' ? ch : '\\n';
  }
  *pDst = '\\0';
  print_string(buf);
}"""),
    # Spellings the earlier passes rewrite out from under LATE: these are
    # matched against the finished text, after step_operators and the rest.
    ("""  short result;
  long timer;
  
                    /* long Super(void *stack)   [GEMDOS $20] */
  g_pSuper_ssp = (void *)Super(0x0);
  timer = *g_pHz200;
                    /* long Super(void *stack)   [GEMDOS $20] */
  Super(g_pSuper_ssp);
  if (timer < g_next_poll_tick) {
    result = 0;
  }
  else {
    g_next_poll_tick = timer + 20;
    result = -1;
  }
  return result;
}""",
     """  long timer;
  
                    /* long Super(void *stack)   [GEMDOS $20] */
  g_pSuper_ssp = (void *)Super(0x0);
  timer = *g_pHz200;
                    /* long Super(void *stack)   [GEMDOS $20] */
  Super(g_pSuper_ssp);
  if (timer < g_next_poll_tick) goto not_yet;
  g_next_poll_tick = timer + 20;
  return -1;
not_yet:
  return 0;
}"""),
    ("""  short res;
  BOOL16 ok;
  
  print_string(" casts a spell");
  ok = TRUE;
  if ((g_caster_slot != 0) && (g_caster_slot < 0x80)) {
    ok = deduct_spell_points();
  }
  if ((ok == FALSE) || (g_bAntimagic != 0)) {
    print_string(" but it fizzles!\\n\\n");
    refresh_cast_row(g_caster_slot);
    res = restore_scroll_speed();
  }
  else {
    res = dispatch_spell();
    if (g_spell_blocked != false) {
      res = 0xff;
    }
  }
  return res;
}""",
     """  short res;
  
  print_string(" casts a spell");
  res = TRUE;
  if ((g_caster_slot != 0) && (g_caster_slot < 0x80)) {
    res = deduct_spell_points();
  }
  if ((res == FALSE) || (g_bAntimagic != 0)) {
    print_string(" but it fizzles!\\n\\n");
    refresh_cast_row(g_caster_slot);
    return restore_scroll_speed();
  }
  dispatch_spell();
  if (g_spell_blocked != false) {
    return 0xff;
  }
}"""),
    ("""  short fCanAct;
  short i;
  
  if (((g_characters[g_party_slot_to_char[0]].status & ST_EMPTY) == 0) &&
     ((g_characters[g_party_slot_to_char[0]].status & 0x8000) != 0)) {
LAB_00015acc:
    fCanAct = 1;
  }
  else {
    for (i = 1; i < 7; i++) {
      if (((g_characters[g_party_slot_to_char[i]].status &
           (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0) &&
         ((g_characters[g_party_slot_to_char[i]].wIsHostile != 0 ||
          (g_characters[g_party_slot_to_char[i]].wIsDoppleganger != 0))))
      goto LAB_00015acc;
    }
    fCanAct = 0;
  }
  return fCanAct;
}""",
     """  short i;
  
  if (((g_characters[g_party_slot_to_char[0]].status & ST_EMPTY) == 0) &&
     ((g_characters[g_party_slot_to_char[0]].status & 0x8000) != 0)) {
LAB_00015acc:
    return 1;
  }
  for (i = 1; i < 7; i++) {
    if (((g_characters[g_party_slot_to_char[i]].status &
         (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)) == 0) &&
       ((g_characters[g_party_slot_to_char[i]].wIsHostile != 0 ||
        (g_characters[g_party_slot_to_char[i]].wIsDoppleganger != 0))))
    goto LAB_00015acc;
  }
  return 0;
}"""),
    ("""  BT_INPUT key;
  short slot;
  
  g_text_row = 10;
  print_string("~\\n    (CANCEL)");
  set_valid_choices(0xb,0xb);
  g_fMember_prompt = TRUE;
  key = wait_for_input();
  g_fMember_prompt = FALSE;
  clear_choice_bit(0xb);
  if ((((short)key < 0x31) || (0x36 < (short)key)) ||
     ((g_characters[g_party_slot_to_char[(short)(key - 0x30)]].status & ST_EMPTY)
      != 0)) {
    slot = 0;
  }
  else {
    slot = key - 0x30;
  }
  return slot;
}""",
     """  BT_INPUT key;
  
  g_text_row = 10;
  print_string("~\\n    (CANCEL)");
  set_valid_choices(0xb,0xb);
  g_fMember_prompt = TRUE;
  key = wait_for_input();
  g_fMember_prompt = FALSE;
  clear_choice_bit(0xb);
  if ((((short)key < 0x31) || (0x36 < (short)key)) ||
     ((g_characters[g_party_slot_to_char[(short)key - 0x30]].status & ST_EMPTY)
      != 0)) goto no_member;
  return (short)key - 0x30;
no_member:
  return 0;
}"""),
    ("""  if ((mx == g_nMouse_x) && (my == g_nMouse_y)) {
    return 0;
  }
  g_nMouse_x = mx;
  g_nMouse_y = my;
  return -1;
}""",
     """  if ((mx == g_nMouse_x) && (my == g_nMouse_y)) goto no_move;
  g_nMouse_x = mx;
  g_nMouse_y = my;
  return -1;
no_move:
  return 0;
}"""),
    ("""  g_slot_protection[g_caster_slot] =
       g_selfprot_amount[g_spell_param[(short)g_spell_index]] +
       g_slot_protection[g_caster_slot];""",
     """  g_slot_protection[g_caster_slot] +=
       g_selfprot_amount[g_spell_param[(short)g_spell_index]];"""),
    ("""  g_slot_weapon_bonus[g_current_actor] =
       g_spell_param[(short)g_spell_index] +
       g_slot_weapon_bonus[g_current_actor];""",
     """  g_slot_weapon_bonus[g_current_actor] +=
       g_spell_param[(short)g_spell_index];"""),
    ("""    g_actor_effect[g_caster_slot & 0x7f] =
         g_actor_effect[g_caster_slot & 0x7f] - g_partydef_amount[param];""",
     """    g_actor_effect[g_caster_slot & 0x7f] -= g_partydef_amount[param];"""),
    ("""  long value;
  long mulValue;
  uint i;
  
  mulValue = 1;
                    /* Build 10 to the power of the low three bits by repeated multiplication -- no
                       table, and one _lmul per step, so the largest exponent costs seven long
                       multiplies. */
  for (i = 0; i < (packed & 7); i++) {""",
     """  uint i;
  long mulValue;
  long value;
  
  i = 0;
  mulValue = 1;
                    /* Build 10 to the power of the low three bits by repeated multiplication -- no
                       table, and one _lmul per step, so the largest exponent costs seven long
                       multiplies. */
  while (i < (packed & 7)) {"""),
    ("""    mulValue = mulValue * 10;
  }""",
     """    mulValue = mulValue * 10;
    i++;
  }"""),
    ("""  long fh;
  long res;
  BOOL16 retry;
  
                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */
  fh = Fopen("instrums", 2);
  do {
                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */
    res = Fread((short)fh, 0x58, g_instruments);
    if (0 <= res) break;
    retry = disk_error_retry();
  } while (retry == FALSE);
                    /* long Fclose(short handle)   [GEMDOS $3E] */
  Fclose((short)fh);""",
     """  short fh;
  long res;
  BOOL16 retry;
  
                    /* long Fopen(char *fname, short mode)   [GEMDOS $3D] */
  fh = Fopen("instrums", 2);
  do {
                    /* long Fread(short handle, long count, void *buf)   [GEMDOS $3F] */
    res = Fread(fh, 0x58, g_instruments);
    if (0 <= res) break;
    retry = disk_error_retry();
  } while (retry == FALSE);
                    /* long Fclose(short handle)   [GEMDOS $3E] */
  Fclose(fh);"""),
]


def final_fixups(text):
    """Replacements in the very last spelling, after every other pass."""
    for old, new in FINAL:
        if old in text:
            FINAL_SEEN.add(old)
            text = text.replace(old, new, 1)
    return text


def check_final_used():
    dead = [old for old, _ in FINAL if old not in FINAL_SEEN]
    assert not dead, "%d final fixups never matched:\n%s" % (
        len(dead), "\n".join("  " + repr(d[:90]) for d in dead))


def late_fixups(text):
    """Replacements in the finished spelling, after long_operators and the rest
    have had their say -- these anchors do not exist in the decompiler's own
    text, so FIXUPS above cannot reach them."""
    for old, new in LATE:
        if old in text:
            LATE_SEEN.add(old)
            text = text.replace(old, new, 1)
    return text


def check_late_used():
    dead = [old for old, _ in LATE if old not in LATE_SEEN]
    assert not dead, "%d late fixups never matched:\n%s" % (
        len(dead), "\n".join("  " + repr(d[:90]) for d in dead))


# a subscript or a member is an lvalue too, and the program reaches it the same
# way: addq.b #1,(A0) with the address worked out once.  Parentheses are kept
# out of the subscript so a call inside one is never folded across.
LVALUE = r"[A-Za-z_]\w*(?:\[[^\[\]()]*\]|\.\w+|->\w+)*"
# x = x + 1 as a statement is three instructions -- load, addq, store -- and
# the program has one, addq.w #1 straight to the slot.  advance_level settles
# which spelling produces which: attribs[nCandidates++] compiles to
# move -48(a6),d0 / addq $1,-48(a6), the memory form, in the same module.
# So the original wrote ++ and -- where the decompiler writes the long way
# round.  321 places, two instructions each.
STEP_STMT = re.compile(r"(?m)^(\s*)(%s) = \2 ([-+]) (-?(?:0x[0-9a-f]+|\d+));\s*$" % LVALUE)
STEP_FOR = re.compile(r"([;(] ?)(%s) = \2 ([-+]) (-?(?:0x[0-9a-f]+|\d+))\)" % LVALUE)
STEP_SEEN = []


def step_amount(op, num):
    """(operator, text) for x <op> <num>, as ++ / -- / += / -= ."""
    n = int(num, 0)
    if op == "-":
        n = -n
    if n == 1:
        return "++", ""
    if n == -1:
        return "--", ""
    if n < 0:
        return " -= ", num.lstrip("-") if num.startswith("-") else num
    return " += ", num


def step_operators(text):
    """x = x + 1 back to x++, and x = x + 9 back to x += 9.

    The same three-instructions-against-one that ++ settles: a compound
    assignment reaches memory once, addi.w #9 straight to the slot, where the
    long way round loads, adds and stores."""
    def rebuild(m, tail):
        op, num = step_amount(m.group(3), m.group(4))
        if not num:
            return "%s%s%s%s" % (m.group(1), m.group(2), op, tail)
        return "%s%s%s%s%s" % (m.group(1), m.group(2), op, num, tail)
    text, a = STEP_STMT.subn(lambda m: rebuild(m, ";"), text)
    text, b = STEP_FOR.subn(lambda m: rebuild(m, ")"), text)
    STEP_SEEN.append(a + b)
    return text


# Names the decompiler split that the program keeps in one slot.  Each entry is
# checked for interleaving before it is applied, so a pair whose live ranges
# overlap fails the build rather than quietly becoming wrong C.
LOCAL_MERGE = {
    # The item is finished with before the key arrives.
    "short prompt_which_item(short party_slot)": (("item_id", "key"),),
    # The gate is finished with before the key arrives, every pass round.
    "BT_CITY_ACTION guardian_statue(short row,short col)": (("gate", "key"),),
    # D7 counts the icons while they decompress and again while they reset.
    "void draw_icon_row(void)": (("i", "n"),),
    # One word at -0x2 is both the panel counter and what the city and
    # dungeon loops hand back; the panels are done before the first call.
    "void game_main_loop(void)": (("i", "action"),),
    # -0xe is read sixteen times; conBonus is eight of them and at is six, and
    # at's every use falls between conBonus being finished with and being set
    # again.  ch is the remaining two and cannot join them: line 154 reads ch
    # and conBonus in the same expression, so those two are live together and
    # the program keeps ch somewhere else.
    "short review_board(void)": (("at", "conBonus"),),
    # One byte temp reads the four checksum bytes in turn; the decompiler
    # named each read.
    "void read_char_record(ushort handle,short index,byte *buf)":
        (("b1", "b0"), ("b2", "b0"), ("b3", "b0")),
}


def merge_locals(text):
    """Fold one local into another where the program frames only one slot."""
    for sig, pairs in LOCAL_MERGE.items():
        if sig not in text:
            continue
        a = text.index(sig)
        b = re.compile(r"^\}$", re.M).search(text, a).end()
        body = text[a:b]
        for was, now in pairs:
            assert live_ranges_disjoint(body, was, now), \
                "%s: %s and %s are live at the same time" % (sig, was, now)
            body = re.sub(r"(?m)^  \w[\w ]*\*?%s;\n" % re.escape(was), "", body, count=1)
            body = rename_outside_strings(body, was, now)
        text = text[:a] + body + text[b:]
    return text


def live_ranges_disjoint(body, *names):
    """True when the names never hold a value at the same time.

    Walking every occurrence in order: whenever the slot changes hands the
    first thing the new name does has to be a write, or the value the old one
    was holding would still have been wanted."""
    lines = blank_comments(body).split("\n")
    events = []
    for name in names:
        for t, line in enumerate(lines):
            if declaration(line.replace("register ", "")):
                continue
            for m in re.finditer(r"\b%s\b" % re.escape(name), line):
                tail = line[m.end():].lstrip()
                write = tail.startswith("=") and not tail.startswith("==")
                events.append(((t, m.start()), write, name))
    owner = None
    for _, write, name in sorted(events):
        if name != owner:
            if not write:
                return False
            owner = name
    return True


def sound_tick_channel(text):
    """The tick walks the channel through a pointer and the PSG through two more.

    Six registers saved and two bytes of frame, which is the whole of what this
    routine keeps.  Reading them off the entry and the body:

        A5   ch * 0x1c + g_snd_channels, reloaded each time round        pCh
        A4   movea.l #0xff8802, the PSG data port                        psgWrite
        A3   movea.l #0xff8800, the PSG register-select port             psgSelect
        D7   move.b (A0),D0b / move.w D0w,D7w off pScore, then tested
             andi.w #0x80 and #0x40 -- a byte kept as a word             cmd
        D6   clr.w / cmpi.w #3, the channel loop                         ch
        D5   divs.w #0xc then + nOctave_shift, clamped at zero           octave
        -0x2 cleared, set to 1, and retested at the top of the loop      done

    So every g_snd_channels[ch] in the decompilation is one indexing the
    program does once into A5, and every PSG_SELECT and PSG_WRITE is a store
    through a register the original set up before the loop.  pNote and op are
    not there at all: movea.l (0x18,A5),A0 / addq.l #0x1,(0x18,A5) is
    *pCh->pScore++ in one breath, and op is cmd read again."""
    sig = "void sound_driver_tick(void)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]
    old_decls = ("  byte *pNote;\n  SND_CHANNEL *pCh;\n  BOOL8 done;\n  short phase;\n"
                 "  ushort octave;\n  byte cmd;\n  short ch;\n  ushort op;\n")
    assert old_decls in body, "sound_driver_tick: the declarations have moved"
    body = body.replace(old_decls,
                        "  SND_CHANNEL *pCh;\n  byte *psgWrite;\n  byte *psgSelect;\n"
                        "  ushort cmd;\n  short ch;\n  ushort octave;\n"
                        "  BOOL8 done;\n  short phase;\n", 1)
    body = body.replace("(g_snd_channels[ch].pInstrument)->", "pCh->pInstrument->")
    body = body.replace("g_snd_channels[ch].", "pCh->")
    body = body.replace("PSG_SELECT", "*psgSelect").replace("PSG_WRITE", "*psgWrite")
    # the note fetch, whichever way the increment is still spelled
    body = re.sub(r"( *)pNote = pCh->pScore;\n *pCh->pScore(\+\+| = pCh->pScore \+ 1);\n"
                  r" *cmd = \*pNote;\n *op = \(ushort\)cmd;\n",
                  lambda m: "%scmd = *pCh->pScore++;\n" % m.group(1), body, count=1)
    assert "pNote" not in body, "sound_driver_tick: pNote survived the fold"
    body = re.sub(r"\bop\b", "cmd", body)
    # and the two ports, set up before anything else
    at = body.index("\n{\n") + 4
    end = body.index("\n  \n", at) + 4
    body = body[:end] + ("  psgSelect = (byte *)0x00FF8800L;\n"
                         "  psgWrite = (byte *)0x00FF8802L;\n") + body[end:]
    return text[:a] + body + text[b:]


ZERO_LE = re.compile(r"-1 < (res\b|err\b|\(?F(?:read|write|open|seek)\b)")
ZERO_LE_SEEN = []


def sign_tests(text):
    """-1 < x back to 0 <= x, for the long results of the disk calls.

    MWC compiles the first as cmpi.l #-1 / bgt and the second as tst.l /
    bge, and the program has tst at every one of these -- most of them
    spellings this generator itself introduced folding the retry loops.
    Only the disk-result forms are touched: the program keeps a real
    cmpi #-1 in a dozen other places, where -1 is what the routine means."""
    text, n = ZERO_LE.subn(r"0 <= \1", text)
    ZERO_LE_SEEN.append(n)
    return text


def wait_input_timers(text):
    """The upkeep timers count down with a post-decrement, not a spilled pair.

    Every one of the six is move.b G,d0 / subq.b #1,G / cmpi.w #1 -- the
    pre-value compared after the store, which is (g_X-- == 1) and nothing
    more.  The decompilation spelled each as a comma triple through two
    locals, left and expired, that the program has no slots for; and the
    hour rolls over the same way, addq.b #1 to the global with the old
    value in d0, (22 < g_hour++)."""
    sig = "BT_INPUT wait_for_input(void)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]
    body, n = re.subn(
        r"\(left = (g_\w+) \+ -1,\s*expired = \1 == '\\x01',\s*\1\s*=\s*left,\s*expired\)",
        r"(\1-- == 1)", body)
    assert n == 6, "wait_for_input: %d timers folded, wanted 6" % n
    old = ("            expired = 22 < g_hour;\n"
           "            g_hour = g_hour + 1;\n"
           "            if (expired) {\n")
    assert body.count(old) == 1
    body = body.replace(old, "            if (22 < g_hour++) {\n", 1)
    return text[:a] + body + text[b:]


def combat_round_layout(text):
    """The round loop, rotated the way the program runs it.

    The program's loop top is the test at 0x13212: g_spell_caster_slot still
    holds 'D' from the seed on the way in, so the first pass skips the
    you-still-face block at 0x13220 and every later pass -- the slot counter
    having run past 'D' never equals it again -- prints the survivors and
    advances the groups before show_party_picture at 0x13240.  The
    decompilation wrote it as while(true) with the block at the bottom, which
    is the same rotation with every instruction in the wrong place.  The two
    breaks become the program's own bne.w to 0x13c2c."""
    sig = "short combat_round(void)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]

    blk = ("LAB_00013220:\n    clear_requester();\n"
           '    print_string("\\nYou still face ");\n'
           "    list_hostile_party_members();\n    monsters_advance();\n  }\n")
    assert body.count(blk) == 1
    body = body.replace(blk, "    goto LAB_00013212;\n", 1)

    old = "  while( true ) {\n"
    assert body.count(old) == 1
    body = body.replace(old,
        "LAB_00013212:\n"
        "  if (g_spell_caster_slot != 0x44) {\n"
        "LAB_00013220:\n"
        "    clear_requester();\n"
        '    print_string("\\nYou still face ");\n'
        "    list_hostile_party_members();\n"
        "    monsters_advance();\n"
        "  }\n", 1)

    for was, now in (("    if (g_combat_over != 0) break;\n",
                      "    if (g_combat_over != 0) goto LAB_00013c2c;\n"),
                     ("      if (g_scripted_fight == 0) break;\n",
                      "      if (g_scripted_fight == 0) goto LAB_00013c2c;\n"),
                     ("  if (g_combat_over == 0) {\n",
                      "LAB_00013c2c:\n  if (g_combat_over == 0) {\n")):
        assert body.count(was) == 1, was[:40]
        body = body.replace(was, now, 1)

    # -- and the slot-action region flattened into the program's own order.
    # The map, read off the disassembly:
    #   0x1331a  the possessed/doppleganger action, guarded by tst.b slot /
    #            bne 0x13400; its item==0 tail bra.w's to 0x136dc
    #   0x13400  ITEM: sets, maybe_break, 0x13470 pick; the no-effect print
    #            falls into 0x134a4 -- subq the slot and rejoin the loop, so
    #            the for's own increment undoes it -- and the torch/cast and
    #            breath paths bra.w to 0x13cdc at the far end
    #   0x13516  BARD, whose restore at 0x13538 melee's win path borrows
    #   0x13542  CAST, fizzling through the trampoline at 0x13cd6
    #   0x135c8  ATTACK and the type-8 action, falling into 0x136dc
    #   0x136dc  target checks, 0x1373e melee, unchanged in themselves
    #   0x139ea  the continue that clears g_unread_word
    #   0x13cd6  msg_spell_fizzles, falling into 0x13cdc's blocked test and
    #            the return of 0xff at 0x13ce6 -- after the epilogue, where
    #            the program keeps its trampolines
    lines = body.split("\n")
    def at(pred, start=0):
        return next(i for i in range(start, len(lines)) if pred(lines[i]))
    i_arms = at(lambda l: l.strip() == "if (g_spell_caster_slot != 0) {")
    i_sets0 = i_arms + 2
    i_break = at(lambda l: "maybe_break_item" in l, i_arms)
    i_pick = at(lambda l: l.strip() == "LAB_00013470:", i_arms) + 1
    i_play = at(lambda l: "play_you_sample" in l, i_arms)
    i_torch0 = at(lambda l: "SPELL_ITEM_LIGHT_TORCH" in l, i_arms)
    i_disp = at(lambda l: "dispatch_spell();" in l, i_arms)
    i_breath = at(lambda l: "monster_breath_attack();" in l, i_arms)
    i_cast0 = at(lambda l: "== ACT_CAST) {" in l, i_arms) + 1
    i_fizz = at(lambda l: "msg_spell_fizzles();" in l, i_arms)
    i_melee0 = at(lambda l: "== ACT_ATTACK_FOES) {" in l, i_arms)
    i_melee1 = at(lambda l: l.strip() == "goto LAB_000136dc;", i_melee0)
    i_dop = at(lambda l: "status & 0x4000) == 0) ||" in l, i_melee1)
    i_res0 = at(lambda l: l.strip() == "LAB_000136dc:", i_dop)
    i_cont = at(lambda l: l.strip() == "LAB_000134a4:", i_res0)
    i_unread = at(lambda l: l.strip() == "g_unread_word = 0;", i_cont)
    i_close = i_unread + 1                       # the else's }
    assert lines[i_close].strip() == "}"
    i_ret0 = at(lambda l: l.strip() == "return 0;", i_close)

    N = (["        if (g_spell_caster_slot != 0) goto LAB_00013400;",
          "        if (((g_characters[g_party_slot_to_char[0]].status & 0x4000) != 0) &&",
          "           (g_summon_expired != 0)) goto LAB_000139ea;"]
         + lines[i_dop + 2:i_res0]
         + ["          goto LAB_000136dc;",
            "LAB_00013400:",
            "        if (g_party_action[g_spell_caster_slot] != ACT_USE_ITEM)"
            " goto LAB_00013516;"]
         + lines[i_sets0:i_break + 1]
         + ["LAB_00013470:", lines[i_pick],
            "        if (g_spell_index != ~SPELL_C_MAFL) goto LAB_000134b4;",
            lines[i_play], lines[i_play + 1],
            "LAB_000134a4:",
            "        g_spell_caster_slot--;",
            "        continue;",
            "LAB_000134b4:",
            "        if ((SPELL_ITEM_SUMMON_THOR <= g_spell_index) &&",
            "           (g_spell_index <= SPELL_ITEM_SUMMON_MONGO_WAND))"
            " goto LAB_000134d0;"]
         + lines[i_torch0:i_disp + 1]
         + ["                goto LAB_00013cdc;",
            "LAB_000134d0:", lines[i_breath],
            "                goto LAB_00013cdc;",
            "LAB_00013516:",
            "        if (g_party_action[g_spell_caster_slot] != ACT_BARD_SONG)"
            " goto LAB_00013542;",
            "        if ((bard_play_tune_travel()) == FALSE) goto LAB_000134a4;",
            "LAB_00013538:",
            "        restore_scroll_speed();",
            "        goto LAB_000134a4;",
            "LAB_00013542:",
            "        if (g_party_action[g_spell_caster_slot] != ACT_CAST)"
            " goto LAB_000135c8;"]
         + lines[i_cast0:i_fizz]
         + ["                goto LAB_00013cd6;",
            "LAB_000135c8:"]
         + lines[i_melee0:i_melee1 + 1]
         + lines[i_res0:i_cont]
         + ["LAB_000139ea:", lines[i_unread]])
    lines = (lines[:i_arms] + N + lines[i_close + 1:i_ret0 + 1]
             + ["LAB_00013cd6:",
                "  msg_spell_fizzles();",
                "LAB_00013cdc:",
                "  if (g_spell_blocked == false) goto LAB_000134a4;",
                "  return 0xff;"]
             + lines[i_ret0 + 1:])
    body = "\n".join(lines)
    return text[:a] + body + text[b:]


def temple_healing_layout(text):
    """The two costly arms of temple_healing, at the end where the program has
    them.

    ailment == 0 branches to 0x235b4, past the shared blessing at 0x23576 and
    the scroll at 0x235a4: the drained-of-life arm runs 0x235b4..0x23726, the
    wounds arm 0x23726..0x2383a, and the does-not-require print at 0x2383a
    closes the function.  Both arms pay through the same not-enough test the
    do-while carries at 0x23362, which now takes its label.  The decompilation
    had structured all of it inline as if/else above the loop's exit."""
    sig = "short temple_healing(short a1,short a2)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]

    lines = body.split("\n")
    i0 = next(i for i, l in enumerate(lines) if l.strip() == "if (ailment == 0) {")
    depth = 0
    for i in range(i0, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth == 0 and not (i + 1 < len(lines)
                               and lines[i + 1].lstrip().startswith("else")):
            break                                # past the else chain too
    close = i                                    # the "}" ending the else arm
    span = lines[i0:close + 1]
    # the wounds arm is the if-body, the drain arm its else, bad-shape the outer else
    w0 = next(i for i, l in enumerate(span) if "wLevel_base) {" in l) + 1
    d0 = next(i for i, l in enumerate(span) if l.strip() == "else {" and "drained" in span[i + 1])
    o0 = next(i for i in range(d0 + 1, len(span)) if span[i].strip() == "else {" and "bad shape" in span[i + 1])
    wounds = [l[4:] for l in span[w0:d0 - 1]]
    drain = [l[4:] for l in span[d0 + 1:o0 - 2]]   # minus its own } and the ailment-if's
    shape = [l[2:] for l in span[o0 + 1:len(span) - 1]]
    head = lines[:i0] + ["    if (ailment == 0) goto LAB_000235b4;"] + shape + lines[close + 1:]
    body = "\n".join(head)

    at = body.index('print_string("~\\nNot enough gold.')
    at = body.rindex("    g_text_row = 10;\n", 0, at)
    body = body[:at] + "LAB_00023362:\n" + body[at:]

    def degoto(arm):
        """The gold check pays forward: below cost branches back to the
        not-enough print, enough falls into the payment."""
        t = "\n".join(arm)
        t, n = re.subn(r"( *)if \(cost <= (.*?\.\n? *dwGold)\) \{\n"
                       r"(.*?goto LAB_00023576;\n) *\}",
                       lambda m: "%sif (%s < cost)\n%sgoto LAB_00023362;\n%s"
                       % (m.group(1), m.group(2).replace("\n", "").replace("  ", " "),
                          m.group(1), m.group(3).rstrip("\n")),
                       t, flags=re.S)
        assert n == 1, "degoto folded %d gold checks" % n
        return t.split("\n")

    tail = "\n  goto LAB_000230c6;\n"
    assert body.count(tail) == 1
    end_block = (["LAB_000235b4:",
                  "  if (g_characters[g_party_slot_to_char[(short)key]].wLevel ==",
                  "      g_characters[g_party_slot_to_char[(short)key]].wLevel_base)",
                  "  goto LAB_00023726;"]
                 + degoto(drain)
                 + ["LAB_00023726:"]
                 + degoto(wounds))
    body = body.replace(tail, tail + "\n".join(end_block) + "\n", 1)
    return text[:a] + body + text[b:]


def spidergod_layout(text):
    """Six shared tails, each back at the address its label carries.

    The decompiler hangs a shared tail off the first case that reaches it,
    wherever that case sits; the program placed each at its own address and
    the label still says where.  After these, every label in the routine
    reads in ascending address order:

      0x28408/0x2841a  inside case 0x11 -- not-over falls into the
                       clear-and-return-1, and the over path's target
                       stands just below it, before case 0x12.
      0x28504          the Wrong-print at the end of case 0x12's region.
      0x285d4..0x285e8 the shared combat launch, after 0x285be's group
                       type where case 0x14 falls into it.
      0x286f4          the found-print before case 0x18.
      0x289ac          the clear-and-return-0 before case 0x1c.
      0x28af6          the found-something print before case 0x1d.
      0x28ff2          the teleport tail inside case 0x25's region."""
    sig = "short spidergod_statue_special(short a1)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]

    def cut(anchor_re):
        m = re.search(anchor_re, body, re.S)
        assert m, anchor_re[:50]
        blk = m.group(0)
        return blk, body.replace(blk, "", 1)

    def before(case, blk):
        hook = "  case %s:\n" % case
        assert body.count(hook) == 1, case
        return body.replace(hook, blk + hook, 1)

    # 0x26 tail -> goto; the pair splits between 0x11's end and 0x12's end
    m = re.search(r'( *pcMsg = "(?:[^"\\]|\\.)*Wrong\.\.\.(?:[^"\\]|\\.)*";\n)'
                  r'LAB_00028504:\n( *)print_line_delay\(pcMsg\);\n'
                  r'LAB_0002841a:\n *clear_requester\(\);\n *return 6;\n', body)
    assert m
    body = body.replace(m.group(0), m.group(1) + m.group(2) + "goto LAB_00028504;\n", 1)
    old = "    if (g_combat_over != 0) goto LAB_0002841a;\n    break;\n"
    assert body.count(old) == 1
    body = body.replace(old, "    if (g_combat_over != 0) goto LAB_0002841a;\n"
                             "    clear_current_cell_bits(0xfb);\n"
                             "    return 1;\n"
                             "LAB_0002841a:\n"
                             "    clear_requester();\n"
                             "    return 6;\n", 1)
    body = before("0x13", "LAB_00028504:\n    print_line_delay(pcMsg);\n"
                          "    goto LAB_0002841a;\n")

    blk, body = cut(r"LAB_000285d4:\n.*?LAB_000285e8:\n.*?\n *break;\n")
    assert "goto LAB_000285d4;" in body              # 285be's own, still there
    old = "    g_monster_group_type[0] = 0x6e;\n"
    assert body.count(old) == 1
    body = body.replace(old, old + "    goto LAB_000285d4;\n", 1)
    body = before("0x15", blk)

    blk, body = cut(r"LAB_000286f4:\n *print_string\(pcMsg\);\n *scroll_delay\(4\);\n")
    old = '      pcMsg = "You found some robes.";\n'
    assert body.count(old) == 1
    body = body.replace(old, old + "      goto LAB_000286f4;\n", 1)
    body = before("0x18", blk.replace("      ", "    ") + "    break;\n")

    blk, body = cut(r"LAB_000289ac:\n *clear_current_cell_bits\(0xfb\);\n *return 0;\n")
    body = re.sub(r"( *\}\n)(  case 0x28:\n)", r"\1    goto LAB_000289ac;\n\2", body, count=1)
    body = before("0x1c", blk)

    blk, body = cut(r"LAB_00028af6:\n *print_line_delay\(pcMsg\);\n *return 1;\n")
    old = '    pcMsg = " found something.";\n'
    assert body.count(old) == 1
    body = body.replace(old, old + "    goto LAB_00028af6;\n", 1)
    body = before("0x1d", blk)

    blk, body = cut(r"LAB_00028ff2:\n *clear_requester\(\);\n *return 1;\n")
    old = "    g_party_col = 10;\n"
    assert body.count(old) == 1
    body = body.replace(old, old + "    goto LAB_00028ff2;\n", 1)
    body = before("0x26", blk)
    return text[:a] + body + text[b:]


def dungeon_loop_layout(text):
    """The three displaced blocks, back at the addresses the labels carry.

    The program keeps result-of-0xff inline before the dispatch -- bne.b
    0x25fa8 hops over move.w #0xff / bra.w to the epilogue -- and the level
    change lives where its labels say: dn++ with the dn-test and the
    result-of-0 at 0x261bc..0x261cc, inside the walk loop's key==2 arm, and
    dn-- at 0x26392, the tail of case D, borrowing the walk loop's exit by
    goto exactly as case A borrows both.  The decompilation folded all three
    into case D's if/else and left gotos pointing at labels the reader could
    not place.  result = 0x1b before the switch was never real either: the
    instruction there is move.w -2(a6),d0, the key being fetched for the
    dispatch, which Ghidra read as a constant into the result register."""
    sig = "short dungeon_loop(void)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]

    old = ("  if (key != INPUT_PARTY_WIPED) {\n"
           "    result = 0x1b;\n"
           "    goto code_r0x00025fc0;\n"
           "  }\n"
           "  goto LAB_00025fa0;\n"
           "code_r0x00025fc0:\n")
    assert body.count(old) == 1
    body = body.replace(old, "  if (key == INPUT_PARTY_WIPED) {\n"
                             "LAB_00025fa0:\n"
                             "    return 0xff;\n"
                             "  }\n", 1)

    old = ("        if ((key == 2) || (key == 3)) {\n"
           "          if (key == 2) goto LAB_000261bc;\n"
           "          goto LAB_00026392;\n"
           "        }\n")
    assert body.count(old) == 1
    body = body.replace(old,
           "        if ((key == 2) || (key == 3)) {\n"
           "          if (key != 2) goto LAB_00026392;\n"
           "LAB_000261bc:\n"
           "          g_dungeon_number++;\n"
           "          if (g_dungeon_number != 0) goto LAB_00025e90;\n"
           "LAB_000261cc:\n"
           "          return 0;\n"
           "        }\n", 1)

    h1 = body.index("    if ((g_cLevitation_turns == '\\0') && "
                    "(result = damage_party_by_level(), result == 0xff)) {\n")
    h2 = body.index("    return result;\n", h1) + len("    return result;\n")
    body = (body[:h1]
            + "    if ((g_cLevitation_turns == '\\0') && "
              "(result = damage_party_by_level(), result == 0xff))\n"
              "    goto LAB_00025fa0;\n"
              "    if ((g_maze_data->level[0x15] & 1) == 0) goto LAB_000261bc;\n"
              "LAB_00026392:\n"
              "    g_dungeon_number--;\n"
              "    if (g_dungeon_number != 0) goto LAB_00025e90;\n"
              "    goto LAB_000261cc;\n"
            + body[h2:])
    # -- and the walk loop, the turn tail and the joined class-action tail,
    # each at the address its label carries.  The walk construct at 0x26146
    # follows the move case, which falls into it; 0x26230's refresh-and-back
    # sits at its end; case 0x1050's turn body at 0x2624a runs on into the
    # shared turn tail at 0x26252, which 4173 and 4171 reach by the same
    # backward bra the program uses; and C's tail at 0x262c2..0x262d2 --
    # the enter-level test and the square-msg reset -- stands between C and
    # the function keys, entered from F by bne exactly as the program has it.
    walk1 = "\n  while( true ) {\n"
    w1 = body.index("\nLAB_00026146:")
    w2 = body.index("\n  case 80:", w1)
    walk = body[w1+1:w2+1]
    body = body[:w1] + body[w2:]

    for cut in ("  g_facing = turned & FACE_WEST;\n  g_bPhase_door = false;\n"
                "  clear_requester();\n",
                "LAB_00026230:\n  refresh_dungeon_view();\n  goto dungeon_loop_top;\n",
                "code_r0x000262cc:\n  g_bSquare_msg_shown = 0;\n  goto LAB_00025eac;\n"):
        assert body.count(cut) == 1, cut[:40]
        body = body.replace(cut, "", 1)
    spin = body.index("  if (g_fSpinner != false) {\n", body.index("  case 269:"))
    dmg_end = body.index("  }\n", body.index("LAB_00026296:", spin)) + len("  }\n")
    body = body[:spin] + body[dmg_end:]

    c1 = body.index("  case 4176:\n")
    c2 = body.index("  case 80:\n", c1)
    body = body[:c1] + (
        "  case 4176:\n"
        "    turned = g_facing + FACE_SOUTH;\n"
        "LAB_00026252:\n"
        "    g_facing = turned & FACE_WEST;\n"
        "    g_bPhase_door = false;\n"
        "    clear_requester();\n"
        "    if (g_fSpinner != false) {\n"
        "                    /* long Random(void)   [XBIOS $11] */\n"
        "      rand = Random();\n"
        "      g_facing = (BT_FACING)rand & FACE_WEST;\n"
        "    }\n"
        "    if (g_fDamage_square != false) {\n"
        "      result = damage_party_by_level();\n"
        "LAB_00026296:\n"
        "      if (result == 0xff) goto LAB_00025fa0;\n"
        "    }\n"
        "    goto LAB_00026230;\n"
        "  case 4173:\n"
        "    turned = g_facing + FACE_EAST;\n"
        "    goto LAB_00026252;\n"
        "  case 4171:\n"
        "    turned = g_facing + FACE_WEST;\n"
        "    goto LAB_00026252;\n"
        "  case 67:\n"
        "    result = prompt_spell_target();\n"
        "    if (result == 0xff) goto LAB_00025fa0;\n"
        "joined_r0x000262c2:\n"
        "    if (g_fEnter_level == 0) goto LAB_00026146;\n"
        "code_r0x000262cc:\n"
        "    g_bSquare_msg_shown = 0;\n"
        "    goto LAB_00025eac;\n"
        "  case 4155:\n"
        "  case 4156:\n"
        "  case 4157:\n"
        "  case 4158:\n"
        "  case 4159:\n"
        "  case 4160:\n"
        "    result = do_class_action((char)key - 0x3a);\n"
        "    if (result != 0xff) goto joined_r0x000262c2;\n"
        "    goto LAB_00025fa0;\n"
    ) + body[c2:]

    hook = "    goto LAB_00026146;\n  case 4176:\n"
    assert body.count(hook) == 1
    body = body.replace(hook, walk +
        "LAB_00026230:\n  refresh_dungeon_view();\n  goto dungeon_loop_top;\n"
        "  case 4176:\n", 1)
    return text[:a] + body + text[b:]


def roll_attributes_layout(text):
    """The name loop's exit block, after the loop where the program has it.

    The copy loop tests 0x21 < at and branches forward to the stores that
    finish the record -- the block sits at the end of the function, past the
    loop's own backward branch.  The decompilation folded it into the top of
    the loop body with a return inside; a break and the block after the
    while puts every instruction back in address order."""
    sig = "void roll_attributes_for_race(BT_RACE race)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]
    h1 = body.index("    if (0x21 < at) {\n")
    h2 = body.index("      return;\n    }\n", h1) + len("      return;\n    }\n")
    block = body[h1:h2]
    inner = block[len("    if (0x21 < at) {\n"):-len("      return;\n    }\n")]
    inner = re.sub(r"(?m)^    ", "", inner)
    tail = "  } while( true );\n"
    body = body[:h1] + "    if (0x21 < at) break;\n" + body[h2:]
    assert body.count(tail) == 1
    body = body.replace(tail, tail + inner, 1)
    return text[:a] + body + text[b:]


def choose_actions_layout(text):
    """The use-item prompt, inline where the program runs into it.

    Case ACT_USE_ITEM prints its menu at 0x1607a and falls straight into the
    prompt loop at 0x16084; the goto in the decompilation is the seam where
    Ghidra hoisted the loop out past the bottom of the function.  Splicing it
    back in leaves the tail blocks -- 0x16446 through 0x16478, the common
    store-and-advance -- in exactly the order the program has them, with the
    0x29 arm and the target-prompt arm branching forward to them as the
    program's own bra.w do."""
    sig = "void combat_choose_actions(void)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]

    c1 = body.index("\nLAB_00016084:\n")
    c2 = body.index("\nLAB_0001644a:\n", c1)
    chunk = body[c1+1:c2+1]
    body = body[:c1] + "\nLAB_00016446:\n  value = (BT_COMBAT_ACTION)key;" + body[c2:]

    old = ("    pField = g_party_item_slot + slot;\nLAB_00016446:\n"
           "    value = (BT_COMBAT_ACTION)key;\n    goto LAB_0001644a;\n")
    assert chunk.count(old) == 1
    chunk = chunk.replace(old, "    pField = g_party_item_slot + slot;\n"
                               "    goto LAB_00016446;\n", 1)
    chunk = chunk.replace("LAB_00016084:\n", "", 1)
    assert chunk.endswith("  value = g_random_target;\n")
    chunk += "  goto LAB_0001644a;\n"

    hook = "                    goto LAB_00016084;\n"
    assert body.count(hook) == 1
    body = body.replace(hook, chunk, 1)
    return text[:a] + body + text[b:]


def guild_menu_layout(text):
    """The save-party body and the add body, at their table addresses.

    The pair table at 0x2b452 puts every case where the program has it, and
    ours already lists the cases in that order -- but two bodies were pushed
    out past the loop and reached by goto: save-party (0x1a854, straight
    after case S's clr of found at 0x1a850) and guild_cmd_add (0x1a828, the
    whole of case A).  Splicing each back where its address says leaves no
    goto the program does not have."""
    sig = "BOOL16 adventurers_guild_menu(void)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]

    save = "\nLAB_0001a854:\n"
    save_end = "  goto LAB_0001a6b4;\n"
    i1 = body.index(save)
    i2 = body.index(save_end, i1) + len(save_end)
    sblock = body[i1+1:i2]
    body = body[:i1] + "\n" + body[i2:]
    hook = "      found = 0;\n      goto LAB_0001a854;\n"
    assert body.count(hook) == 1
    body = body.replace(hook, "      found = 0;\n" + sblock, 1)

    add = "guild_cmd_add:\n  guild_add_members();\n  goto LAB_0001a6b4;"
    assert body.count(add) == 1
    body = body.replace(add, "", 1)
    hook2 = "      goto guild_cmd_add;\n"
    assert body.count(hook2) == 1
    body = body.replace(hook2, "      guild_add_members();\n      goto LAB_0001a6b4;\n", 1)
    return text[:a] + body + text[b:]


def review_board_layout(text):
    """The case bodies, in the order the program lays them out.

    review_board dispatches through the pair table at 0x2b6c2, and the table
    names where each body begins: S at 0x23bbc, straight after the dispatch;
    the shared print at 0x23c0e; C at 0x23db0, falling into the class loop at
    0x23f5c; A last at 0x241c2.  The decompilation put C and A inside the
    switch and pushed S, the loop and the print out past the bottom, each
    reached by a goto the program does not have -- 300 instructions of body
    after the rts the comparison could never line up.

    Same blocks, program's order: S moves inside the switch and falls into
    the print, the loop slides between C and A, and the gotos that remain --
    C's to the print and to the loop -- point backwards and forwards exactly
    as far as the program's own branches do."""
    if "short review_board(void)" not in text:
        return text
    a = text.index("short review_board(void)")
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]

    slab = "\nreview_cmd_learn_spells:\n"
    stail = "LAB_00023c0e:\n  print_line_delay(pcMsg);\n  goto LAB_00023a64;\n"
    i1 = body.index(slab)
    i2 = body.index(stail, i1) + len(stail)
    sblock = body[i1:i2]
    body = body[:i1] + "\n" + body[i2:]

    floop = "LAB_00023f5c:\n"
    ftail = "  goto LAB_00023f5c;\n"
    j1 = body.index(floop)
    j2 = body.index(ftail, j1) + len(ftail)
    fblock = body[j1:j2]
    body = body[:j1] + body[j2:]

    hook = "      goto review_cmd_learn_spells;\n"
    assert body.count(hook) == 1
    body = body.replace(hook, sblock[1:].replace("review_cmd_learn_spells:\n", "", 1), 1)

    case_a = "  case 1:\n  case 'A':\n"
    assert body.count(case_a) == 1
    body = body.replace(case_a, fblock + case_a, 1)
    return text[:a] + body + text[b:]


def guild_menu_frame(text):
    """The retry loops read their calls straight back, and the frame says so.

    With the case bodies in the oracle at last, adventurers_guild_menu frames
    36 bytes and its every slot names itself -- key at -0x1c, the two pointers
    above it, auStack_28's eight bytes at the bottom -- except two: -0x4 is a
    word nothing writes, and there is no slot anywhere for err.  Every Fread
    and Fwrite is tested in D0 and every disk_error_retry in the flags, which
    is the shape delete_member_from_disk already has: retry was declared and
    never stored, and err never existed.  Dropping err and writing the five
    loops the way the program runs is 32 - 4 + the buffer's 8 = 36 exactly."""
    sig = "BOOL16 adventurers_guild_menu(void)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]
    assert "  long err;\n" in body, "guild_menu: no err to drop"
    body = body.replace("  long err;\n", "", 1)
    pat = re.compile(
        r"( *)err = (F\w+\([^;]*\));\n"
        r" *if \(-1 < err\) break;\n"
        r" *retry = disk_error_retry\(\);\n"
        r"( *)\} while \(retry == FALSE\);")
    body, n = pat.subn(lambda m: "%sif (-1 < %s) break;\n%s} while (disk_error_retry() == FALSE);"
                       % (m.group(1), m.group(2), m.group(3)), body)
    assert n == 5, "guild_menu: %d retry loops folded, wanted 5" % n
    return text[:a] + body + text[b:]


def summon_special_arms(text):
    """The monster arm is the one that falls through, and the and is a long one.

    cmpi.w #0x7f / bls: the test the program writes is 0x7f < g_caster_slot,
    with the summon-into-a-group arm following it and the arm that rebuilds
    party slot 0 reached by the branch -- the opposite way round to the
    decompilation, which nests if (g_caster_slot < 0x80) and lets its body run
    on into the group code when the monster id is 6 or more.  A goto keeps
    that fall-through and gets the branch the right way round; swapping the two
    blocks would not, because the first can reach the second.

    And andi.l #1 on what Random hands back is a long and, so the (byte) cast
    in front of it is the decompiler saying the same thing in two ands."""
    sig = "short spell_summon_special(void)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]
    for old, new in (("    which = ((byte)roll & 1) + which;",
                      "    which = (roll & 1) + which;"),
                     ("    if (g_caster_slot < 0x80) {",
                      "    if (0x7f < g_caster_slot) goto LAB_summon_group;")):
        assert old in body, "spell_summon_special: %r" % old[:44]
        body = body.replace(old, new, 1)
    # tst.b / bne into the body: the empty-slot case is an early return, not a
    # wrapper round everything else.
    old = "  if (g_caster_slot != 0) {"
    assert old in body, "spell_summon_special: no g_caster_slot wrapper"
    body = body.replace(old, "  if (g_caster_slot == 0) {\n"
                             "    redraw_status_area2();\n"
                             "    return 0;\n"
                             "  }", 1)
    lines = body.split("\n")
    at = next(i for i, l in enumerate(lines) if "if (g_caster_slot == 0)" in l)
    depth = 0
    for i in range(at + 4, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth < 0:
            assert lines[i].strip() == "}", "spell_summon_special: %r closes it" % lines[i]
            del lines[i]
            break
    else:
        raise AssertionError("spell_summon_special: the wrapper never closes")
    body = "\n".join(lines)

    # the brace that used to close that arm, and the label the goto reaches
    lines = body.split("\n")
    at = next(i for i, l in enumerate(lines) if "goto LAB_summon_group" in l)
    depth = 0
    for i in range(at + 1, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth < 0:
            assert lines[i].strip() == "}", "spell_summon_special: %r closes it" % lines[i]
            lines[i] = "LAB_summon_group:"
            break
    else:
        raise AssertionError("spell_summon_special: the arm never closes")
    return text[:a] + "\n".join(lines) + text[b:]


def dungeon_view_walk(text):
    """row and row0 are one slot, and so are col and col0.

    The program frames four words -- depth, row, col and wall -- and reads
    g_party_row and g_party_col once, before the loop.  Inside it, -0x4 is
    written by the step at the top of the body

        muls.w #0x3,D0 / add.w (-0x4,A6),D0w / jsr wrap / move.w D0w,(-0x4,A6)

    and again by the one at the bottom

        move.w (0x8,A6),D0w / add.w (-0x4,A6),D0w / jsr wrap / move.w D0w,(-0x4,A6)

    which is the pair the decompilation calls sVar1 and local_8.  Two names,
    one slot: the bottom assignment is the last write either of them gets in
    an iteration, so reading one at the top of the next is reading the other.
    Merging them is what the frame says and it does not change what the
    routine computes.
    """
    sig = "void draw_dungeon_view(short dx,short dy,BT_WALL_DIR shift_left,BT_WALL_DIR shift_ahead,"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]
    if "  short row0;\n" not in body:
        return text                  # the WHOLE replacement has superseded this
    for decl in ("  short col0;\n", "  short row0;\n"):
        assert decl in body, "draw_dungeon_view: no %r" % decl.strip()
        body = body.replace(decl, "", 1)
    body = re.sub(r"\brow0\b", "row", body)
    body = re.sub(r"\bcol0\b", "col", body)
    return text[:a] + body + text[b:]


def rename_outside_strings(body, was, now):
    """\\bn\\b matches the n of a \\n escape -- the backslash is a non-word
    character, so both boundaries hold -- and renaming n to key turned every
    newline in spidergod's strings into \\key.  Split on the literals and
    rename only between them."""
    # comments join the protected spans: an apostrophe in prose otherwise
    # opens a phantom char literal that swallows the code after it
    parts = re.split(r'("(?:[^"\\]|\\.)*"|' + r"'(?:[^'\\]|\\.)*'" + r'|/\*.*?\*/)',
                     body, flags=re.S)
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(r"\b%s\b" % re.escape(was), now, parts[i])
    return "".join(parts)


def spidergod_slots(text):
    """Two words, and the six names the decompiler spread across them.

    The routine frames four bytes.  Reading the jump table at 0x2b7b8 gives
    every case its own address, and counting the two slots case by case says
    which name belongs to which:

        -0x4  takes g_text_row off the global and is row; case 0x12 and case
              0x36 use it eight times each, four for row and four for the who
              loop that starts on the line after row's last read.  0x34 and
              0x38 use it four times and have only who.
        -0x2  takes what wait_for_input hands back and is key; 0x1a, 0x1f and
              0x2e use it three, five and four times and have only n; 0x2d
              uses it thirteen and has key and result, one after the other.

    Case 0x21 is the one that settles wall: it reads g_text_row into wall and
    into row on consecutive lines, with nothing between, and the program frames
    -0x4 five times -- one store and four reads -- which is one variable used
    twice on the set_valid_choices line, not two holding the same number.

    Every pair below was checked for interleaving before it was merged: a run
    of uses has to open with a write, or the value the other name is holding
    would still be wanted."""
    sig = "short spidergod_statue_special(short a1)"
    if sig not in text:
        return text
    a = text.index(sig)
    b = re.compile(r"^\}$", re.M).search(text, a).end()
    body = text[a:b]
    for old, new in (
            ("        wall = g_text_row;\n        row = g_text_row;\n",
             "        row = g_text_row;\n"),
            ("set_valid_choices(row - 1,(ushort)wall);", "set_valid_choices(row - 1,row);")):
        assert old in body, "spidergod: %r" % old[:50]
        body = body.replace(old, new, 1)
    for decl in ("  byte wall;\n", "  short result;\n", "  ushort who;\n", "  short n;\n"):
        assert decl in body, "spidergod: no %r to drop" % decl.strip()
        body = body.replace(decl, "", 1)
    for was, now in (("who", "row"), ("wall", "row"), ("n", "key"), ("result", "key")):
        body = rename_outside_strings(body, was, now)
    return text[:a] + body + text[b:]


def status_effect_locals(text):
    """apply_status_effect keeps one word, and it is the loop counter.

    andi.w #0x7f,(0x8,A6): the routine masks its own parameter and uses it for
    the rest of the monster arm, so the masked value never needed a name -- and
    Ghidra gave the switch selector the same name over again, two live ranges
    of one variable standing for two things the program does not keep.  The
    group count is decremented in place, subq.b #1 / bne, and the branch reads
    the flags the decrement set."""
    sig = "short apply_status_effect(ushort target)"
    if sig not in text:
        return text
    a = text.index(sig)
    m = re.compile(r"^\}$", re.M).search(text, a)
    b = m.end()
    body = text[a:b]
    for old, new in (
            ("        which = (ushort)g_monster_special;\n        switch(which) {",
             "        switch(g_monster_special) {"),
            ("    which = target & 0x7f;", "    target &= 0x7f;"),
            ("    left = g_monster_group_count[which] - 1;\n"
             "    g_monster_group_count[which] = left;\n"
             "    if (left == 0) {",
             "    if (--g_monster_group_count[which] == 0) {"),
            ("  byte left;\n", ""),
            ("  ushort which;\n", "")):
        assert old in body, "apply_status_effect: %r" % old[:60]
        body = body.replace(old, new, 1)
    return text[:a] + re.sub(r"\bwhich\b", "target", body) + text[b:]


def drop_dead_locals(text, names):
    """Remove declarations of `names` that nothing in their function reads.

    Finding the function by its opening brace rather than by the ---- marker:
    these passes run before the markers are put in, and matching on them
    quietly found nothing at all."""
    lines = text.split("\n")
    code = blank_comments("\n".join(lines)).split("\n")
    dead = []
    for brace, line in enumerate(lines):
        if line != "{":
            continue
        end = body_range(lines, brace)
        for j in range(brace + 1, end):
            d = declaration(lines[j])
            if not d:
                if lines[j].strip() and not lines[j].startswith("   "):
                    break               # past the declarations
                continue
            if d.group(2) not in names:
                continue
            if sum(len(re.findall(r"\b%s\b" % d.group(2), code[k]))
                   for k in range(brace + 1, end)) == 1:
                dead.append(j)
    for j in reversed(dead):
        del lines[j]
    # the blank line that separated the declarations from the code, when there
    # are no declarations left for it to separate
    return re.sub(r"(?m)^\{\n[ \t]+\n", "{\n", "\n".join(lines))


# x = <expr> + x is add.l to the slot in the program and a load, an add and a
# store here -- the same three-against-one as ++ and +=, one step further out.
# The read-modify-write happens after the expression is evaluated, which is what
# += means and what the program does.
ACC_L = re.compile(r"(?m)^(\s*)(%s) = (.+?) \+ \2;$" % LVALUE)
ACC_R = re.compile(r"(?m)^(\s*)(%s) = \2 ([-+]) (.+?);$" % LVALUE)
ACC_SEEN = []


def accumulate(text):
    """x = e + x and x = x + e back to x += e."""
    text, a = ACC_L.subn(lambda m: "%s%s += %s;" % (m.group(1), m.group(2), m.group(3)), text)
    text, b = ACC_R.subn(
        lambda m: "%s%s %s= %s;" % (m.group(1), m.group(2), m.group(3), m.group(4)), text)
    ACC_SEEN.append(a + b)
    return text


# x = f(); if (c) { x = K; } return x; -- the name is only ever the answer, and
# the program has no slot for it: the call leaves it in D0 and the one arm that
# overrides it moves a literal there instead.
ANSWER = re.compile(r"(?m)^  (\w+) = ([a-z_]\w*\([^;]*\));\n"
                    r"  if \(([^\n]+)\) \{\n    \1 = (\w+);\n  \}\n  return \1;\n\}")
ANSWER_SEEN = []


def only_the_answer(text):
    """Drop a local that is nothing but the value coming back."""
    names = [m.group(1) for m in ANSWER.finditer(text)]
    if not names:
        return text
    text, n = ANSWER.subn(
        lambda m: "  %s;\n  if (%s) {\n    return %s;\n  }\n}"
                  % (m.group(2), m.group(3), m.group(4)), text)
    ANSWER_SEEN.append(n)
    return drop_dead_locals(text, set(names))


# do { x = g_frame_tick; } while (x == 5) is a spin on a global and the program
# has no local for it at all: cmpi.w #5 against the global and beq to itself.
# Eight of them, and in six the name is not wanted again, so the declaration
# goes with the loop.
SPIN = re.compile(r"(?m)^(\s*)do \{\n\s*(\w+) = (g_\w+);\n\s*\} while \(\2 (==|!=|<|>|<=|>=) (\w+)\);")
# and the other way round, "while (4 < tick)"
SPIN_REV = re.compile(r"(?m)^(\s*)do \{\n\s*(\w+) = (g_\w+);\n\s*\} while \((\w+) (==|!=|<|>|<=|>=) \2\);")
SPIN_SEEN = []


def frame_tick_spin(text):
    """The wait for the raster, without the local it never had."""
    names = []

    def one(m):
        names.append(m.group(2))
        return "%swhile (%s %s %s) {\n%s}" % (
            m.group(1), m.group(3), m.group(4), m.group(5), m.group(1))

    def rev(m):
        names.append(m.group(2))
        return "%swhile (%s %s %s) {\n%s}" % (
            m.group(1), m.group(4), m.group(5), m.group(3), m.group(1))
    text, n = SPIN.subn(one, text)
    text, r = SPIN_REV.subn(rev, text)
    n += r
    if not n:
        return text
    SPIN_SEEN.append(n)
    # a name the loop was the only reader of takes its declaration with it
    return drop_dead_locals(text, set(names))


HEAP_BUMP = re.compile(r"g_pHeap_next = \(void \*\)\(\(long\)g_pHeap_next \+ (\d+|0x[0-9a-f]+)\);")
HEAP_SEEN = []


def heap_bump(text):
    """The allocator's own idiom, which the void * had been hiding."""
    text, n = HEAP_BUMP.subn(lambda m: "*(long *)&g_pHeap_next += %s;" % m.group(1), text)
    HEAP_SEEN.append(n)
    return text


LINEA_SEEN = []


def drop_linea_local(text):
    """The LINEA * that only ever reaches linea_fill_rect, which wants nothing."""
    if "linea_fill_rect(linea)" not in text:
        return text
    n = len(re.findall(r"\blinea\b", blank_comments(text)))
    calls = text.count("linea_fill_rect(linea)")
    assert n == calls * 3, "linea is used for something else: %d names, %d calls" % (n, calls)
    text = text.replace("linea_fill_rect(linea)", "linea_fill_rect()")
    text = re.sub(r"^  LINEA \*linea;\n", "", text, flags=re.M)
    text = re.sub(r"^ *linea = linea_regs\.pLa_vars;\n", "", text, flags=re.M)
    LINEA_SEEN.append(calls)
    return text


PATTERN_SEEN = []


def linea_pattern(text):
    """The fill pattern is one long, not two shorts.

    Every one of the seven is written moveq #-1 / move.l, a single store into a
    single slot, where two shorts would be two moveq / move.w pairs.  Six of the
    seven have it at -0x4, so it is the first thing declared as well."""
    if "pattern[0] = -1;" not in text:
        return text
    n = text.count("pattern[0] = -1;")
    text = text.replace("  pattern[0] = -1;\n  pattern[1] = -1;\n", "  pattern = -1;\n")
    text = text.replace("->pPatptr = pattern;", "->pPatptr = (short *)&pattern;")
    text = re.sub(r"^  short pattern \[2\];\n", "", text, flags=re.M)
    # first declared, which is to say directly under the opening brace
    text = re.sub(r"(?m)^\{\n(?=(?:  [A-Za-z_][^\n]*;\n|[ \t]*\n)*?  pattern = -1;)",
                  "{\n  long pattern;\n", text)
    assert text.count("long pattern;") == n, "the declaration did not land in %d of them" % (
        n - text.count("long pattern;"))
    PATTERN_SEEN.append(n)
    return text


WHOLE_SEEN = set()


def whole_functions(text):
    """Replace a function outright where its shape is what differs."""
    for sig, body in WHOLE.items():
        if sig not in text:
            continue
        out = re.sub(r"%s\n\n\{.*?\n\}" % re.escape(sig), lambda m: body, text, flags=re.S)
        assert out != text, "%s: the anchor no longer matches" % sig
        WHOLE_SEEN.add(sig)
        text = out
    return text


def check_whole_used():
    """The key is the signature as the decompiler writes it, which is not
    necessarily the one in the replacement -- give the return type back to a
    function and the entry stops matching without a word.  Every one has to
    have fired by the time the tree is generated."""
    dead = [sig for sig in WHOLE if sig not in WHOLE_SEEN]
    assert not dead, "%d whole-function replacements never matched:\n%s" % (
        len(dead), "\n".join("  " + s for s in dead))


def clean_wall_drawers(text):
    """Put the cursors back, and the branches the way round the program has them."""
    for name, tables in WALL_DRAWERS.items():
        m = re.search(r"^void %s\(([^)]*)\)\n\n\{" % name, text, re.M)
        if not m:
            continue
        sig = "void %s(%s)" % (name, m.group(1))
        out = re.sub(r"void %s\([^)]*\)\n\n\{.*?\n\}" % name,
                     lambda x: wall_drawer(name, sig, tables), text, flags=re.S)
        assert out != text, "%s: the anchor no longer matches" % name
        text = out
    return text


def clean_monsters_attack_party(text):
    """Rewrite the shared-call loop the decompiler turned into stack pointers."""
    if "short monsters_attack_party(void)" not in text:
        return text
    out = re.sub(r"short monsters_attack_party\(void\)\n\n\{.*\n\}",
                 lambda m: MONSTERS_ATTACK_PARTY, text, flags=re.S)
    assert out != text, "monsters_attack_party: the anchor no longer matches"
    return out


# Slots that hold two unrelated things, one entry per routine: the declaration
# to add, and the replacements that move the second meaning onto it.  Reported
# by tools/reused_slots.py, then read to see which are a real reuse and which
# are one value fetched two ways.
REUSED_SLOTS = [
    ("void load_citypics(void)", "  short fh;\n", [
        # i counts three tables of MFDBs; it is also the file the tiles come
        # out of, which is not an index into anything
        ('  i = open_file_with_disk_prompt("citypics",DISK_PROGRAM);',
         '  fh = open_file_with_disk_prompt("citypics",DISK_PROGRAM);'),
        ("  open_compressed_file(i);", "  open_compressed_file(fh);"),
        ("  Fclose(i);", "  Fclose(fh);")]),
    ("void load_dungeon_pics(void)", "  short fh;\n", [
        ("  i = open_file_with_disk_prompt(g_dpics_filename,DISK_PROGRAM);",
         "  fh = open_file_with_disk_prompt(g_dpics_filename,DISK_PROGRAM);"),
        ("  open_compressed_file(i);", "  open_compressed_file(fh);"),
        ("  Fclose(i);", "  Fclose(fh);")]),
    ("short adjust_scroll_speed(short ticks)", "  long ready;\n", [
        # Bconstat answers whether a key is waiting, Bconin answers which
        ("    ready = Bconstat(2);", "    ready = Bconstat(2);"),
        ("    got = Bconstat(2);", "    ready = Bconstat(2);"),
        ("    if (got == 0) break;", "    if (ready == 0) break;")]),
]


SLOTS_SEEN = set()


def name_input_length(text):
    """prompt_name_input returns the length of the line it just read.

    Ghidra typed it void, so every call site funnelled the value through an
    invented extraout_D0w.  The prototype says short now, so the sites that
    look at the length can name it and the sites that ignore it -- most of
    them, which go on to strcmp g_pInput_text instead -- can drop the store.
    """
    if "extraout_D0w" not in text:
        return text
    lines = text.split("\n")
    for at, line in enumerate(lines):
        if not line.endswith("extraout_D0w = prompt_name_input();"):
            continue
        if any("extraout_D0w" in l for l in lines[at + 1:at + 3]):
            continue                      # the length is read straight after
        lines[at] = line.replace("extraout_D0w = ", "")
    text = "\n".join(lines)
    return text.replace("extraout_D0w", "len")


def note_huffman_accumulator(text):
    """huffman_read_byte never initialises its accumulator, and does not need to.

    The original clears the counter with clr.b D6b and leaves D7 alone, so
    the byte starts as whatever the caller had in that register.  Eight
    passes of lsl.w #1 then or.w displace all eight of those bits before
    move.b D7b,D0b hands the result back, which is why Ghidra reports the
    read as unaffected.  Clearing it here would add a clr.b the program
    does not spend.
    """
    return text.replace(
        "  BOOL16 bit;\n  char n;\n  byte acc;\n",
        "  BOOL16 bit;\n  char n;\n"
        "                    /* Deliberately not initialised: eight shifts displace whatever\n"
        "                       the caller left in D7, and the original clears only the\n"
        "                       counter. */\n"
        "  byte acc;\n", 1)


LOW_WORD = re.compile(r"\(\*\(ushort \*\)\(\(char \*\)&(\w+) \+ 2\)\)")


def whole_long(text):
    """Read the long, not the low half of it.

    The program keeps these four as longs and the original loads only the
    word at +2, which on a big-endian machine is the low half.  Ghidra
    renders that faithfully as a cast through char *, but every one of them
    feeds a short, so the narrowing happens either way and the values in
    play never reach the high half.  Reading the whole long says what is
    meant; it costs a longer load, which is a difference from the program
    and the reason this is its own pass.
    """
    return LOW_WORD.sub(r"\1", text)


def maze_pointer(text):
    """g_maze_data addresses bytes, so index it instead of casting it.

    Ghidra had it as void *, which makes every read spell out the cast and
    the addition: *(byte *)((long)g_maze_data + off).  Declared byte * the
    same expression is g_maze_data[off], and the four sites that said char *
    -- all of them comparing against '\0' -- stop disagreeing with the rest
    about what a maze byte is.
    """
    if "g_maze_data" not in text:
        return text
    head = re.compile(r"\((?:byte|char) \*\)\(\(long\)g_maze_data \+\s*")
    while True:
            m = head.search(text)
            if m is None:
                break
            at, j = m.start(), m.end()
            depth = 1                      # the group the offset is added in
            k = j
            while k < len(text) and depth:
                if text[k] == "(":
                    depth += 1
                elif text[k] == ")":
                    depth -= 1
                    if not depth:          # closes that group
                        break
                k += 1
            expr = " ".join(text[j:k].split())
            deref = at > 0 and text[at - 1] == "*"
            start = at - 1 if deref else at
            now = ("g_maze_data[%s]" if deref else "&g_maze_data[%s]") % expr
            text = text[:start] + now + text[k + 1:]
    # Now that it points at a BT_MAZE, say which plane each access is in.
    # walls and cells are both row * 22 + col; the rest is the level block,
    # whose offsets lose the 0x400 that used to name it.
    text = re.sub(r"g_maze_data\[\(long\)\(short\)\((\w+) \+ (\w+) \* 0x16 \+ 0x200\)\]",
                  r"g_maze_data->cell[\2][\1]", text)
    text = re.sub(r"g_maze_data\[\(long\)\(short\)\((\w+) \+ (\w+) \* 0x16\)\]",
                  r"g_maze_data->wall[\2][\1]", text)
    text = re.sub(r"g_maze_data\[\(long\)\(short\)\((\w+) \+ 0x400\)\]",
                  r"g_maze_data->level[\1]", text)
    text = re.sub(r"g_maze_data\[\(long\)\(short\)\((\w+) \+ 0x401\)\]",
                  r"g_maze_data->level[\1 + 1]", text)
    text = re.sub(r"g_maze_data\[\(uint\)\(ushort\)\((\w+) \+ 0x4(\w\w)\)\]",
                  r"g_maze_data->level[(ushort)(\1 + 0x\2)]", text)
    text = re.sub(r"g_maze_data\[0x4(\w\w)\]", r"g_maze_data->level[0x\1]", text)
    # the apport table, and the picture-name walk that starts at 0x416
    text = text.replace("+ 0x408)]", "+ 8)]")
    text = text.replace("g_maze_data[(long)(short)(n % (short)(char)g_apport_offset",
                        "g_maze_data->level[(long)(short)(n % (short)(char)g_apport_offset")
    # The picture-name walk starts at 0x416 in the whole maze, which is 0x16
    # into the level block it now indexes.  Rebasing it is not optional: left
    # at 0x416 it reads 0x400 further on, past the end of the 2048 bytes, and
    # the name comes back as heap with no backslash to stop it.
    if "short dungeon_loop(void)" in text:
        was = "src_at = 0x416;"
        assert was in text, "maze picture-name walk: nothing to rebase"
        text = text.replace(was, "src_at = 0x16;", 1)
    text = text.replace("g_maze_data[(uint)src_at]", "g_maze_data->level[(uint)src_at]")
    # the one site that adds the base on the right rather than the left
    text = re.sub(r"\(byte \*\)\((\(uint\)\(ushort\)\(.*?\))\s*\+\s*\(long\)g_maze_data\)",
                  r"((byte *)g_maze_data + \1)", text, flags=re.S)
    # a maze byte was signed at exactly one site, which tested it for -1.  As
    # a byte that can never hold, and the arm behind it would be dropped, so
    # the test says the value it was always looking for.
    text = text.replace("+ 8)] == -1)", "+ 8)] == 0xff)")
    return text.replace("g_maze_data = (void *)", "g_maze_data = (BT_MAZE *)")


def blit_corners_array(text):
    """The VDI corner list has to be one array, not eight locals.

    vro_cpyfm is handed the address of the first corner and reads eight
    shorts from there.  Ghidra renders them as eight separate locals, and C
    promises nothing about how those are laid out -- gcc put the first at
    fp-24 and the second at fp-10, so the blit read whatever else was on the
    stack and the city view came out in stripes.  draw_view_quad escaped it
    only because Ghidra happened to give that one an array.
    """
    for a, b in (("pxy_0", "pxy[0]"), ("pxy_1", "pxy[1]"), ("pxy_2", "pxy[2]"),
                 ("pxy_3", "pxy[3]"), ("pxy_4", "pxy[4]"), ("pxy_5", "pxy[5]"),
                 ("pxy_6", "pxy[6]"), ("pxy_7", "pxy[7]")):
        text = text.replace(a, b)
    text = re.sub(r"  short pxy\[0\];\n(?:  short pxy\[[1-7]\];\n)+",
                  "  short pxy [8];\n", text)
    return text.replace("&pxy[0],", "pxy,")


def city_src_pairs(text):
    """Index the two remaining source tables by slot and shape.

    g_city_thru_src already says [9][4]; these two are the same shape and
    every use spells out slot * 4 + shape - 1, so they can be indexed the
    way they are meant to be read.
    """
    for name in ("g_city_tile_src", "g_city_ahead_src"):
        text = re.sub(r"\b%s\[(\w+) \* 4 \+ (\w+)\]" % name,
                      r"%s[\1][\2]" % name, text)
    return text


def picked_class_array(text):
    """create_character's class list is eight entries, not one.

    The loop fills (&picked)[0..7] and the answer is read back the same
    way, so it is an array; Ghidra saw only the first element and typed it
    undefined4.  The stack bears the array out -- it puts the next local
    thirty-two bytes further along, which is the eight the loop writes --
    and as a lone uint those writes went over whatever followed it.
    """
    if "(&picked)[" not in text:
        return text
    text = text.replace("  uint picked;\n", "  uint picked [8];\n", 1)
    text = text.replace("(&picked)[", "picked[")
    return text.replace("*(BT_CLASS *)((long)&picked + (short)key * 4 + 2)",
                        "(BT_CLASS)picked[(short)key]")


def split_reused_slots(text):
    """Give the second meaning of a reused slot its own name."""
    for sig, decl, pairs in REUSED_SLOTS:
        if sig not in text:
            continue
        SLOTS_SEEN.add(sig)
        hit = False
        for was, now in pairs:
            if was in text:
                text = text.replace(was, now, 1); hit = True
        assert hit, "%s: no replacement matched" % sig
        text = text.replace("\n  \n", "\n" + decl + "  \n", 1)
    return text


def split_initiative(text):
    """roll_combat_initiative walks the party and then the monster groups.

    One slot indexes both, and one holds the leader's strength and then a
    monster's raw initiative.  Neither pair is the same kind of thing.
    """
    if "void roll_combat_initiative(void)" not in text:
        return text
    text = text.replace("  ushort slot;\n", "  ushort slot;\n  ushort group;\n"
                                            "  ushort raw;\n")
    for was, now in (
            ("  for (slot = 0; slot <= g_group_count; slot = slot + 1) {\n"
             "    if (g_monster_group_type[(short)slot] != 0) {\n"
             "      hd = g_monster_hd[g_monster_group_type[(short)slot]];\n"
             "      for (n = 0; n < g_monster_group_count[(short)slot]; n = n + 1) {",
             "  for (group = 0; group <= g_group_count; group = group + 1) {\n"
             "    if (g_monster_group_type[(short)group] != 0) {\n"
             "      hd = g_monster_hd[g_monster_group_type[(short)group]];\n"
             "      for (n = 0; n < g_monster_group_count[(short)group]; n = n + 1) {"),
            ("        st = (hd & 0x1f) * 4 + ((ushort)roll & 0x1f);\n"
             "        mInit = (byte)st;\n"
             "        if (0xff < st) {",
             "        raw = (hd & 0x1f) * 4 + ((ushort)roll & 0x1f);\n"
             "        mInit = (byte)raw;\n"
             "        if (0xff < raw) {"),
            ("        g_monster_init[(long)(short)n + (short)slot * 100] = mInit | 1;",
             "        g_monster_init[(long)(short)n + (short)group * 100] = mInit | 1;")):
        assert was in text, "roll_combat_initiative: no match for %r" % was[:46]
        text = text.replace(was, now, 1)
    return text


def split_summon_special(text):
    """Three slots in spell_summon_special that hold more than one thing.

    monster_id is an entry of g_summon_monster_id everywhere except once,
    where it is the NPC's base hit points; `at` is a loop index except once,
    where it is the hit points rolled from that base.  And ch2 is the same
    character as ch -- the original loaded g_party_slot_to_char[0] twice --
    so one of them is enough.
    """
    if "short spell_summon_special(void)" not in text:
        return text
    text = text.replace("  ushort hp;\n", "  ushort hp;\n  byte hpBase;\n"
                                          "  ushort hpRoll;\n")
    for was, now in (
            ("        monster_id = pNpc->bHp_base;", "        hpBase = pNpc->bHp_base;"),
            ("        at = (ushort)monster_id + ((ushort)hpRandom & (ushort)roll);",
             "        hpRoll = (ushort)hpBase + ((ushort)hpRandom & (ushort)roll);"),
            ("        if (0xff < at) {\n          at = 0xff;\n        }",
             "        if (0xff < hpRoll) {\n          hpRoll = 0xff;\n        }"),
            ("        g_characters[g_party_slot_to_char[0]].nHp = at;",
             "        g_characters[g_party_slot_to_char[0]].nHp = hpRoll;"),
            ("        g_characters[g_party_slot_to_char[0]].nHp_max = at;",
             "        g_characters[g_party_slot_to_char[0]].nHp_max = hpRoll;"),
            ("        ch2 = g_party_slot_to_char[0];\n", ""),
            ("        g_characters[(short)ch2].nHp_max = hp;",
             "        g_characters[(short)ch].nHp_max = hp;"),
            ("  ushort ch2;\n", "")):
        assert was in text, "spell_summon_special: no match for %r" % was[:44]
        text = text.replace(was, now, 1)
    return text


def split_cast_spell(text):
    """Two of cast_spell's slots each hold two unrelated things.

    `roll` is a die roll everywhere except once, where it is the caster's own
    armour class; `item` is what find_item_of_class turned up except once,
    where it is the hunter's chance of an instant kill.
    """
    if "BOOL16 cast_spell(void)" not in text:
        return text
    text = text.replace("  short roll;\n", "  short roll;\n  short casterAc;\n"
                                           "  ushort chance;\n")
    for was, now in (
            ("  roll = g_characters[g_party_slot_to_char[g_spell_caster_slot]].nAc;",
             "  casterAc = g_characters[g_party_slot_to_char[g_spell_caster_slot]].nAc;"),
            ("             ((roll - g_class_spell_cost",
             "             ((casterAc - g_class_spell_cost"),
            ("              wCriticalChance, rand = Random(), (rand & 0xff) < (uint)item)) {",
             "              wCriticalChance, rand = Random(), (rand & 0xff) < (uint)chance)) {")):
        assert was in text, "cast_spell: no match for %r" % was[:46]
        text = text.replace(was, now, 1)
    # the assignment that feeds that last test
    text = text.replace("     (item = g_characters[g_party_slot_to_char[g_spell_caster_slot]].",
                        "     (chance = g_characters[g_party_slot_to_char[g_spell_caster_slot]].", 1)
    return text


def split_choose_actions(text):
    """`next` in combat_choose_actions counts the options on the menu.

    It also catches four call results, which is a different thing entirely and
    reads as nonsense once the counting has a name.  Run late: the casts on
    these lines come from passes above.
    """
    if "void combat_choose_actions(void)" not in text:
        return text
    text = text.replace("  short next;\n", "  short next;\n  short result;\n")
    for was, now in (
            ("(next = party_can_act(), next == 0)", "(result = party_can_act(), result == 0)"),
            ("(next = find_instrument(slot), next != 0)",
             "(result = find_instrument(slot), result != 0)"),
            ("next = choose_spell_class();", "result = choose_spell_class();"),
            ("next = find_equipped_item_of_power(slot,6);",
             "result = find_equipped_item_of_power(slot,6);")):
        assert was in text, "combat_choose_actions: no match for %r" % was[:44]
        text = text.replace(was, now, 1)
    # the two tests that read those results
    text = text.replace("                    if (next != 0) {", "                    if (result != 0) {", 1)
    text = text.replace("                        if ((next != 0) &&", "                        if ((result != 0) &&", 1)
    return text


def split_award_treasure(text):
    """Three of award_treasure_and_xp's slots each do two jobs.

    Splitting them costs a little stack and says what the routine is doing.
    Run last, because the casts these lines carry are put there by the passes
    above.
    """
    if "void award_treasure_and_xp(void)" not in text:
        return text
    # Three of the original's slots each do two jobs.  Splitting them costs
    # a little stack and says what the routine is actually doing.
    text = text.replace("  long roll;\n",
                        "  long roll;\n  long xp_each;\n  ushort n;\n"
                        "  short tries;\n")
    for was, now in (
            # the share of the experience, not a die roll
            ("  roll = xp_total / (long)nAlive;", "  xp_each = xp_total / (long)nAlive;"),
            ("  print_number(roll,0);", "  print_number(xp_each,0);"),
            ("      add_experience(slot,roll);", "      add_experience(slot,xp_each);"),
            # counting the kills of one type, not a party slot
            ("    for (slot = 1; slot <= g_kill_count[at]; slot = slot + 1) {",
             "    for (n = 1; n <= g_kill_count[at]; n = n + 1) {"),
            # how many slots have been tried for somewhere to put the item
            ("      at = 1;\n      while (((g_characters[g_party_slot_to_char[target]].status &",
             "      tries = 1;\n      while (((g_characters[g_party_slot_to_char[target]].status &"),
            ("        if (at == 6) {", "        if (tries == 6) {"),
            ("        at = at + 1;", "        tries = tries + 1;")):
        assert was in text, "award_treasure_and_xp: no match for %r" % was[:44]
        text = text.replace(was, now, 1)

    return text


def collapse_temp_return(text):
    """`x = f(); return x;` is `return f();`.

    The decompiler gives every call a variable whether the answer is used
    twice or once.  Where it is only returned, the variable says nothing, and
    if nothing else in the routine mentions it the declaration goes too.
    """
    def one(m):
        indent, var, call = m.group(1), m.group(2), m.group(3)
        return "\n%sreturn %s;\n" % (indent, call)

    out = re.sub(r"\n([ \t]+)(\w+) = ([^;\n]+\([^;\n]*\));\n[ \t]*return \2;\n",
                 one, text)
    if out == text:
        return text
    # The declaration, if the name is now unused.  Only inside the declaration
    # block -- the run of lines before the first blank one -- because
    # `return CITY_DUNGEON;` reads as a declaration to any pattern loose enough
    # to match `long lVar1;`, and deleting it takes the return with it.
    head, sep, body = out.partition("\n{\n")
    decls, _, rest = body.partition("\n  \n")
    if not _:
        decls, _, rest = body.partition("\n\n")
    for m in re.finditer(r"^  (?:const |volatile )?[A-Za-z_]\w*(?: \w+)? \**(\w+);$",
                         decls, re.M):
        name = m.group(1)
        if len(re.findall(r"\b%s\b" % re.escape(name), body)) == 1:
            decls = decls.replace(m.group(0) + "\n", "", 1)
    out = head + sep + decls + _ + rest

    # and never at the cost of a statement: the only lines this may remove are
    # declarations, so the number of returns has to be exactly what the
    # collapses above accounted for
    before = len(re.findall(r"^\s*return\b", text, re.M))
    after = len(re.findall(r"^\s*return\b", out, re.M))
    assert after == before, "collapse_temp_return lost %d return(s)" % (before - after)
    return out


def bool_locals(text):
    """The decompiler's bool locals, in the width a bool actually has.

    Run after the per-routine fixups, whose anchors quote the decompiler's own
    "bool bVarN;" lines.
    """
    return re.sub(r"^(\s*)bool (\w+;)$", r"\1BOOL8 \2", text, flags=re.M)


def bool_flags(text):
    """Flags that are set and cleared and never counted are BOOL8, not byte.

    A bool is one byte wide in the database and in the program, which touches
    every one of these with move.b, clr.b and tst.b.  BOOL8 is that byte; the
    header used to typedef bool to short, which would have read and written a
    neighbour along with the flag.
    """
    for name in GLOBAL_BOOL16:
        text = re.sub(r"^(extern )short (%s;)$" % re.escape(name), r"\1BOOL16 \2", text, flags=re.M)
        text = re.sub(r"\b%s = 1;" % re.escape(name), "%s = TRUE;" % name, text)
        text = re.sub(r"\b%s = 0;" % re.escape(name), "%s = FALSE;" % name, text)
    for name in GLOBAL_BOOL:
        text = re.sub(r"^(extern )byte (%s;)$" % re.escape(name), r"\1BOOL8 \2", text, flags=re.M)
        text = re.sub(r"\b%s = 1;" % re.escape(name), "%s = TRUE;" % name, text)
        text = re.sub(r"\b%s = 0;" % re.escape(name), "%s = FALSE;" % name, text)
    return text


def dirent_locals(text):
    """The name buffer the guild builds a party under is a BT_DIRENT.

    input_string() hands back a char *, and the routine then writes a slot byte
    at +15 and a type byte at +16 -- the two fields that follow pName[15].  It is
    a directory entry being filled in, and saying so turns three magic offsets
    into field names."""
    if "pcStack_1a" not in text:
        return text
    for a, b in (("  char *pcStack_1a;", "  BT_DIRENT *pEntry;"),
                 ("pcStack_1a = input_string();", "pEntry = (BT_DIRENT *)input_string();"),
                 ("pcStack_1a == (char *)0x0", "pEntry == (BT_DIRENT *)0x0"),
                 ("pcStack_1a[0x10] = '\\x02';", "pEntry->type = DIRENT_PARTY;"),
                 ("pcStack_1a[0xe] = '\\0';", "pEntry->pName[14] = '\\0';"),
                 ("find_dir_entry_by_name(pcStack_1a)", "find_dir_entry_by_name(pEntry->pName)"),
                 ("check_duplicate_name(pcStack_1a)", "check_duplicate_name(pEntry)")):
        text = text.replace(a, b)
    return text


# wind_set's fields do not all carry four words.  The slider ones carry one, and
# the original pushes three words in total -- handle, field, value.  Ghidra sizes
# the call from the prototype instead and invents `in_stack_ffffffec` names for
# the slots that were never pushed.
WIND_SET_ONE_WORD = ("WF_HSLIDE", "WF_VSLIDE", "WF_HSLSIZE", "WF_VSLSIZE")


def trim_wind_set(text):
    out, i = "", 0
    while True:
        m = re.compile(r"\bwind_set\(").search(text, i)
        if not m:
            return out + text[i:]
        depth, j = 0, m.end() - 1
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth or j >= len(text):
            out += text[i:m.end()]; i = m.end(); continue
        args = split_call_args(text[m.end():j])
        if len(args) > 3 and args[1].strip() in WIND_SET_ONE_WORD:
            args = args[:3]
            out += text[i:m.start()] + "wind_set(%s)" % ", ".join(a.strip() for a in args)
            i = j + 1
        else:
            out += text[i:m.end()]; i = m.end()


# The 32-bit helpers Alcyon calls for arithmetic the 68000 cannot do in one
# instruction.  The unsigned multiply is the same operator: signed and unsigned
# multiplication differ only above bit 31, and the result here is 32 bits.  The
# unsigned divide and remainder do differ, so those cast first.  The _p entry
# points take the second operand by address and are otherwise identical.
LONG_OP = {"_lmul": "*", "_ldiv": "/", "_lrem": "%", "_ulmul": "*",
           "_uldiv": "/u", "_ulrem": "%u",
           "_lmul_p": "*p", "_ldiv_p": "/p", "_lrem_p": "%p",
           "_ulmul_p": "*up"}


def _atom(a):
    """Does this argument need brackets to keep its meaning in an expression?"""
    a = a.strip()
    if re.fullmatch(r"[\w\.\->\[\]]+", a):
        return True                              # a name, a number, a member, an index
    if re.fullmatch(r"\((?:[\w \*]+)\)\s*[\w\.\->\[\]]+", a):
        return True                              # a cast of one of those
    if a.startswith("(") and a.endswith(")"):
        depth = 0
        for i, ch in enumerate(a):
            depth += (ch == "(") - (ch == ")")
            if depth == 0 and i < len(a) - 1:
                return False
        return True                              # already bracketed as a whole
    return False


def long_operators(text):
    """The 32-bit helpers are the compiler's, not the program's.

    Alcyon calls _lmul, _ldiv and _lrem for long arithmetic the 68000 cannot do
    in one instruction; the source said `a * b`.  Writing the operators back
    makes gcc emit its own helper, which is the same thing said properly."""
    out, i = "", 0
    while True:
        m = re.compile(r"\b(%s)\(" % "|".join(sorted(LONG_OP, key=len, reverse=True))
                       ).search(text, i)
        if not m:
            return out + text[i:]
        depth, j = 0, m.end() - 1
        while j < len(text):
            if text[j] == "(":
                depth += 1
            elif text[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth or j >= len(text):
            out += text[i:m.end()]; i = m.end(); continue
        args = split_call_args(text[m.end():j])
        if len(args) != 2:
            out += text[i:m.end()]; i = m.end(); continue
        op = LONG_OP[m.group(1)]
        if op.endswith("p"):                      # the operand comes by address
            op = op[:-1]
            deref = re.match(r"^\s*(?:\([\w \*]+\))?\s*&(\w+)\s*$", args[1])
            args[1] = deref.group(1) if deref else "*(%s)" % args[1].strip()
        if op.endswith("u"):                      # unsigned: the operands must say so
            op = op[:-1]
            args = ["(ulong)(%s)" % x.strip() for x in args]
        a, b = (x if _atom(x) else "(%s)" % x for x in args)
        out += text[i:m.start()] + "%s %s %s" % (a, op, b)
        i = j + 1


# Constants worth having that the exported types do not carry.  Added only when
# the enum does not already define the value, so a later export that includes it
# does not produce a duplicate.
ENUM_EXTRA = {"BT_BUILDING": [("BUILDING_NONE", 0)]}


def add_enum_constants(text):
    for tag, extras in ENUM_EXTRA.items():
        m = re.search(r"(/\* %s \*/\nenum \{\n)(.*?)(\n\};)" % re.escape(tag), text, re.S)
        if not m:
            continue
        body = m.group(2)
        add = ["    %-24s = %d," % (n, v) for n, v in extras
               if not re.search(r"^\s*%s\s*=" % re.escape(n), body, re.M)
               and not re.search(r"=\s*%d,\s*$" % v, body, re.M)]
        if add:
            text = text[:m.start(2)] + "\n".join(add) + "\n" + m.group(2) + text[m.end(2):]
    return text


CAST_WIDTH = {"byte": 1, "char": 1, "short": 2, "ushort": 2,
              "long": 4, "uint": 4, "ulong": 4}
BYTE_GLOBALS = set()


def byte_globals():
    """Globals the header declares as a byte, so a cast to short says nothing."""
    if BYTE_GLOBALS:
        return BYTE_GLOBALS
    text = (INC / "bt.h").read_text() if (INC / "bt.h").exists() else ""
    for m in re.finditer(r"^extern (?:const )?(?:volatile )?byte (\w+)\s*(?:\[|;)", text, re.M):
        BYTE_GLOBALS.add(m.group(1))
    return BYTE_GLOBALS


def drop_redundant_casts(text):
    """Two casts the decompiler prints that the program does not need.

    `(short)(ushort)x` truncates to sixteen bits twice: the outer one decides the
    type and the inner one changes nothing, so the pair is one cast.  That is
    only true at equal width -- `(long)(short)x` sign-extends and `(short)(char)x`
    does too, and both stay.

    Then a cast on a value that already fits: g_party_slot_to_char is a byte
    array, so `(short)g_party_slot_to_char[i]` is the value it already had.  Only
    byte-typed globals qualify, because a byte is never negative and always fits.
    """
    def pair(m):
        outer, inner = m.group(1), m.group(2)
        if CAST_WIDTH.get(outer) == CAST_WIDTH.get(inner):
            return "(%s)" % outer
        return m.group(0)
    prev = None
    while prev != text:
        prev = text
        text = re.sub(r"\((\w+)\)\s*\((\w+)\)(?=\s*[\w(])", pair, text)

    names = byte_globals()
    if not names:
        return text
    # short and ushort only.  Dropping `(long)b` would change the arithmetic:
    # with -mshort a byte promotes to a 16-bit int, so `(long)b * 1000` is exact
    # where `b * 1000` overflows.
    rx = re.compile(r"\((short|ushort)\)(%s)\b" % "|".join(sorted(names,
                    key=len, reverse=True)))
    return rx.sub(lambda m: m.group(2), text)


CITY_ACTION_FNS = ("city_building_dispatch", "tavern", "guardian_statue")
# iron_gate takes the same square but answers "may the party pass?", like the
# other yes/no handlers.  city_building_dispatch returns its answer verbatim,
# which works only because TRUE is 1 is CITY_ENTER.
CITY_SQUARE_FNS = CITY_ACTION_FNS + ("iron_gate",)


CITY_INDEX = re.compile(r"\b(g_city_map2?)\[(?:\(long\))?(\w+) \+ (\w+) \* (?:0x1e|30)\]")

# The database types the through-view source rectangles VDI_RECT[9][4]: nine
# sets of four, one set per distance down the street.  Every use works the
# offset out as the set times four plus the corner, so say so.
THRU_INDEX = re.compile(
    r"\bg_city_thru_src\[(?:\(long\))?([\w()]+) \* 4 \+ ([\w()]+)\]")


def city_map_2d(text):
    """Index the two city planes by row and column.

    Every routine works the offset out as column plus row times thirty, which is
    the one shape this has to recognise -- doing it here rather than by matching
    whole statements keeps it working when the variables get renamed."""
    text = CITY_INDEX.sub(lambda m: "%s[%s][%s]" % (m.group(1), m.group(3), m.group(2)), text)
    return THRU_INDEX.sub(lambda m: "g_city_thru_src[%s][%s]" % (m.group(1), m.group(2)), text)


# the subscript itself contains a subscript -- g_party_slot_to_char[slot] -- so
# one level of nesting has to be allowed for
CAST_ROW_IDX = re.compile(r"\bg_text_elements\[((?:[^\[\]]|\[[^\]]*\])*?) \+ 8\]")
CAST_ROW_PTR = re.compile(r"\bg_text_elements \+ ([\w\[\]\(\)\. +-]*?) \+ 8\b")


def text_element_arrays(text):
    """Split g_text_elements into the three objects it really is.

    The 320 bytes hold eight elements, then seven cast rows -- one per character,
    which is why every use of them is written `+ 8` -- and then the single run
    print_char pushes one character through.  Ghidra names all three separately;
    saying `g_cast_rows[ch]` instead of `g_text_elements[ch + 8]` is the same
    address and a great deal clearer."""
    text = CAST_ROW_IDX.sub(lambda m: "g_cast_rows[%s]" % m.group(1), text)
    text = CAST_ROW_PTR.sub(lambda m: "g_cast_rows + %s" % m.group(1), text)
    text = re.sub(r"&g_text_elements\[8 \+ (\w+)\]", r"&g_cast_rows[\1]", text)
    text = re.sub(r"\bg_text_elements \+ 0xf\b", "&g_cursor_element", text)
    text = re.sub(r"\bg_text_elements\[0xf\]", "g_cursor_element", text)
    return text


def city_action_enum(text):
    """The four routines that answer what a city square does.

    iron_gate returns the same codes spelled TRUE and FALSE, and
    city_building_dispatch hands its answer straight back -- which only works
    because TRUE is 1 is CITY_ENTER.  Every other yes/no handler is converted
    explicitly with `if (BVar4 != FALSE) return 3;`."""
    hit = False
    for fn in CITY_ACTION_FNS:
        new, n = re.subn(r"^(?:short|BOOL16) (%s\()" % re.escape(fn),
                         r"BT_CITY_ACTION \1", text, flags=re.M)
        if n:
            text, hit = new, True
    square = any(re.search(r"^(?:short|BOOL16|BT_CITY_ACTION) %s\(" % re.escape(fn), text, re.M)
                 for fn in CITY_SQUARE_FNS)
    if square:                                   # both kinds are handed a square
        text = re.sub(r"\ba1\b", "row", text)
        text = re.sub(r"\ba2\b", "col", text)
    if not hit:
        return text
    if "BT_CITY_ACTION city_building_dispatch(" in text:
        for was, now in (("bVar1", "cell"),      # the map square: code << 3 | wall bits
                         ("uVar2", "roll"),      # the one-in-four encounter roll
                         ("sVar3", "action"),    # what a sub-handler answered
                         ("BVar4", "entered"),   # whether a yes/no handler let the party in
                         ("local_8", "panel")):
            text = re.sub(r"\b%s\b" % was, now, text)
        text = text.replace("  short action;", "  BT_CITY_ACTION action;")
        text = text.replace("if (action == 0xff)", "if (action == CITY_PARTY_LOST)")
        text = text.replace("  byte cell;",
                            "  byte cell;                      /* BT_BUILDING << 3 | wall bits */")
    for old, new in ((r"\breturn 0xff;", "return CITY_PARTY_LOST;"),
                     (r"\breturn 3;", "return CITY_DUNGEON;"),
                     (r"\breturn 1;", "return CITY_ENTER;"),
                     (r"\breturn 0;", "return CITY_STAY;"),
                     (r"\breturn TRUE;", "return CITY_ENTER;"),
                     (r"\breturn FALSE;", "return CITY_STAY;")):
        text = re.sub(old, new, text)
    return text


# Anything holding a square's row or column.  A map coordinate is a number of
# squares, and reads as one -- 0x1c is the Scarlet Bard's column only after you
# have converted it to 28 in your head.
COORD_VARS = ("g_city_row", "g_city_col", "g_party_row", "g_party_col",
              "g_maze_row", "g_maze_col", "mirror_row", "row", "col")
COORD_OPS = r"==|!=|<=|>=|<|>|="


# The GEM window calls: the first argument is a widget mask and stays in hex,
# the four after it are x, y, width and height on the screen.
COORD_ARGS = {"wind_create": 1, "wind_open": 1}

WIND_ATTRS = (("NAME", 0x0001), ("CLOSER", 0x0002), ("FULLER", 0x0004), ("MOVER", 0x0008),
              ("INFO", 0x0010), ("SIZER", 0x0020), ("UPARROW", 0x0040), ("DNARROW", 0x0080),
              ("VSLIDE", 0x0100), ("LFARROW", 0x0200), ("RTARROW", 0x0400), ("HSLIDE", 0x0800))


def wind_attributes(text):
    """wind_create's first argument is the furniture the frame gets, one bit each."""
    def one(m):
        v = int(m.group(1), 16)
        names = [n for n, b in WIND_ATTRS if v & b]
        if not names or sum(b for n, b in WIND_ATTRS if v & b) != v:
            return m.group(0)
        return "wind_create(%s," % " | ".join(names)
    return re.sub(r"\bwind_create\((0x[0-9a-fA-F]+),", one, text)


def decimal_call_args(text):
    for fn, skip in COORD_ARGS.items():
        def one(m, skip=skip, fn=fn):
            args = split_call_args(m.group(1))
            out = [a if i < skip or not re.fullmatch(r"\s*0x[0-9a-fA-F]+\s*", a)
                   else str(int(a, 16)) for i, a in enumerate(args)]
            return "%s(%s)" % (fn, ",".join(out))
        text = re.sub(r"\b%s\(([^();]*)\)" % re.escape(fn), one, text)
    return text


def decimal_coordinates(text):
    """Write row and column constants in decimal."""
    text = wind_attributes(decimal_call_args(text))
    names = "|".join(COORD_VARS)
    def left(m):
        return "%s %s %d" % (m.group(1), m.group(2), int(m.group(3), 16))
    def right(m):
        return "%d %s %s" % (int(m.group(1), 16), m.group(2), m.group(3))
    text = re.sub(r"\b(%s)\s*(%s)\s*(0x[0-9a-fA-F]+)\b" % (names, COORD_OPS), left, text)
    text = re.sub(r"\b(0x[0-9a-fA-F]+)\s*(%s)\s*(%s)\b" % (COORD_OPS, names), right, text)
    return text


def drop_trailing_return(text):
    """A `return;` as the last line of a void routine says nothing.

    Only the one at the end: a brace in the first column closes the function, so
    a two-space `return;` in front of it is the final statement.  Not removed
    when a label sits immediately above it -- C wants a statement after a label,
    and the decompiler's gotos land on plenty of them."""
    m = re.search(r"\n(\s*)(\S[^\n]*)\n  return;\n\}", text)
    if m and not re.match(r"^\w+:$|^LAB_\w+:$", m.group(2).strip()):
        text = re.sub(r"\n  return;\n\}", "\n}", text)
    return text


# Casts in choose_spell_class the decompiler writes that say nothing: the
# assignment or the comparison already does that conversion.  Each was checked
# against the compiled bytes on its own before going in.
SPELL_CLASS_CASTS = [('\\(long\\)\\(short\\)nCount', '(short)nCount'), ('\\(ushort\\)fSorcerer', 'fSorcerer'), ('\\(BT_INPUT\\)keys\\[', 'keys['), ('\\(ushort\\)g_spell_index', 'g_spell_index'), ('\\(char\\)g_characters', 'g_characters'), ('\\(short\\)key\\b', 'key'), ('key == 0x43', "key == 'C'"), ('key == 0x4d', "key == 'M'"), ('key == 0x57', "key == 'W'"), ("\\* '\\\\x16'", '* 22'), ('\\(BT_SPELL\\)prompt_cancel_only', 'prompt_cancel_only')]


# city.c: a name for each of the decompiler's scratch variables, taken from
# what the routine does with it.  Renames only -- none of these change the code.
CITY_LOCALS = [
    ("short city_main_loop(void)",
     [("pcVar1", "pcWhere"),
      # the original's scratch slot, three things in turn: the city.pat file
      # handle, then 0x19, then whatever city_building_dispatch answered
      ("sVar4", "scratch"), ("uVar2", "to_facing"),
      ("sStack_8", "to_col"), ("sStack_6", "to_row")]),
    ("short temple_healing(short",
     [("local_e", "cost"), ("local_a", "payer"),
      ("local_8", "ailment"),        # a tier read off the status flags
      ("local_6", "key")]),
    ("short buy_item(short",
     [("sVar2", "chosen"), ("uVar1", "price"),
      ("local_86", "nItems"), ("acStack_84", "items")]),
    ("BOOL16 roscoes_energy_emporium(void)",
     [("uVar1", "missing"),          # spell points short of the maximum
      ("sVar3", "slot"), ("sVar4", "payer")]),
    ("BT_CITY_ACTION guardian_statue(short",
     [("uVar1", "gate"), ("sVar3", "outcome")]),
    ("BT_CITY_ACTION tavern(short", [("uVar3", "menu_row")]),
    ("short sell_item(short", [("lVar1", "price")]),
    ("BOOL16 mad_god_temple(void)", [("lVar1", "match")]),
    ("void learn_next_spell_level(", [("puVar1", "pLevel")]),
    ("BOOL16 iron_gate(short", [("local_6", "at")]),
    ("short garths_shoppe(void)", [("sVar2", "width")]),
    # The database types pAttr as ushort *[10] and names it, so the pointers
    # into g_characters are the fields themselves rather than arithmetic on
    # the array's address.  Only the four the decompiler still leaves
    # unnamed need one here.
    ("void advance_level(ushort",
     [("a1", "party_slot"), ("bVar4", "fStrength"),
      ("count", "nCandidates"), ("uVar1", "roll"), ("iVar3", "pick")]),
    ("short review_board(void)",
     [("bVar1", "ch"), ("uVar2", "at"), ("sStack_12", "conBonus"),
      ("uStack_10", "nClasses")]),
    ("short identify_item(short party_slot)",
     [("sVar2", "item_slot"), ("lVar1", "price")]),
    ("short prompt_which_item(short party_slot)",
     [("lVar1", "price"), ("sVar3", "chosen"),
      ("local_6", "nItems")]),       # the loop stops at the first empty slot
]


# combat.c: the same, a name for each of the decompiler's scratch variables.
COMBAT_LOCALS = [
    ("void roll_combat_initiative(void)",
     [("bVar1", "hd"),          # the group's hit dice
      ("sVar2", "dxBonus"), ("lVar3", "roll"),
      ("uVar4", "st"),          # and once the monster's raw initiative
      ("bStack_d", "mInit"), ("local_c", "n"),
      ("local_a", "slot"),      # a party slot, and then a monster group
      ("local_8", "init"), ("local_6", "levelBonus")]),
    ("short spell_summon_special(void)",
     [("bVar2", "monster_id"),  # and once the NPC's base hit points
      ("bVar3", "hpRandom"), ("lVar4", "roll"),
      ("uVar5", "ch"), ("uVar6", "ch2"),   # the same character, loaded twice
      ("uVar7", "hp"), ("local_12", "at"),  # a loop index, and once the roll
      ("local_e", "pRow"),      # where the summoned name is written
      ("local_6", "which")]),   # which entry of g_summon_monster_id
    ("BOOL16 cast_spell(void)",
     [("uVar2", "item"),        # what find_item_of_class turned up, and once
                                # the hunter's critical chance
      ("sVar3", "roll"),        # a die roll, and once the caster's own AC
      ("uVar1", "rand"), ("pbVar4", "pEffect"), ("local_10", "toHit"),
      ("local_e", "targetAc"), ("local_c", "effect"),  # the damage dice code
      ("local_a", "stBonus"), ("local_8", "bonus"),
      ("local_6", "blow")]),
    ("void combat_choose_actions(void)",
     [("sVar3", "next"),        # the next option index, and four call results
      ("iVar1", "hit"), ("uVar5", "scope"),   # what the spell may be aimed at,
                                              # and once the erratic chance
      ("uVar2", "roll"), ("local_1a", "nOptions"), ("acStack_18", "keys"),
      ("local_10", "item"), ("local_e", "action"), ("local_c", "power"),
      ("local_a", "mask"),      # which options this character is offered
      ("local_8", "slot"), ("local_6", "key")]),
    ("void award_treasure_and_xp(void)",
     [("bVar1", "from_level"),   # a per-level table value: the gold mask, then
                                 # the item-type base
      ("bVar2", "type_mask"), ("uVar4", "chance"), ("sVar6", "nAlive"),
      ("iVar5", "item_slot"), ("ppcVar7", "pName"), ("local_1a", "target"),
      ("local_16", "xp"), ("local_10", "item"), ("local_e", "nItems"),
      ("local_c", "xp_total"), ("local_8", "gold_total"), ("num", "gold_each"),
      ("lVar3", "roll"), ("local_14", "slot"), ("local_12", "at")]),
    ('void reset_combat_state(void)',
     [('pbVar1', 'pHp')]),
    ('void monsters_advance(void)',
     [('local_a', 'group')]),
    ('short pick_random_party_target(void)',
     [('uVar1', 'target')]),
    ('byte pick_random_front_target(void)',
     [('uVar1', 'target')]),
    ('short party_can_act(void)',
     [('sVar1', 'fCanAct')]),
    ('uint check_hit_with_retry(void)',
     [('uVar1', 'hit')]),
    ('void check_bard_interrupted(void)',
     [('sVar1', 'saved')]),
    ('short find_last_active_member(void)',
     [('local_6', 'slot')]),
    ('void spell_heal_restore(void)',
     [('local_6', 'slot')]),
    ('short monster_breath_attack(void)',
     [('sVar1', 'result')]),
    ('void spell_boost_character(void)',
     [('pbVar1', 'pBonus')]),
    ('short spell_spectre_touch(void)',
     [('sVar1', 'roll')]),
    ('short spell_status_one_foe(void)',
     [('sVar1', 'result')]),
    ('short spell_damage_all_foes(void)',
     [('sVar1', 'result')]),
    ('short spell_damage_group(void)',
     [('sVar1', 'result')]),
    ('void refresh_all_cast_rows(void)',
     [('local_6', 'slot')]),
    ('short strlen(char *s)',
     [('sVar1', 'n')]),
    ('long restore_level_xp(short party_slot)',
     [('bVar2', 'level')]),
    ('short print_monster_groups(void)',
     [('bVar1', 'group')]),
    ('void maybe_break_item(ushort item_index)',
     [('uVar1', 'roll')]),
    ('void remove_item_at(short item_index)',
     [('local_6', 'at')]),
    ('void set_experience_from_acc(short party_slot)',
     [('local_8', 'slot')]),
    ('void add_monster_to_group(byte type,short group)',
     [('uVar1', 'hp')]),
    ('void list_hostile_party_members(void)',
     [('local_6', 'group')]),
]


# The rest of the modules, taken one at a time.
MORE_LOCALS = [
    ('short dungeon_loop(void)',
     [('BVar5', 'turned'), ('BVar6', 'cell')]),
    ('void load_levs(short a1)',
     [('BVar2', 'retry')]),
    ('ushort get_wall_type_flagged(short row,short col,BT_WALL_DIR shift)',
     [('BVar1', 'wall')]),
    ('short dungeon_move(short row,short col,BT_MAZE_CELL cell)',
     [('BVar3', 'key')]),
    ('short spidergod_statue_special(short a1)',
     [('BVar3', 'ok'), ('BVar5', 'key')]),
    ('BOOL16 prompt_yes_no(void)',
     [('BVar1', 'key')]),
    ('short city_main_loop(void)',
     [('BVar5', 'key')]),
    ('short garths_shoppe(void)',
     [('BVar1', 'key')]),
    ('short prompt_which_item(short party_slot)',
     [('BVar2', 'key')]),
    ('short sell_item(short party_slot)',
     [('BVar2', 'item_id')]),
    ('short buy_item(short party_slot)',
     [('BVar3', 'added')]),
    ('BT_CITY_ACTION guardian_statue(short row,short col)',
     [('BVar2', 'key')]),
    ('BOOL16 mad_god_temple(void)',
     [('BVar2', 'key')]),
    ('BOOL16 roscoes_energy_emporium(void)',
     [('BVar2', 'key')]),
    ('BOOL16 kylearans_tower_entry(void)',
     [('BVar1', 'key')]),
    ('BOOL16 harkyns_castle_entry(void)',
     [('BVar1', 'key')]),
    ('BOOL16 mangars_tower_entry(void)',
     [('BVar2', 'key')]),
    ('void combat_choose_actions(void)',
     [('BVar4', 'ok'), ('BVar6', 'value'), ('pBVar7', 'pField')]),
    ('short report_attack_damage(void)',
     [('ppcVar4', 'ppMsg')]),
    ('short spell_apport_arcane(void)',
     [('BVar2', 'key')]),
    ('short resolve_melee_attack(ushort a1)',
     [('BVar3', 'ok')]),
    ('long restore_level_xp(short party_slot)',
     [('BVar1', 'enough')]),
    ('BOOL16 check_xp_threshold(ushort packed,uint *exp)',
     [('BVar1', 'unused')]),
    ('void regen_spell_points_tick(void)',
     [('BVar1', 'st')]),
    ('BOOL16 doppleganger_joins_party(void)',
     [('BVar2', 'joined')]),
    ('void view_character(short party_slot)',
     [('BVar2', 'key')]),
    ('BOOL16 format_number(long value,char *buf,short width,short terminate)',
     [('BVar2', 'ok')]),
    ('void give_item_to(short item_index,ushort from_slot)',
     [('BVar1', 'key'), ('BVar2', 'added')]),
    ('short check_can_cast_spell(void)',
     [('BVar2', 'ok')]),
    ('BOOL16 prompt_spell_code(void)',
     [('BVar1', 'found')]),
    ('void reorder_marching_order(void)',
     [('BVar1', 'key')]),
    ('short bard_choose_tune(void)',
     [('BVar1', 'key')]),
    ('char * input_string(void)',
     [('BVar2', 'key')]),
    ('short use_item(void)',
     [('BVar2', 'key'), ('BVar3', 'ok')]),
    ('short prompt_cancel(void)',
     [('BVar1', 'key')]),
    ('void open_compressed_file(short fhandle)',
     [('BVar2', 'retry')]),
    ('void load_citytree(short a1)',
     [('BVar2', 'retry')]),
    ('short huffman_decompress(char *dest,long count)',
     [('BVar3', 'retry'), ('pHVar8', 'pNode')]),
    ('void build_huffman_tree(HUFF_NODE *node)',
     [('BVar2', 'bit')]),
    ('BOOL16 huffman_read_bit(void)',
     [('BVar3', 'retry')]),
    ('byte huffman_read_byte(void)',
     [('BVar1', 'bit'), ('unaff_D7b', 'acc')]),
    ('HUFF_NODE * huffman_alloc_node(void)',
     [('pHVar1', 'pNode')]),
    ('BOOL16 disk_error_retry(void)',
     [('BVar1', 'again')]),
    ('BT_INPUT wait_for_input(void)',
     [('BVar5', 'hot'), ('BVar7', 'event')]),
    ('void refresh_cast_list(void)',
     [('BVar1', 'st')]),
    ('short read_name_list(BT_DIRENT *entry)',
     [('BVar2', 'retry')]),
    ('short save_member_to_disk(char *name,BT_CHARACTER *ch)',
     [('pBVar1', 'pFound')]),
    ('void save_party_roster(BT_DIRENT *entry)',
     [('BVar2', 'retry')]),
    ('void load_member_from_disk(char *name,short party_slot)',
     [('BVar5', 'retry')]),
    ('void delete_member_from_disk(void)',
     [('BVar3', 'retry')]),
    ('void remove_member_to_disk(void)',
     [('BVar1', 'key')]),
    ('short create_character(void)',
     [('pBVar1', 'pFound')]),
    ('void write_char_record(ushort handle,short index,byte *buf)',
     [('BVar2', 'retry')]),
    ('void read_char_record(short handle,short index,byte *buf)',
     [('BVar6', 'retry')]),
    ('void game_main_loop(void)',
     [('BVar1', 'played')]),
    ('short chest_encounter(void)',
     [('BVar5', 'key'), ('BVar7', 'paid')]),
    ('void load_font(void)',
     [('BVar2', 'retry')]),
    ('void redraw_city_view(BT_WALK_STEP step)',
     [('BVar3', 'loaded')]),
    ('BOOL16 load_city_background(short cell)',
     [('BVar1', 'pic')]),
    ('BT_MOUSE_EVENT poll_mouse_buttons(void)',
     [('BVar2', 'event')]),
    ('void load_icons_and_cursor(void)',
     [('BVar4', 'retry')]),
    ('void sound_driver_tick(void)',
     [('pSVar2', 'pCh')]),
    ('void load_instruments(void)',
     [('BVar3', 'retry')]),
    ('void load_bpics(BT_BPIC2 pic)',
     [('lVar1', 'res'), ('BVar2', 'retry'), ('local_a', 'offset'), ('local_6', 'fhandle')]),
    ('void draw_city_scene(short handle)',
     [('pbVar1', 'pBits'), ('pSVar2', 'pRow'), ('puVar3', 'pDst')]),
    ('void draw_icon_row(void)',
     [('sVar1', 'n'), ('local_6', 'len')]),
    ('void step_icon_anim(void)',
     [('sVar1', 'due'), ('pbVar2', 'pDst'), ('pvVar3', 'pScreen'), ('psVar4', 'pFrame'), ('ppvVar5', 'pSlot'), ('psVar6', 'pStep')]),
    ('void draw_picture_by_name(char *name)',
     [('cVar1', 'ch'), ('local_c', 'pattern'), ('local_8', 'unused')]),
    ('short prompt_cancel_only(short count,void *printer,short a,short b,short a1)',
     [('lVar1', 'pos'), ('BVar2', 'key'), ('uVar4', 'scale'), ('local_6', 'n')]),
    ('void restore_mouse_form(void)',
     [('sVar1', 'tick')]),
    ('void update_mouse_shape(short x,short y,short exploring)',
     [('sVar1', 'tick'), ('BVar2', 'hot'), ('BVar3', 'shape'), ('bVar4', 'fPlain')]),
    ('short speed_slider_dialog(void)',
     [('local_16', 'key'), ('local_8', 'pattern')]),
    ('void draw_status_strip(void)',
     [('sVar1', 'n'), ('sVar2', 'row'), ('puVar3', 'pSrc'), ('puVar4', 'pDst')]),
    ('short adjust_scroll_speed(short ticks)',
     [('lVar1', 'got')]),
    ('short open_file_with_disk_prompt(char *filename,BT_DISK flags)',
     [('iVar2', 'i'), ('local_c', 'drive2'), ('local_6', 'at')]),
    ('void save_party_members(short a1)',
     [('acStack_18', 'name')]),
    ('short read_name_list(BT_DIRENT *entry)',
     [('lVar1', 'res'), ('local_1a', 'rec'), ('local_8', 'n'), ('local_6', 'handle')]),
    ('short save_member_to_disk(char *name,BT_CHARACTER *ch)',
     [('sVar2', 'slot'), ('local_8', 'handle')]),
    ('void add_dir_entry_to_party(BT_DIRENT *a1)',
     [('uVar1', 'found')]),
    ('void save_party_roster(BT_DIRENT *entry)',
     [('lVar1', 'res'), ('acStack_1a', 'name'), ('local_8', 'slot'), ('local_6', 'fhandle')]),
    ('void check_duplicate_name(BT_DIRENT *a1)',
     [('sVar1', 'res')]),
    ('void load_party_roster(BT_DIRENT *entry)',
     [('lVar1', 'res'), ('uVar2', 'found'), ('local_80', 'slot'), ('acStack_7c', 'names'), ('auStack_6c', 'types')]),
    ('void load_member_from_disk(char *name,short party_slot)',
     [('bVar1', 'done'), ('iVar2', 'next'), ('sVar4', 'fhandle'), ('lVar3', 'res'), ('local_22', 'at'), ('acStack_1e', 'rec'), ('local_c', 'pName'), ('local_8', 'pRow')]),
    ('short memcmp(char *a,char *b,long n)',
     [('iVar2', 'at')]),
    ('void delete_member_from_disk(void)',
     [('uVar1', 'found'), ('lVar2', 'res'), ('acStack_24', 'rec'), ('local_10', 'key'), ('local_e', 'fhandle'), ('local_a', 'at'), ('local_8', 'done'), ('local_6', 'chosen')]),
    ('void draw_view_quad2(short shape,short slot,short x_off)',
     [('iVar1', 'sl'), ('iVar2', 'shp'), ('sStack_14', 'pxy_0'), ('sStack_12', 'pxy_1'), ('sStack_10', 'pxy_2'), ('sStack_e', 'pxy_3'), ('sStack_c', 'pxy_4'), ('sStack_a', 'pxy_5'), ('sStack_8', 'pxy_6'), ('sStack_6', 'pxy_7')]),
    ('void draw_view_edge(short shape,short slot)',
     [('iVar1', 'sl'), ('iVar2', 'shp'), ('sStack_14', 'pxy_0'), ('sStack_12', 'pxy_1'), ('sStack_10', 'pxy_2'), ('sStack_e', 'pxy_3'), ('sStack_c', 'pxy_4'), ('sStack_a', 'pxy_5'), ('sStack_8', 'pxy_6'), ('sStack_6', 'pxy_7')]),
    ('void draw_view_quad(short shape,short slot,short x_off)',
     [('sStack_14', 'pxy')]),
    ('void sample_city_view(short side_dy,short fwd_dy,short side_dx,short fwd_dx)',
     [('local_a', 'dcol'), ('local_8', 'drow')]),
    ('void redraw_city_view(BT_WALK_STEP step)',
     [('bVar1', 'fPlain'), ('uVar2', 'shape'), ('local_6', 'tile')]),
    ('void clear_view_buffer(void)',
     [('sVar1', 'n'), ('puVar2', 'pOdd'), ('puVar3', 'pRow')]),
    ('void load_citypics(void)',
     [('sVar1', 'h'), ('sVar2', 'words')]),
    ('void play_chant_sample(void)',
     [('sVar1', 'tick'), ('local_c', 'cmd_pause'), ('local_a', 'cmd_resume')]),
    ('void update_cast_class_label(short party_slot)',
     [('pcVar1', 'pRow'), ('pcVar2', 'pName')]),
    ('BOOL16 disk_error_retry(void)',
     [('local_8', 'cmd_pause'), ('local_6', 'key')]),
    ('BT_INPUT wait_for_input(void)',
     [('cVar1', 'left'), ('iVar2', 'mark'), ('sVar4', 'res'), ('uVar3', 'secs'), ('uVar6', 'events'), ('bVar8', 'expired'), ('uVar10', 'divisor'), ('local_10', 'dragged'), ('local_e', 'row'), ('local_c', 'over')]),
    ('void party_needs_sp_restore(void)',
     [('sVar1', 'n'), ('sVar2', 'slot')]),
    ('void restore_saved_palette(void)',
     [('local_6', 'at')]),
    ('void mouse_visibility(BOOL16 show)',
     [('sVar1', 'n'), ('bVar2', 'first')]),
    ('void redraw_cast_area(void)',
     [('local_6', 'slot')]),
    ('void calc_initiative(short party_slot)',
     [('uVar1', 'item'), ('local_14', 'kind'), ('local_8', 'init')]),
    ('void move_party_member(ushort from,ushort to)',
     [('bVar1', 'who'), ('local_c', 'at')]),
    ('void fade_palette_to(short *pal,short delay)',
     [('uVar1', 'from'), ('uVar2', 'to'), ('sVar3', 'cur'), ('local_a', 'mix')]),
    ('void clear_requester(void)',
     [('local_8', 'pattern')]),
    ('void clear_text_run(short nchars)',
     [('sVar1', 'x'), ('local_8', 'pattern')]),
    ('void clear_requester_body(void)',
     [('local_8', 'pattern')]),
    ('void move_status_to_back(BT_STATUS mask)',
     [('bVar1', 'who'), ('uVar2', 'prev'), ('uVar3', 'next'), ('uVar4', 'slot')]),
    ('void format_item_name(ushort item,short width)',
     [('local_30', 'pName')]),
    ('short roll_dice(short count,short sides,short bonus)',
     [('uVar1', 'rand'), ('lVar2', 'roll'), ('sVar3', 'value'),
      ('local_19c', 'lowest'), ('asStack_194', 'rolls')]),
    ('void clear_screen(void)',
     [('sVar1', 'n'), ('puVar2', 'pDst')]),
    ('void view_character(short party_slot)',
     [('uVar1', 'amount'), ('uVar3', 'slot'), ('local_a', 'at')]),
    ('void unequip_item(short item_index,short party_slot)',
     [('sVar1', 'other')]),
    ('void equip_item(short item_index,short party_slot)',
     [('local_6', 'at')]),
    ('BOOL16 format_number(long value,char *buf,short width,short terminate)',
     [('lVar1', 'digit'), ('local_a', 'pad'), ('local_8', 'at')]),
    ('short number_width(long value)',
     [('local_6', 'n')]),
    ('BOOL16 add_item_to_inventory(short party_slot,BT_ITEM item)',
     [('bVar1', 'full')]),
    ('void compact_inventory(short party_slot)',
     [('sVar1', 'at')]),
    ('void format_char_name(short party_slot,char *out)',
     [('local_a', 'at'), ('local_8', 'pSrc')]),
    ('short do_class_action(byte party_slot)',
     [('cVar2', 'kind'), ('sVar1', 'unused')]),
    ('short prompt_spell_target(void)',
     [('sVar1', 'slot')]),
    ('short check_can_cast_spell(void)',
     [('sVar1', 'res')]),
    ('void print_spell_name_padded(short spell_idx,ulong magic_class)',
     [('local_1c', 'pName')]),
    ('BOOL16 lookup_spell_by_code(void)',
     [('bVar1', 'match'), ('pbVar2', 'pNext'), ('bVar3', 'b'), ('pbVar4', 'pEntry')]),
    ('long unpack_number(ushort packed)',
     [('lVar1', 'value')]),
    ('short bard_choose_tune(void)',
     [('sVar2', 'tune')]),
    ('char * input_string(void)',
     [('pcVar1', 'pText'), ('local_6', 'at')]),
    ('void clear_to_end_of_line(char *str,short len)',
     [('uVar1', 'row'), ('local_8', 'pattern')]),
    ('short use_item(void)',
     [('uVar1', 'item'), ('local_6', 'at')]),
    ('short prompt_cancel(void)',
     [('sVar2', 'slot')]),
    ('short msg_not_a_spellcaster(short a1,short a2)',
     [('uVar1', 'level'), ('puVar2', 'pLevel')]),
    ('short bard_play_tune_combat(void)',
     [('sVar1', 'item')]),
    # The database types the return and names the accumulator, so there is
    # no truncating short to give a name to any more.
    ('long input_number(void)',
     [('bVar1', 'ch'), ('lVar2', 'scaled'), ('sVar3', 'len'), ('local_a', 'at')]),
    ('void add_experience(short party_slot,long amount)',
     [('puVar1', 'pField'), ('local_14', 'slot')]),
    ('void add_gold(short party_slot,long amount)',
     [('puVar1', 'pField'), ('local_14', 'slot')]),
    ('void play_you_sample(void)',
     [('sVar1', 'tick'), ('local_c', 'cmd_pause'), ('local_a', 'cmd_resume')]),
    ('short combat_round(void)',
     [('pcMsg2', 'pcVerb'), ('sVar3', 'res'), ('lVar1', 'rand'), ('uVar4', 'item'), ('BVar5', 'ok'), ('iVar2', 'hit'), ('BVar6', 'key'), ('uVar7', 'verb_hi'), ('local_c', 'group'), ('local_a', 'monster')]),
    ('short apply_status_effect(ushort target)',
     [('bVar1', 'left'), ('uVar2', 'which'), ('local_6', 'at')]),
    ('short roll_spell_damage(void)',
     [('bVar1', 'who'), ('uVar3', 'roll')]),
    ('ushort pick_random_target(ushort mask)',
     [('lVar1', 'rand'), ('local_8', 'pick'), ('local_6', 'tries')]),
    ('BOOL16 bard_play_tune_travel(void)',
     [('bVar1', 'tune'), ('sVar2', 'item'), ('uVar3', 'instrument'), ('local_8', 'group')]),
    ('short calc_hit_rating(short party_slot)',
     [('lVar1', 'rand'), ('sVar2', 'item'), ('pbVar3', 'pDice'), ('local_8', 'rating'), ('local_6', 'bonus')]),
    ('void roll_attributes_for_race(BT_RACE race)',
     [('cVar1', 'next'), ('sVar2', 'at'), ('pcVar3', 'pName'), ('pcVar4', 'pRow'), ('pcVar5', 'pDst'), ('pbVar6', 'pSpell'), ('bVar7', 'done'), ('local_6', 'n')]),
    ('short check_special_slot(void)',
     [('sVar1', 'alive'), ('local_12', 'pSrc'), ('local_e', 'pDst'), ('local_a', 'n'), ('local_8', 'dst_group'), ('local_6', 'src_group')]),
    ('void party_dissention(void)',
     [('uVar1', 'rand'), ('local_6', 'group')]),
    ('void memswap(byte *a,byte *b,short n)',
     [('bVar1', 't'), ('sVar2', 'at')]),
    ('BOOL16 prompt_member_number(short a1)',
     [('bVar1', 'fMember'), ('bVar2', 'fSummon'), ('sVar3', 'last'), ('bVar4', 'top'), ('local_c', 'n'), ('local_a', 'allow'), ('local_8', 'group'), ('local_6', 'key')]),
    ('short find_instrument(short party_slot)',
     [('uVar1', 'item'), ('sVar2', 'at')]),
    ('ushort find_item_of_class(ushort a,ushort b)',
     [('uVar1', 'item'), ('sVar2', 'at'), ('local_10', 'slot')]),
    ('short msg_spell_fizzles(void)',
     [('sVar1', 'res'), ('local_6', 'ok')]),
    ('BOOL16 deduct_spell_points(void)',
     [('sVar1', 'item'), ('bVar2', 'enough'), ('local_6', 'cost')]),
    ('short resolve_hit_check(void)',
     [('sVar3', 'init'), ('iVar2', 'result'), ('local_6', 'rating')]),
    ('short roll_monster_initiative(ushort monster)',
     [('lVar1', 'rand'), ('local_6', 'type')]),
    ('short find_equipped_item_of_power(short party_slot,ushort power)',
     [('uVar1', 'item'), ('local_6', 'at')]),
    ('void apply_poison_damage(void)',
     [('bVar1', 'fAny'), ('local_8', 'slot')]),
    ('short party_disbelieves(void)',
     [('uVar2', 'chance'), ('local_8', 'group')]),
    ('short spell_spellbind(void)',
     [('bVar1', 'hp'), ('uVar2', 'group'), ('iVar3', 'hit'), ('uVar4', 'who'), ('local_8', 'at')]),
    ('short spell_fear_curse(void)',
     [('uVar1', 'hit'), ('sVar2', 'res')]),
    ('void start_levitation(void)',
     [('bVar1', 'turns'), ('lVar2', 'rand')]),
    ('void start_compass(void)',
     [('bVar1', 'turns'), ('lVar2', 'rand')]),
    ('short dispatch_spell(void)',
     [('sVar1', 'res'), ('local_6', 'at')]),
    ('void start_light(void)',
     [('bVar1', 'turns'), ('lVar2', 'rand')]),
    ('short spell_damage_undead_demon(void)',
     [('sVar1', 'res'), ('BVar2', 'kind'), ('local_a', 'at'), ('local_6', 'n')]),
    ('short spell_damage_one_foe(void)',
     [('uVar1', 'level'), ('sVar2', 'res'), ('local_8', 'n')]),
    ('short report_attack_damage(void)',
     [('bVar1', 'fSeen'), ('iVar2', 'hit'), ('sVar3', 'res'), ('uVar5', 'type'), ('local_8', 'pic')]),
    ('void start_detection(void)',
     [('bVar1', 'turns'), ('lVar2', 'rand')]),
    ('void start_party_armor(void)',
     [('bVar1', 'turns'), ('lVar2', 'rand')]),
    ('short spell_blind_group(void)',
     [('uVar1', 'hit'), ('sVar2', 'res')]),
    ('short spell_freeze_foes(void)',
     [('uVar1', 'hit'), ('sVar2', 'res')]),
    ('short spell_disbelieve(void)',
     [('sVar1', 'res'), ('local_10', 'n'), ('local_e', 'slot'), ('local_c', 'pSrc'), ('local_8', 'pDst')]),
    ('short spell_apport_arcane(void)',
     [('bVar1', 'done'), ('sVar3', 'step'), ('local_e', 'n'), ('local_c', 'at'), ('local_a', 'pos')]),
    ('short resolve_melee_attack(ushort a1)',
     [('bVar5', 'type'), ('uVar2', 'rand'), ('sVar4', 'res'), ('local_c', 'pick'), ('local_8', 'tries')]),
    ('long find_item_slot(short party_slot,BT_ITEM item)',
     [('uVar1', 'hi'), ('iVar2', 'found'), ('local_6', 'at')]),
    ('void regen_spell_points_tick(void)',
     [('uVar2', 'rate'), ('sVar3', 'regen'), ('uVar4', 'item'), ('local_8', 'n'), ('local_6', 'slot')]),
    ('BOOL16 doppleganger_joins_party(void)',
     [('sVar3', 'slot'), ('uVar1', 'rand')]),
    ('BOOL16 resolve_monster_attack(void)',
     [('bVar1', 'hd'), ('bVar2', 'miss'), ('lVar3', 'rand1'), ('lVar4', 'rand2'), ('sVar5', 'roll'), ('local_6', 'ac')]),
    ('void bard_song_effect(void)',
     [('bVar1', 'base'), ('bVar2', 'mask'), ('lVar3', 'rand'), ('uVar4', 'group'), ('uVar5', 'hp')]),
    ('ushort roll_monster_hp(ushort type)',
     [('bVar1', 'stats'), ('bVar2', 'mask'), ('lVar3', 'rand'), ('local_a', 'hp')]),
    ("""void draw_dungeon_view(short dx,short dy,BT_WALL_DIR shift_left,BT_WALL_DIR shift_ahead,
                      BT_WALL_DIR shift_right)""",
     [('sVar1', 'row'), ('sVar2', 'col'), ('uVar3', 'ahead'), ('BVar4', 'cell'),
      ('BVar5', 'wall'), ('local_a', 'col0'), ('local_8', 'row0'),
      ('local_6', 'depth')]),
    ('short dungeon_loop(void)',
     [('bVar1', 'b'), ('bVar2', 'mask'), ('uVar3', 'at'), ('lVar4', 'rand'), ('uVar7', 'who_hp'), ('uVar8', 'who_max'), ('uVar9', 'hp'), ('sVar10', 'result'), ('local_2c', 'saved_col'), ('local_2a', 'saved_row'), ('abStack_28', 'pic_name'), ('local_a', 'src_at'), ('local_8', 'n'), ('local_6', 'key')]),
    ('void detect_nearby_features(short a1,short a2)',
     [('bVar1', 'fStairs'), ('bVar2', 'fTrap'), ('bVar3', 'fSpecial'), ('BVar4', 'cell'), ('local_a', 'n'), ('local_8', 'dcol'), ('local_6', 'drow')]),
    ('void load_levs(short a1)',
     [('lVar1', 'res'), ('local_c', 'offset'), ('local_8', 'handle'), ('local_6', 'index')]),
    ('BT_WALL_TYPE get_wall_type(short row,short col,BT_WALL_DIR shift)',
     [('local_6', 'wall')]),
    ('void set_maze_cell(short row,short col,byte value)',
     [('pbVar1', 'pCell')]),
    ('void prepare_dungeon_view(void)',
     [('uVar1', 'cell'), ('local_6', 'far')]),
    ('void clear_view_on_screen(void)',
     [('sVar1', 'tick'), ('puVar2', 'pRow')]),
    ('void reset_dungeon_view(void)',
     [('bVar1', 'last'), ('pbVar4', 'pRow'), ('pbVar2', 'pEven'), ('local_8', 'pOdd'), ('pbVar6', 'pSrc'), ('pbVar3', 'pTmp'), ('pbVar5', 'pSrc7'), ('puVar7', 'pClip')]),
    ('short dungeon_move(short row,short col,BT_MAZE_CELL cell)',
     [('sVar2', 'res'), ('uVar1', 'rand'), ('local_a', 'action')]),
    ('void print_obfuscated_message(char *msg)',
     [('bVar1', 'ch'), ('pbVar2', 'pDst'), ('abStack_cc', 'buf')]),
    ('short damage_party_by_level(void)',
     [('sVar1', 'result')]),
    ('short disarm_traps_ahead(void)',
     [('pbVar1', 'pCell'), ('local_e', 'col'), ('local_c', 'row'), ('local_a', 'n'), ('local_8', 'dcol'), ('local_6', 'drow')]),
    ('void load_dungeon_pics(void)',
     [('sVar1', 'wall_words'), ('sVar2', 'feature_words'), ('iVar3', 'offset')]),
    ('short spidergod_statue_special(short a1)',
     [('bVar7', 'wall'), ('lVar1', 'cmp'), ('iVar2', 'slot'), ('uVar4', 'row'), ('sVar6', 'result'), ('local_8', 'who'), ('local_6', 'n')]),
    ('short eye_statue_teleport(void)',
     [('sVar1', 'result')]),
    ('short robed_men_encounter(void)',
     [('sVar1', 'result')]),
    ('BOOL16 party_has_item(BT_ITEM item_id)',
     [('local_6', 'at')]),
    ('short trap_triggered(void)',
     [('lVar1', 'rand'), ('iVar2', 'hit'), ('sVar3', 'result'), ('local_8', 'n'), ('local_6', 'damage')]),
    ('void clear_current_cell_bits(byte mask)',
     [('pbVar1', 'pCell')]),
    ('BOOL16 adventurers_guild_menu(void)',
     [('BVar1', 'retry'), ('auStack_28', 'unused'), ('local_20', 'key'), ('pBStack_1e', 'pFound'), ('sStack_12', 'done'), ('sStack_10', 'found'), ('BStack_e', 'answer'), ('local_c', 'n')]),
    ('void delete_dir_entry(short index)',
     [('local_8', 'at')]),
    ('short choose_dir_entry(char *out)',
     [('sVar1', 'chosen')]),
    ('void guild_add_members(void)',
     [('sVar1', 'ok'), ('BStack_18', 'entry')]),
    ('short create_character(void)',
     [('sVar3', 'roll'), ('lVar2', 'rand'), ('uStack_8e', 'picked'), ('local_6e', 'nPicked'), ('local_6c', 'race_at'), ('local_6a', 'key'), ('local_68', 'ch')]),
    ('short roll_attribute(short race,short attrib)',
     [('bVar1', 'min'), ('local_6', 'value')]),
    ('BT_DIRENT * find_dir_entry_by_name(char *name)',
     [('lVar1', 'cmp')]),
    ('short find_party_member_by_name(char *name)',
     [('uVar1', 'cmp'), ('local_1a', 'slot'), ('acStack_18', 'name_buf')]),
    ('void write_char_record(ushort handle,short index,byte *buf)',
     [('lVar1', 'res'), ('local_14', 'sum'), ('local_e', 'pDst'), ('local_a', 'pSrc'), ('local_6', 'at')]),
    ('void read_char_record(short handle,short index,byte *buf)',
     [('bVar1', 'b0'), ('bVar2', 'b1'), ('bVar3', 'b2'), ('bVar4', 'b3'), ('lVar5', 'res'), ('local_18', 'sum'), ('local_14', 'want'), ('local_e', 'pSrc'), ('local_a', 'pDst'), ('local_6', 'at')]),
    ('void game_main_loop(void)',
     [('sVar2', 'action')]),
    ('short chest_encounter(void)',
     [('bVar1', 'level'), ('lVar2', 'rand'), ('uVar6', 'slot'), ('uVar3', 'roll'), ('iVar4', 'hit'), ('local_8', 'n'), ('local_6', 'damage')]),
    ('void open_compressed_file(short fhandle)',
     [('lVar1', 'res')]),
    ('void load_citytree(short a1)',
     [('lVar1', 'res')]),
    ('short huffman_decompress(char *dest,long count)',
     [('pbVar1', 'pEnd'), ('lVar2', 'res'), ('bVar4', 'bits'), ('bVar5', 'mask'), ('iVar6', 'done'), ('pbVar7', 'pAt')]),
    ('BOOL16 huffman_read_bit(void)',
     [('bVar1', 'bit'), ('lVar2', 'res')]),
    ('byte huffman_read_byte(void)',
     [('cVar2', 'n')]),
    ('HUFF_NODE * huffman_alloc_node(void)',
     [('uVar2', 'off')]),
    ('void draw_panel(BT_PANEL panel,short frame)',
     [('puVar1', 'pDst'), ('puVar2', 'pSrc'), ('puVar3', 'pTail')]),
    ('void redraw_panel(BT_PANEL panel)',
     [('local_8', 'pattern')]),
    ('short next_animation_frame(void)',
     [('local_6', 'frame')]),
    ('BT_MOUSE_EVENT poll_mouse_buttons(void)',
     [('uVar1', 'pressed'), ('uVar3', 'wanted'), ('local_a', 'buttons'), ('sStack_6', 'mx'), ('sStack_8', 'my')]),
    ('short mouse_in_area(void)',
     [('sVar1', 'result'), ('sStack_a', 'buttons')]),
    ('long read_system_timer(void)',
     [('lVar1', 'now')]),
    ('void delay_ticks(short n)',
     [('lVar1', 'start'), ('lVar2', 'now')]),
    ('void load_icons_and_cursor(void)',
     [('sVar1', 'drives'), ('lVar2', 'fh'), ('lVar3', 'res')]),
    ('long get_item_price(BT_ITEM item_id)',
     [('lVar1', 'price')]),
    ('void load_font(void)',
     [('lVar1', 'res'), ('pbVar3', 'pFont')]),
    ('void blit_glyph(short x,short y,byte *text,long spacing)',
     [('puVar1', 'pOff'), ('uVar2', 'srcx'), ('uVar3', 'glyph')]),
    ('void sound_driver_tick(void)',
     [('pbVar1', 'pNote'), ('bVar3', 'done'), ('sVar4', 'phase'), ('uVar5', 'octave'), ('bVar6', 'cmd'), ('uVar7', 'op')]),
    ('void load_instruments(void)',
     [('lVar1', 'fh'), ('lVar2', 'res')]),
    ('void wait_for_sound_driver(void)',
     [('sVar1', 'tick')]),
]


def code_only(text):
    """The text with comments and string literals blanked out.

    Asking "is this name already used" has to ignore prose: temple_healing
    prints "It will cost " and sell_item's comment talks about the price.
    """
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    text = re.sub(r"//[^\n]*", " ", text)
    return re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', text)


def fixups(text):
    text = text_element_arrays(slot_params(city_map_2d(city_action_enum(text))))
    if "in_stack_ffffffe6" in text:               # named above; rename the uses too
        text = text.replace("in_stack_ffffffe6", "col").replace("in_stack_ffffffe8", "row")
    if "void read_char_record(" in text:          # not load_party_roster, which
        text = text.replace("(short)handle_00,(short)mode", "handle,0")   # has the
        text = text.replace("  short handle_00;\n  short mode;\n", "")    # same locals
    text = dirent_locals(bool_flags(retyped_globals(
        long_return_halves(catch_return_value(tail_returns(text))))))
    for was, now in RENAME_ALL.items():
        text = re.sub(r"\b%s\b" % re.escape(was), now, text)
    for old, new in FIXUPS:
        if old in text:
            FIXUPS_SEEN.add(old)
            text = text.replace(old, new, 1)
    if "short read_name_list(BT_DIRENT *entry)" in text:
        text = re.sub(r"\ba1\b", "entry", text)   # the parameter was renamed
    text = re.sub(r"(open_file_with_disk_prompt\([^;]*?,\s*)([012])\)",
                  lambda m: m.group(1) + DISK_NAMES[int(m.group(2))] + ")", text)
    text = drop_narrowing_temps(switch_enums(split_drive_and_path(text)))
    names = trap_names()

    def one(m):
        return "%s(%s" % (m.group(1), names.get((m.group(1), int(m.group(2), 0)), m.group(2)))
    text = re.sub(r"\b(gemdos|bios|xbios)\((0x[0-9a-f]+|\d+)\b", one, text)
    if "short review_board(void)" in text:
        for was, now in (("sStack_8", "slot"),          # the party member being reviewed
                         ("local_6", "key"),            # the key or menu line chosen
                         ("uStack_a", "classMask"),     # which classes are on offer, 1|2|4|8
                         ("abStack_1a", "classKeys"),   # their letters: C, M, S, W
                         ("local_e", "menu_row"),       # the text row the menu starts on
                         ("uStack_16", "xp"),
                         ("uStack_c", "cost"),
                         ("puVar6", "pLevel"),
                         ("sVar4", "spellcaster"),
                         ("lVar3", "roll"),
                         ("ppcSlot_1c", "pcMsg")):
            text = re.sub(r"\b%s\b" % was, now, text)
        text = text.replace("  char * pcMsg;\n", "  char *pcMsg;\n")
        # the four class letters, which this routine both writes and tests
        for num, ch in (("0x43", "'C'"), ("0x4d", "'M'"),
                        ("0x53", "'S'"), ("0x57", "'W'")):
            text = re.sub(r"(classKeys\[[^\]]*\] = )%s;" % num, r"\1%s;" % ch, text)
            text = re.sub(r"\(key == %s\)" % num, "(key == %s)" % ch, text)
        # BT_INPUT happens to name 0x53, but here it is the Sorcerer's letter
        text = text.replace("(key == INPUT_S)", "(key == 'S')")
        text = text.replace("  byte bVar1;",
                            "  /* uStack_10, sStack_12, uVar2 and bVar1 are the original's scratch\n"
                            "     slots, each reused for more than one thing along the way: the\n"
                            "     magic class and then the number of classes offered, an attribute\n"
                            "     bonus, an index into classKeys, and a roll mask. */\n"
                            "  byte bVar1;")
    if "BT_CITY_ACTION tavern(short row,short col)" in text:
        for was, now in (("BVar2", "key"),          # the key or menu line chosen
                         ("sVar5", "slot"),         # who is drinking
                         ("uVar1", "amount"),       # gold offered as a tip
                         ("local_a", "nDrinks"),    # six at the Scarlet Bard, five elsewhere
                         ("local_c", "drink"),      # which one, as an index
                         ("first", "first_row"),    # the menu's first and last text rows
                         ("uVar4", "last_row")):
            text = re.sub(r"\b%s\b" % was, now, text)
        text = text.replace("  ushort uVar3;",
                            "  /* uVar3 is the original's scratch slot: the menu's text row while\n"
                            "     the drink is chosen, and then the party member who is buying. */\n"
                            "  ushort uVar3;")
    if "BOOL16 mangars_tower_entry(void)" in text:
        text = re.sub(r"\bsVar1\b", "entered", text)
        text = text.replace("entered = 1;", "entered = TRUE;")
        text = text.replace("entered = 0;", "entered = FALSE;")
    if "BOOL16 roscoes_energy_emporium(void)" in text:
        text = re.sub(r"^(\s*)return 0;$", r"\1return FALSE;", text, flags=re.M)
    if "void print_string(char *s)" in text:
        text = text.replace("local_8", "out").replace("cVar1", "c")
        text = text.replace("void print_string(char *s)",
            "/* Expand a string into g_print_buf and hand it to the wrapper.\n\n"
            "   The only work here is the plural mark.  `^one^many^` picks the first\n"
            "   part when g_fPlural is clear and the second when it is set, so\n"
            "   \" point^^s^ of damage\" prints as one point or as two points, and the\n"
            "   caller sets g_fPlural just before.  Either part may be empty, which is\n"
            "   what the doubled mark in that example is. */\n\n"
            "void print_string(char *s)")

    if "void wrap_text(char *str)" in text:
        text = text.replace("local_a", "x").replace("mx", "limit")
        for num, ch in (("0x20", "' '"), ("0x2e", "'.'"), ("0x2c", "','"),
                        ("0x21", "'!'"), ("0x3f", "'?'"), ("0x3c", "'<'")):
            text = text.replace("g_wrap_line[i] == %s" % num, "g_wrap_line[i] == %s" % ch)
        text = text.replace("(char *)g_wrap_line", "g_wrap_line")
        text = text.replace("(char *)(g_wrap_line + i)", "g_wrap_line + i")
        text = text.replace("void wrap_text(char *str)",
            "/* Break a line at the window edge and draw it.\n\n"
            "   Characters are copied into g_wrap_line while x accumulates their widths\n"
            "   the same way advance_text_x does, and limit is the column the line may\n"
            "   reach -- twenty, less whatever the proportional width has already eaten.\n"
            "   On reaching it the line is backed up to the last space, drawn, and a new\n"
            "   line started.\n\n"
            "   The tail decides whether the remainder needs a break of its own: it does\n"
            "   not if it fits, if it is empty, if the string opened with '~', or if it\n"
            "   ends on a space or on . , ! ? < -- punctuation that should not be left\n"
            "   hanging at the start of the next line. */\n\n"
            "void wrap_text(char *str)")

    if "short scroll_delay(short units)" in text:
        text = text.replace("short scroll_delay(short units)",
            "/* Wait for a number of units, eight ticks each.\n\n"
            "   The other way into adjust_scroll_speed: restore_scroll_speed goes through\n"
            "   the speed table, this takes the count directly.  Both answer with what\n"
            "   that returns, so a caller can tell a key cut the wait short. */\n\n"
            "short scroll_delay(short units)")

    if "short adjust_scroll_speed(short a1)" in text:
        text = text.replace('short adjust_scroll_speed(short a1)\n\n{\n  char *pcMsg;\n  long lVar1;\n  short sVar2;\n  uint local_8;\n  \n  local_8 = 0;', "/* Wait, while letting the player retune the scrolling or skip the wait.\n\n   The pause is ticks + 1 passes of delay_ticks(3), and the keyboard is polled\n   between them: '>' or '.' speeds the text up, '<' or ',' slows it down, each\n   clamped to 0..9 and announced.  Any other key ends the wait early.\n\n   The answer says which happened -- the number of passes made, or zero if a key\n   cut it short.  That is the value restore_scroll_speed and scroll_delay pass\n   back to their own callers. */\n\nshort adjust_scroll_speed(short ticks)\n\n{\n  long lVar1;\n  short c;\n  long i;\n  \n  i = 0;")
        for was, now in (("local_8", "i"), ("sVar2", "c")):   # names first, so the
            text = text.replace(was, now)                      # rewrites below match
        text = re.sub(r"\ba1\b", "ticks", text)
        text = re.sub(r"\bL'(.)'", r"'\1'", text)          # wide-char literals
        text = text.replace(
            "      if ((c == '>') || (c == '.')) {\n"
            "        if (g_scroll_speed == 0) {\n          g_scroll_speed = 0;\n        }\n"
            "        else {\n          pcMsg = \"\\n<Faster...>\\n\";\n"
            "          g_scroll_speed = g_scroll_speed - 1;\n"
            "LAB_0001f3e6:\n          print_string(pcMsg);\n        }\n      }",
            "      if ((c == '>') || (c == '.')) {\n"
            "        if (g_scroll_speed != 0) {\n"
            "          g_scroll_speed = g_scroll_speed - 1;\n"
            "          print_string(\"\\n<Faster...>\\n\");\n        }\n      }")
        text = text.replace(
            "        if (g_scroll_speed < 9) {\n          pcMsg = \"\\n<Slower...>\\n\";\n"
            "          g_scroll_speed = g_scroll_speed + 1;\n          goto LAB_0001f3e6;\n"
            "        }\n        g_scroll_speed = 9;",
            "        if (g_scroll_speed < 9) {\n"
            "          g_scroll_speed = g_scroll_speed + 1;\n"
            "          print_string(\"\\n<Slower...>\\n\");\n        }")


    if "void set_scroll_delay(void)" in text:
        text = text.replace("void set_scroll_delay(void)",
            "/* Work out how coarsely the text window should scroll, and scroll it.\n\n"
            "   The name is half the story: it picks g_scroll_delay and then does the\n"
            "   scroll, with the mouse hidden across it.\n\n"
            "   g_scroll_speed, 0 to 9, becomes a delay of 3, 2, 1 or 0, which\n"
            "   smooth_scroll_text uses to index g_scroll_step for 8, 4, 2 or 1 scan\n"
            "   lines a pass.  So the low settings move the window in one jump and the\n"
            "   high ones creep it up a line at a time, waiting on the frame tick\n"
            "   between each -- the larger the setting, the smoother and the slower. */\n\n"
            "void set_scroll_delay(void)")

    if "void newline(void)" in text:
        text = text.replace(
            "void newline(void)\n\n{\n  byte bVar1;\n  bool bVar2;\n  \n"
            "  g_text_col = 0;\n  bVar1 = g_text_row + 1;\n  bVar2 = 10 < g_text_row;\n"
            "  g_text_row = bVar1;\n  if (bVar2) {\n    set_scroll_delay();\n"
            "    g_text_row = 11;\n  }\n  g_text_x = 0;",
            "/* Start a new line, scrolling the window when it is already full.\n\n"
            "   The row runs 0 to 11.  At 11 there is nowhere further down, so the text\n"
            "   is scrolled up a line and the row stays put.\n\n"
            "   The original reads the row, increments it, and then writes 11 back if it\n"
            "   had already reached 11.  Nothing can see the value in between -- neither\n"
            "   set_scroll_delay nor smooth_scroll_text reads the row -- so it is written\n"
            "   here as the post-increment it is. */\n\n"
            "void newline(void)\n\n{\n"
            "  g_text_col = 0;\n"
            "  if (10 < g_text_row++) {\n    set_scroll_delay();\n    g_text_row = 11;\n  }\n"
            "  g_text_x = 0;")

    if "void advance_text_x(short ch)" in text:
        text = text.replace(
            "void advance_text_x(short ch)\n\n{\n"
            "  g_text_x = (g_font_offsets[(short)(ch + -0x1f)] - g_font_offsets[(short)(ch + -0x20)])"
            " + -5 +\n             g_text_x;",
            "/* Step the pen past one glyph.\n\n"
            "   g_font_offsets gives each glyph's x in the font strip, starting at space,\n"
            "   so the gap between one entry and the next is that glyph's width.  Five\n"
            "   comes off because print_char's column already contributes six pixels a\n"
            "   character, which leaves one pixel between them. */\n\n"
            "void advance_text_x(short ch)\n\n{\n  short i;\n  \n"
            "  i = ch - ' ';\n"
            "  g_text_x = (g_font_offsets[i + 1] - g_font_offsets[i]) - 5 + g_text_x;")

    # a semicolon the decompiler's line wrapping pushed onto its own line
    text = re.sub(r"\)\n\s*;", ");", text)

    if "void print_char(short c)" in text:
        text = re.sub(r"\buVar1\b", "col", text)
        text = text.replace("void print_char(short c)",
            "/* Draw one character at the cursor and step past it.\n\n"
            "   The x it draws at is g_text_x + col * 6, and both halves matter: the\n"
            "   column contributes a flat six pixels a character, while advance_text_x\n"
            "   adds the glyph's own width less five to g_text_x, so the running total\n"
            "   comes to width + 1.  That is how a proportional font is placed by a\n"
            "   routine that still counts columns.\n\n"
            "   The character goes through g_cursor_element, the one run kept for this,\n"
            "   with a NUL written after it. */\n\n"
            "void print_char(short c)")

    if "void draw_text_at_cursor(char *s)" in text:
        text = re.sub(r"\bpcVar1\b", "saved", text)
        text = text.replace("void draw_text_at_cursor(char *s)",
            "/* Draw a whole string at the cursor, then walk the column past it.\n\n"
            "   It borrows g_cursor_element rather than building a run of its own:\n"
            "   pText is pointed at the caller's string for the one call and put back\n"
            "   afterwards, so print_char still finds its own one-character buffer\n"
            "   there.  A leading newline is taken first, and the column and g_text_x\n"
            "   are advanced afterwards, character by character. */\n\n"
            "void draw_text_at_cursor(char *s)")

    if "void get_cast_row_elements(short slot1)" in text:
        # the same shape as set_cast_row_color next door: read the character out
        # once, then point at its row
        for was, now in (
            ("  TEXT_ELEMENT *list;", "  short ch;\n  TEXT_ELEMENT *row;"),
            ("    if ((g_characters[(short)(ushort)g_party_slot_to_char[(short)(slot1 + -1)]]"
             ".status & ST_EMPTY)\n        == 0) {",
             "    ch = g_party_slot_to_char[(short)(slot1 + -1)];\n"
             "    if ((g_characters[ch].status & ST_EMPTY) == 0) {"),
            ("      list = g_cast_rows + (short)(ushort)g_party_slot_to_char[(short)(slot1 + -1)];",
             "      row = &g_cast_rows[ch];"),
            ("      list = g_text_elements;", "      row = g_text_elements;"),
            ("    draw_element_list(list,0,", "    draw_element_list(row,0,")):
            text = text.replace(was, now)
    if "void print_spell_name_padded(short spell_idx,ulong magic_class)" in text:
        # The name is reached through a row stride worked out by hand: uVar1 is
        # magic_class * 0x58, the 22 pointers of one class's row.  Say it as the
        # subscript it is -- and the declaration has to go with the assignment,
        # or what is left reads uVar1 uninitialised.
        text = text.replace(
            "local_1c = *(char **)((long)g_spell_names_by_class + spell_idx * 4 + uVar1);",
            "local_1c = g_spell_names_by_class[magic_class][spell_idx];")
        text = text.replace("  uVar1 = _ulmul(magic_class,0x58);\n", "")
        text = text.replace("  ulong uVar1;\n", "")

    for sig, pairs in CITY_LOCALS + COMBAT_LOCALS + MORE_LOCALS:
        if sig not in text:
            continue
        for was, now in pairs:
            # a name the routine already uses would give it two declarations,
            # which the compiler only refuses after the file is written
            assert not re.search(r"\b%s\b" % now, code_only(text)), \
                "%s: %s is already taken" % (sig, now)
            text = re.sub(r"\b%s\b" % was, now, text)
    if "short prompt_which_item(short party_slot)" in text:
        # sVar3 was two things: the width print_number pads to, and the answer.
        # The width is a constant, so it goes inline and the name can be honest.
        text = text.replace("    chosen = 7;\n    price = get_item_price(item_id);\n"
                            "    print_number(price >> 1,chosen);",
                            "    price = get_item_price(item_id);\n"
                            "    print_number(price >> 1,7);")

    if "short choose_spell_class(void)" in text:
        # The four spell levels, the class the player picked, and the menu it
        # was picked from.  Which name goes with which comes from the arms
        # below: 'S' with bit 1 and class 0 is pSpell_level[0], and so on.
        for was, now in (("cVar3", "nSorcerer"), ("cVar4", "nConjurer"),
                         ("cVar5", "nMagician"), ("cVar6", "nWizard"),
                         ("bVar9", "fSorcerer"), ("local_1a", "nLevel"),
                         ("local_8", "nCount"), ("local_6", "nMask"),
                         ("local_a", "nFirstRow"), ("local_c", "key"),
                         ("acStack_10", "keys"), ("iVar8", "at"),
                         ("uVar7", "nSpell"), ("BVar1", "fDone")):
            text = re.sub(r"\b%s\b" % was, now, text)
        for was, now in SPELL_CLASS_CASTS:
            text = re.sub(was, now, text)
        # `at` is the old value of nCount and nothing else.  This is the first
        # change in the C that does not compile to the same bytes: dropping the
        # local drops its stack slot, so the frame goes from -0x1c to -0x18 and
        # the subscript narrows from the long `at` to a 16-bit int.  Same
        # behaviour, 94 of 1202 bytes different, and readability wins.
        text = re.sub(r"        at = \(short\)nCount;\n"
                      r"        nCount = nCount \+ 1;\n"
                      r"        keys\[at\] = '(\w)';",
                      r"        keys[nCount++] = '\1';", text)
        text = text.replace("  long at;\n", "")

    if "short guarded_gate(short mirror_row" in text:
        text = re.sub(r"\blocal_6\b", "gate", text)   # the one slot, after renaming
    text = decimal_coordinates(drop_trailing_return(drop_redundant_casts(
        drop_dead_extraout(trim_wind_set(long_operators(strip_casts(use_trap_macros(text))))))))
    # last of all, so the fixups above still match the decompiler's own spelling
    text = text.replace("(*(char *)0x0002BDFEL) = 0;", "g_unread_word = 0;")
    # the hit die is its own table, not the tail of the gate directions
    text = re.sub(r"\bg_gate_facing\[((?:[^\[\]]|\[[^\]]*\])*?) \+ 10\]",
                  r"g_class_hp_die[\1]", text)
    return final_fixups(accumulate(step_operators(sign_tests(wait_input_timers(combat_round_layout(temple_healing_layout(spidergod_layout(dungeon_loop_layout(roll_attributes_layout(choose_actions_layout(guild_menu_layout(review_board_layout(guild_menu_frame(sound_tick_channel(summon_special_arms(dungeon_view_walk(merge_locals(spidergod_slots(status_effect_locals(only_the_answer(frame_tick_spin(heap_bump(city_view_rows(late_fixups(whole_functions(linea_pattern(drop_linea_local(clean_wall_drawers(clean_monsters_attack_party(
        name_input_length(note_huffman_accumulator(whole_long(picked_class_array(city_src_pairs(blit_corners_array(maze_pointer(split_reused_slots(split_initiative(split_summon_special(split_cast_spell(split_choose_actions(
            split_award_treasure(collapse_temp_return(bool_locals(text)))))))))))))))))))))))))))))))))))))))))))))




# --------------------------------------------------------------------------
# putting split pointers back together
# --------------------------------------------------------------------------
#
# A string picked in one place and printed in another travels through a register
# pair, and Ghidra models that as two or three half-variables and a CONCAT:
#
#     uVar7 = 2;
#     uVar8 = 0xba81;
#     print_string((char *)CONCAT22(uVar7, uVar8));
#
# CONCAT22 is not C, and what it builds is an absolute address -- 0x0002BA81 --
# which the relinked program never relocates.  So those arms printed from
# whatever now lives at that address instead of "\nEquip the item".

SPLIT_HI  = re.compile(r"^\s*(\w+) = \(ushort\)\(\(uint\)(.+?) >> 0x10\);\s*$")
SPLIT_MID = re.compile(r"^\s*(\w+) = \((?:byte|int3)\)\(\(uint\)(.+?) >> 8\);\s*$")
SPLIT_LO  = re.compile(r"^\s*(\w+) = SUB4\d\((.+?),0\);\s*$")
SPLIT_W   = re.compile(r"^\s*(\w+) = \(ushort\)(.+?);\s*$")
CONST     = re.compile(r"^\s*(\w+) = (0x[0-9a-fA-F]+|\d+);\s*$")


def parts_of(expr):
    """The leaf operands of a nest of CONCATs with their widths, in bytes,
    most significant first."""
    m = re.match(r"CONCAT(\d)(\d)\((.*)\)$", expr.strip())
    if not m:
        return [(expr.strip(), None)]
    depth, out, cur = 0, [], ""
    for ch in m.group(3):
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur); cur = ""
        else:
            cur += ch
    out.append(cur)
    widths = [int(m.group(1)), int(m.group(2))]
    res = []
    for a, w in zip(out, widths):
        sub = parts_of(a)
        if len(sub) == 1 and sub[0][1] is None:
            res.append((sub[0][0], w))
        else:
            res.extend(sub)
    return res


def find_uses(body):
    """(span, operand list) for every (char *)CONCAT... in the body."""
    uses = []
    for m in re.finditer(r"\(char \*\)(CONCAT\d\d\()", body):
        i, depth = m.end(1) - 1, 0
        while i < len(body):
            if body[i] == "(":
                depth += 1
            elif body[i] == ")":
                depth -= 1
                if depth == 0:
                    break
            i += 1
        expr = body[m.start(1):i + 1]
        uses.append(((m.start(), i + 1), parts_of(expr)))
    return uses


SHIFT_HI = re.compile(r"^\((?:short|ushort)\)\((\w+) >> (0x[0-9a-f]+|\d+)\)$")
SHIFT_LO = re.compile(r"^\((?:short|ushort)\)\((\w+) >> (0x[0-9a-f]+|\d+)\)$")
BYTE_HI  = re.compile(r"^\(byte\)\(\((?:ushort|uint)\)(\w+) >> 8\)$")
BYTE_LO  = re.compile(r"^\(byte\)(\w+)$")


def rejoin_values(body, lines_before=4):
    """The same halves, where what they build is a number rather than a pointer.

    Three shapes turn up, and each is an identity:

        CONCAT22((short)(x >> 0x11), (short)(x >> 1))   is  x >> 1
        CONCAT11((byte)(x >> 8), (byte)x)               is  x
        uVar9 = 0; uVar10 = 200; ... CONCAT22(uVar9, uVar10)   is  200

    the last being a long constant the compiler built a word at a time.
    """
    while True:
        m = re.compile(r"\bCONCAT(\d)(\d)\(").search(body)
        if not m:
            return body
        depth, j = 0, m.end() - 1
        while j < len(body):
            if body[j] == "(":
                depth += 1
            elif body[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        if depth or j >= len(body):
            return body
        whole = body[m.start():j + 1]
        args = split_call_args(body[m.end():j])
        repl = None
        if len(args) == 2:
            a, b = (x.strip() for x in args)

            def resolve(x):
                """A half held in a variable: take the expression assigned to it."""
                if re.fullmatch(r"\w+", x):
                    mm = None
                    for mm2 in re.finditer(r"^[ \t]*%s = (.+);$" % re.escape(x),
                                           body[:m.start()], re.M):
                        mm = mm2
                    if mm:
                        return mm.group(1).strip()
                return x

            a, b = resolve(a), resolve(b)
            ha, hb = SHIFT_HI.match(a), SHIFT_LO.match(b)
            if ha and hb and ha.group(1) == hb.group(1) and \
               int(ha.group(2), 0) == int(hb.group(2), 0) + 16:
                n = int(hb.group(2), 0)
                repl = ha.group(1) if n == 0 else "%s >> %s" % (ha.group(1), hb.group(2))
            if repl is None:
                ba, bb = BYTE_HI.match(a), BYTE_LO.match(b)
                if ba and bb and ba.group(1) == bb.group(1):
                    repl = ba.group(1)
            if repl is None:
                # a variable assigned a constant just above, or a plain constant
                vals = []
                for x in (a, b):
                    if re.fullmatch(r"0x[0-9a-fA-F]+|\d+", x):
                        vals.append(int(x, 0))
                    else:
                        mm = re.search(r"^[ \t]*%s = (0x[0-9a-fA-F]+|\d+);$" % re.escape(x),
                                       body[:m.start()], re.M)
                        vals.append(int(mm.group(1), 0) if mm else None)
                if vals[0] == 0:
                    repl = args[1].strip()        # the top half is zero: it is the low one
                elif None not in vals:
                    repl = "0x%x" % ((vals[0] << 16) | vals[1])
        if repl is None:
            return body
        body = body[:m.start()] + repl + body[j + 1:]


def rejoin(body, c_string):
    """Put the halves back together.  Returns the rewritten body.

    Uses are grouped by the exact set of half-variables they read, and each set
    becomes one `char *`.  That is what the original had: a message variable a
    dozen branches assign and one or two places print.  Two uses reading the same
    set are the same variable, so they share it; two uses reading different sets
    are different variables that happen to share a register at different points,
    and the exact-set match keeps their assignments apart.
    """
    used_names = set()
    while True:
        uses = find_uses(body)
        groups = {}
        for span, ops in uses:
            if any(w is None for _, w in ops):
                continue
            key = frozenset(o for o, _ in ops
                            if not re.match(r"^(0x[0-9a-fA-F]+|\d+)$", o))
            if key:
                groups.setdefault(key, []).append((span, ops))
        # Clusters are found over every half-variable in the routine, not just the
        # ones this use reads: `uVar7 = 3; uVar8 = 5; uVar9 = 199;` is one
        # definition of a three-part pointer, and looking only for uVar8 would see
        # a standalone assignment and hand it to the wrong use.
        allvars = set()
        for k in groups:
            allvars |= set(k)
        progress = False
        for want, mine in groups.items():
            order = [o for o, _ in mine[0][1]]
            widths = [w for _, w in mine[0][1]]
            lines = body.split("\n")
            assign = {}
            for i, l in enumerate(lines):
                for rx, kind in ((CONST, "const"), (SPLIT_HI, "ptr"), (SPLIT_MID, "ptr"),
                                 (SPLIT_LO, "ptr"), (SPLIT_W, "ptr")):
                    m = rx.match(l)
                    if m and m.group(1) in allvars:
                        assign[i] = (m.group(1), kind, m.group(2))
                        break
            clusters, cur = [], []
            for i in sorted(assign):
                if cur and i == cur[-1] + 1:
                    cur.append(i)
                else:
                    if cur:
                        clusters.append(cur)
                    cur = [i]
            if cur:
                clusters.append(cur)
            clusters = [c for c in clusters if {assign[i][0] for i in c} == set(want)]
            if not clusters:
                continue

            name, edits, ok = None, [], True
            for idxs in clusters:
                kinds = {assign[i][1] for i in idxs}
                if kinds == {"ptr"}:
                    srcs = {assign[i][2] for i in idxs}
                    if len(srcs) != 1:
                        ok = False; break
                    src = srcs.pop()
                    if name is None and re.match(r"^\w+$", src) and src not in used_names:
                        name = src
                    edits.append((idxs, src))
                elif kinds == {"const"}:
                    vals = {assign[i][0]: int(assign[i][2], 0) for i in idxs}
                    addr, shift = 0, 0
                    for o, w in reversed(list(zip(order, widths))):
                        v = vals[o] if o in vals else int(o, 0)
                        addr |= (v & ((1 << (8 * w)) - 1)) << shift
                        shift += 8 * w
                    lit = c_string(addr)
                    if lit is None:
                        ok = False; break
                    edits.append((idxs, lit))
                else:
                    ok = False; break
            if not ok:
                continue
            if name is None:
                name = "pcMsg" if "pcMsg" not in used_names else "pcMsg%d" % (len(used_names) + 1)
            used_names.add(name)

            texts = [body[a:b] for (a, b), _ in mine]
            for idxs, val in sorted(edits, reverse=True):
                indent = re.match(r"^\s*", lines[idxs[0]]).group(0)
                # taking a pointer apart and putting it straight back is a no-op
                lines[idxs[0]:idxs[-1] + 1] = ([] if val == name else
                                               ["%s%s = %s;" % (indent, name, val)])
            body = "\n".join(lines)
            for t in sorted(set(texts), key=len, reverse=True):
                body = body.replace(t, name)
            if name.startswith("pcMsg") and ("  char *%s;" % name) not in body:
                body = re.sub(r"(\n\{\n)", r"\1  char *%s;\n" % name, body, count=1)
            progress = True
            break
        if not progress:
            return body

# --------------------------------------------------------------------------
# folding the decompiler's stack slots back into the calls
# --------------------------------------------------------------------------
#
# Three routines defeat Ghidra's stack analysis: adventurers_guild_menu,
# review_board and monsters_attack_party, the three built around the compiler's
# linear-search switch.  Having lost the stack pointer it models every
# `move.l x,-(sp) / jsr f` as a store into the frame and a call that reads the
# slot straight back:
#
#     *(char **)(puVar7 + -4) = "Review board";
#     draw_picture_by_name(*(char **)(puVar7 + -4));
#
# which is one call.  Left alone it is unreadable, and worse than unreadable:
# the offsets are negative, so gcc -- which is free to lay out its frame as it
# likes, and does it differently from Alcyon -- puts them outside the frame.
# That is what killed monsters_attack_party the moment a monster hit anybody.



COMMENT = re.compile(r"/\*.*?\*/", re.S)
DECL    = re.compile(r"^\s*(?:const\s+)?\w[\w ]*\**\s*\w+\s*(?:\[\s*\d*\s*\])?;\s*$")
BREAK   = re.compile(r"^\s*(?:\w+:|case .*:|default:|\}|\{|if |while |do |else|goto |switch |return)")
STORE   = re.compile(r"^(\s*)(\*[^=;]*?)\s*=\s*(.*);\s*$", re.S)
SLOT    = re.compile(r"\*\((?:\w[\w \*]*?)\*\)\((?:\(long\))?(\w+)(?: \+ (-?0x[0-9a-f]+|-?\d+))?\)"
                     r"|\*\((?:\w[\w \*]*?)\*\)(\w+)\b"
                     r"|\*(\w+)\b")
ALIASES = [
    (re.compile(r"^\s*(\w+) = \(stack0x[0-9a-f]+ \+ (\d+)\);\s*$"),                 "frame"),
    (re.compile(r"^\s*(\w+) = stack0x[0-9a-f]+;\s*$"),                              "frame0"),
    (re.compile(r"^\s*(\w+) = \(\w[\w \*]*\*\)\(\(long\)(\w+) \+ (-?\d+)\);\s*$"),  "rel"),
    (re.compile(r"^\s*(\w+) = (\w+) \+ (-?\d+);\s*$"),                              "rel"),
    (re.compile(r"^\s*(\w+) = \(\w[\w \*]*\*\)(\w+);\s*$"),                         "same"),
    (re.compile(r"^\s*(\w+) = &(\w+);\s*$"),                                        "same"),
    (re.compile(r"^\s*(\w+) = (\w+);\s*$"),                                         "same"),
]


def statements(body):
    """Split into statements.  Comment-aware: the decompiler's own comments run to
    several lines and contain semicolons, and cutting one in half hides the
    statement that follows it."""
    out, buf, depth, i = [], "", 0, 0
    while i < len(body):
        ch = body[i]
        if body.startswith("/*", i):                  # a comment is never a separator
            j = body.find("*/", i)
            j = len(body) if j < 0 else j + 2
            buf += body[i:j]; i = j
            continue
        i += 1
        buf += ch
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif depth == 0 and (ch == ";" or ch in "{}"):
            out.append(buf); buf = ""
        elif depth == 0 and ch == "\n" and buf.strip().endswith(":"):
            out.append(buf); buf = ""
    if buf:
        out.append(buf)
    return out


def slots_in_text(t, alias):
    found = []
    for m in SLOT.finditer(t):
        name = m.group(1) or m.group(3) or m.group(4)
        if name not in alias:
            continue
        off = m.group(2)
        k = int(off, 16) if off and off.lstrip("-").startswith("0x") else int(off or 0)
        base, b = alias[name]
        found.append((m.span(), (base, b + k)))
    return found


NEG_DEREF = re.compile(r"\*\([\w \*]*\*\)\((?:\(long\))?(\w+) \+ -")


def frame_roots(body, alias):
    """Which pointers are the decompiler's lost stack pointer, and which are real.

    The tell is a dereference at a negative offset below a local: no C writes
    below a variable it took the address of, so a pointer used that way is the
    stack pointer Ghidra could not follow.  Everything else -- gem.c copying a
    structure through two pointers, huffman.c walking its output -- is a real
    pointer, and folding those away deletes the program.
    """
    roots = {"F"}
    for name in set(NEG_DEREF.findall(body)):
        if name in alias:
            roots.add(alias[name][0])
    return roots


def fold(body):
    alias = {}

    def code_of(t):
        return COMMENT.sub(lambda m: " " * (m.end() - m.start()), t)
    globals()["code_of"] = code_of

    def slots_in(t):
        found = []
        for m in SLOT.finditer(code_of(t)):
            name = m.group(1) or m.group(3) or m.group(4)
            if name not in alias:
                continue
            off = m.group(2)
            k = int(off, 16) if off and off.lstrip("-").startswith("0x") else int(off or 0)
            base, b = alias[name]
            found.append((m.span(), (base, b + k)))
        return found

    def note_alias(s):
        one = " ".join(s.split())
        for rx, kind in ALIASES:
            m = rx.match(" " + one)
            if not m:
                continue
            g = m.groups()
            if kind == "frame":   alias[g[0]] = ("F", int(g[1]))
            elif kind == "frame0": alias[g[0]] = ("F", 0)
            elif kind == "rel":
                base, b = alias.get(g[1], (g[1], 0))
                alias[g[0]] = (base, b + int(g[2]))
            else:
                # a local the routine takes the address of is its own origin
                alias[g[0]] = alias.get(g[1], (g[1], 0))
            return True
        return False

    out, run = [], []

    def flush():
        store, feeds, drop = {}, {}, set()
        text = list(run)
        for i, s in enumerate(text):
            if s is None or DECL.match(s.strip()):
                continue
            hits = slots_in(s)
            if not hits:
                continue
            m = STORE.match(code_of(s))
            if m and hits[0][0][0] == len(m.group(1)) and hits[0][0][1] <= len(m.group(1)) + len(m.group(2)):
                # code_of blanks comments in place, so the match offsets index the
                # original text and the value comes out with its own spelling
                key = hits[0][1]
                store[key] = s[m.start(3):m.end(3)].strip()
                feeds[key] = i
                continue
            new, last, ok = "", 0, True
            for (a, b), key in hits:
                if key not in store:
                    ok = False; break
                new += s[last:a] + store[key]; last = b
            if not ok:
                store.clear(); feeds.clear()
                continue
            text[i] = new + s[last:]
            for (_, key) in hits:
                if key in feeds:
                    drop.add(feeds[key])
            for (_, key) in hits:
                store.pop(key, None); feeds.pop(key, None)
        out.extend(s for i, s in enumerate(text) if i not in drop)
        run.clear()

    for s in statements(body):                   # pass one: just the alias map
        note_alias(s)
    roots = frame_roots(body, alias)
    alias = {k: v for k, v in alias.items() if v[0] in roots}
    if not alias:
        return body
    keep = dict(alias)
    alias.clear()

    for s in statements(body):
        if note_alias(s) and s.split("=")[0].strip().split()[-1] not in keep:
            alias.pop(s.split("=")[0].strip().split()[-1], None)
        if BREAK.match(s.strip()) or s.strip() in ("{", "}"):
            flush(); out.append(s)
        else:
            run.append(s)
    flush()

    # Drop the stores nothing reads any more.  Those are the return addresses --
    # the decompiler modelled `jsr` as a write into the frame -- plus any push
    # whose call has already been folded.
    read = set()
    for s in out:
        m = STORE.match(code_of(s))
        body_txt = code_of(s)[len(m.group(1)) + len(m.group(2)):] if m else code_of(s)
        for (_, key) in slots_in_text(body_txt, alias):
            read.add(key)
    kept = []
    for s in out:
        m = STORE.match(code_of(s))
        if m and not DECL.match(s.strip()):
            hits = slots_in_text(code_of(s)[:len(m.group(1)) + len(m.group(2))], alias)
            if len(hits) == 1 and hits[0][1] not in read:
                continue
        kept.append(s)
    return name_slots("".join(kept), alias)


SLOT_TYPED = re.compile(r"\*\((\w[\w \*]*?\*)\)\((?:\(long\))?(\w+)(?: \+ (-?0x[0-9a-f]+|-?\d+))?\)")
TYPE_TAG = {"char *": "pc", "char **": "ppc", "ushort *": "us", "short *": "s",
            "uint *": "u", "long *": "l", "byte *": "pb", "void **": "pv"}


def name_slots(text, alias):
    """Whatever slots survive the folding are real variables, so give them names.

    A slot still read after folding is one the routine sets in several places and
    uses in one -- the message a dozen branches pick before jumping to the line
    that prints it.  That is a local in the original source, and it becomes one
    here instead of an offset into a pretend array."""
    names, decls = {}, []
    def repl(m):
        ctype, base, off = m.group(1), m.group(2), m.group(3)
        if base not in alias or alias[base][0] != "F":
            # Only the invented frame gets names.  Where the base is a real local
            # the slot IS that local -- monsters_attack_party pushes a word and a
            # message pointer through the same one -- and giving the two spellings
            # two names would split one piece of storage in half.
            return m.group(0)
        k = int(off, 16) if off and off.lstrip("-").startswith("0x") else int(off or 0)
        key = (alias[base][0], alias[base][1] + k)
        if key not in names:
            inner = ctype[:-1].strip()                  # char ** -> char *
            tag = TYPE_TAG.get(ctype.replace("  ", " "), "slot")
            nm = "%sSlot_%x" % (tag, abs(key[1]))
            names[key] = nm
            decls.append("  %s %s;" % (inner, nm) if inner.endswith("*")
                         else "  %s %s;" % (inner, nm))
        return names[key]
    body = SLOT_TYPED.sub(repl, text)
    if not names:
        body = drop_dead_aliases(body, alias)
        return body
    # put the declarations where the fake array was, or at the top of the block
    decls = sorted(set(decls))
    block = ("  /* The frame slots this routine keeps a value in across branches:\n"
             "     a message half a dozen arms of the switch pick before jumping to\n"
             "     the one line that prints it. */\n" + "\n".join(decls) + "\n")
    swapped = re.sub(r"  /\* Stack slots the routine reaches by address rather than by\n"
                     r"[^/]*?\*/\n  byte stack0x[0-9a-f]+\[\d+\];\n",
                     block, body, count=1, flags=re.S)
    body = swapped if swapped != body else block + body
    return drop_dead_aliases(body, alias)


def drop_dead_aliases(text, alias):
    """Remove the pointer bookkeeping once nothing reads through it.

    Iterated to a fixed point: the aliases form a chain -- puVar8 = puVar7 - 4 --
    and the tail has to go before the head counts as unread."""
    # The aliases refer to each other -- puVar8 = puVar7 - 4, puVar7 = puVar8 + 4 --
    # so a read that is itself only alias bookkeeping does not keep one alive.
    # Only the pointers derived from the invented frame array are bookkeeping.
    # Anything else is a pointer the routine really has: lookup_spell_by_code
    # walks the spell table with one, and removing its declaration because the
    # only read of it is `pbVar4 = pbVar2` does not compile.
    alias = {k: v for k, v in alias.items() if v[0] == "F"}
    book = re.compile(r"^\s*(?:%s) = .*;\s*$" % "|".join(re.escape(a) for a in alias), re.M) \
           if alias else None
    changed = True
    while changed:
        changed = False
        outside = book.sub("", text) if book else text
        for name in list(alias):
            if not re.search(r"\b%s\b" % re.escape(name), text):
                continue
            reads = len(re.findall(r"\b%s\b" % re.escape(name), outside))
            decl = len(re.findall(r"^\s*\w[\w ]*\*\s*%s;\s*$" % re.escape(name), outside, re.M))
            if reads == decl:                            # only ever written
                before = text
                text = re.sub(r"^[ \t]*%s = .*;[ \t]*\n" % re.escape(name), "", text, flags=re.M)
                text = re.sub(r"^[ \t]*\w[\w ]*\*\s*%s;[ \t]*\n" % re.escape(name), "", text,
                              flags=re.M)
                if text != before:                       # only a real removal is progress
                    changed = True
                    break
    # and the array the generator invented, once nothing refers to it
    for m in set(re.findall(r"stack0x[0-9a-f]+", text)):
        if len(re.findall(re.escape(m), text)) == 1:
            text = re.sub(r"\n  /\* Stack slots the routine reaches by address[^/]*?\*/\n"
                          r"\s*byte %s\[\d+\];\n" % re.escape(m), "\n", text, flags=re.S)
            text = re.sub(r"^\s*byte %s\[\d+\];\s*\n" % re.escape(m), "", text, flags=re.M)
    return text



# --------------------------------------------------------------------------
# assembly modules
# --------------------------------------------------------------------------

# What a hand-written routine does, for the ones worth explaining.  These go in
# above the signature; the instructions below them are the program's own.
ASM_NOTES = {
    "smooth_scroll_text": (
        "Scroll the text window up by one line of eight, a few scan lines at a time.",
        "",
        "g_scroll_delay picks the step out of g_scroll_step -- 1, 2, 4 or 8 scan",
        "lines -- so a larger delay moves more at once and waits fewer times.",
        "set_scroll_delay is what chooses it, from the speed the player set.",
        "",
        "Each pass waits on g_frame_tick reaching 2 and then leaving it, which is",
        "how the movement is tied to the display rather than to the processor, and",
        "then copies the window up: sixteen longs is 64 bytes of a scan line, and",
        "the 0x60 added to each pointer steps over the rest of the 160-byte line.",
    ),
}


# GNU as turns `move.l #imm,%dn` into moveq whenever the immediate fits in a
# signed byte.  Where the original used the long form the instruction has to
# stay six bytes, or everything after it moves.  gas cannot shrink what it has
# not seen yet, so the immediate goes through a symbol set at the end of the
# file -- still a move.l, still the program's own operand.
SHRINKABLE = re.compile(r"^(move\.l\t#)(-?(?:0x[0-9a-fA-F]+|\d+))(,%d\d)$")


def keep_long_move(text, addr, forced):
    m = SHRINKABLE.match(text)
    if not m:
        return text
    if not -128 <= int(m.group(2), 0) <= 127:
        return text                      # gas has no shorter form to pick
    name = ".Lq%08X" % addr
    forced[name] = m.group(2)
    return m.group(1) + name + m.group(3)


def asm_module(items, title, note, funcs, gl, start=None, stop=None):
    """Emit the hand-written routines as assembly rather than guessing at C.

    Their arguments arrive in registers and several of them end in rte, so a C
    prototype with stack arguments would be a lie.  The instructions are the
    program's own; only the spelling changes, from the Motorola form the listing
    uses to the one GNU as accepts.

    An address that names something gets the name.  Anything else keeps its
    number, and every line carries its original address in the margin together
    with the listing it came from, so it can be checked against the binary.
    """
    forced = {}
    names = {a: n for a, n, _ in funcs}
    for a, n, _, _, _ in gl:
        names.setdefault(a, n)

    # One pass over the whole module first: a routine here can branch into the
    # middle of the next one -- _ldiv_p jumps into _ldiv -- so the labels have
    # to be module-wide, not per routine.
    listing = {}
    for addr, name, sig in items:
        rows = []
        for line in (ACACHE / ("%08x.s" % addr)).read_text().splitlines():
            if ": " in line:
                ins_at, ins = line.split(": ", 1)
                rows.append((int(ins_at, 16), ins.strip()))
        listing[addr] = rows
    # a routine that continues past the jump it ends with -- see
    # extents.claimed_gaps -- gets the rest of itself back here
    import gapcode, extents
    claimed = extents.claimed_gaps()
    image = relocated()
    import gapcode

    # An address the program stores into that lands in the middle of one of
    # those tails is a patched operand, and it needs a name of its own.
    marks = extents.patched_slots()

    # Four of the Line-A entry points are a single 0xA00x opcode and an rts,
    # which the decompiler never disassembled, so the database has the symbol
    # and no instructions.  Emitted as nothing, a call to one lands in whatever
    # follows: clear_requester's linea_fill_rect went straight into _ldiv_p.
    ends = sorted({a for a, _, _ in funcs} | {a for a, _, _, _, _ in gl})
    for addr in list(listing):
        if listing[addr]:
            continue
        nxt = next((a for a in ends if a > addr), addr + 4)
        listing[addr] = [(a, i) for a, i, _ in
                         gapcode.listing(image, addr, nxt, lambda v: None)]

    tails = {}
    for addr in listing:
        if addr in claimed:
            lo, hi = claimed[addr]
            tails[addr] = gapcode.listing(image, lo, hi, lambda v: None, marks=marks)

    own = {a for rows in listing.values() for a, _ in rows}
    local = {}
    for rows in listing.values():
        for _, ins in rows:
            for t in re.findall(r"\b0x([0-9a-fA-F]{8})\b", ins):
                t = int(t, 16)
                if t in own and t not in names:
                    local[t] = ".L%08X" % t

    out = ["| The Bard's Tale (Atari ST) -- %s" % title,
           "|",
           "| GENERATED by tools/gen_c.py from the program's own instructions.",
           "| %s" % note,
           "|",
           "\t.text", ""]
    for owner, (lo, hi) in claimed.items():
        if owner in listing:
            local.setdefault(lo, ".L%08X" % lo)
            for m in marks:
                if lo <= m < hi:
                    local.setdefault(m, ".L%08X" % m)
    table = dict(local)
    for a, n in names.items():
        if a:                        # 0 is the vector table, not a name
            table.setdefault(a, n)
    starts = sorted(k for k in table if PROGRAM_LO <= k < PROGRAM_HI)

    def labels(addr):
        """The name for an address, or the nearest name and an offset.

        Only inside the program's own space.  A hardware register or a vector
        has to match exactly, or a constant like the 0x2500 that goes into the
        status register would come back as some symbol plus a large number.
        """
        if addr in table:
            return table[addr]
        if not (PROGRAM_LO <= addr < PROGRAM_HI):
            return None
        i = bisect.bisect_right(starts, addr) - 1
        if i < 0:
            return None
        return "%s+%d" % (table[starts[i]], addr - starts[i])

    # a module that carries its own data has to account for every byte of its
    # range, so the gaps between its routines are emitted here too
    gl_names = {a: n for a, n, _, _, _ in gl} if gl else {}
    sites = reloc_addrs() if stop is not None else set()
    spans = extents.load()
    covered = start                  # how much of the range has been emitted

    for addr, name, sig in items:
        if stop is not None and covered is not None and covered < addr:
            out += data_tail(image, covered, addr, gl_names, sites)
            out.append("")
        covered = max(spans.get(name, (addr, addr))[1],
                      claimed.get(addr, (0, 0))[1])
        lines = listing[addr]
        out.append("\t.globl\t%s" % name)
        for note in ASM_NOTES.get(name, ()):
            out.append("| %s" % note if note else "|")
        out.append("| %s" % sig)
        out.append("%s:" % name)
        for i, (a, ins) in enumerate(lines):
            if a in local:
                out.append("%s:" % local[a])
            ins_end = (lines[i + 1][0] if i + 1 < len(lines)
                       else claimed.get(addr, (a + 2,))[0])
            inside = sorted(m for m in marks if a < m < ins_end)
            if inside:
                # the program writes into this instruction while it runs, so the
                # word it writes into has to have a name of its own
                words = read_at(image, a, ins_end - a)
                for k in range(0, len(words), 2):
                    word_at = a + k
                    if word_at in inside:
                        out.append("\t.globl\tp_%08X" % word_at)
                        out.append("p_%08X:" % word_at)
                    out.append("\t.short\t0x%04x\t\t| %08X  %s"
                               % (struct.unpack_from(">H", words, k)[0], word_at,
                                  ins if k == 0 else "(patched at run time)"))
                continue
            out.append("\t%-38s| %08X  %s"
                       % (keep_long_move(gas.convert(ins, labels, a), a, forced),
                          a, ins))
        for a, ins, label in tails.get(addr, ()):
            label = label or (".L%08X" % a if a == claimed.get(addr, (0, 0))[0] else None)
            if label:
                out.append("%s:" % label)
            if ins is None:
                continue
            def _name(m):
                n = labels(int(m.group(2), 16))
                if not n:
                    return m.group(0)
                # an absolute operand needs its size spelled out, or GNU as
                # picks the short form and the instruction shrinks
                return n if m.group(0).startswith("#") else n + ":l"
            ins = re.sub(r"#?(?<![\w.])(0x)?([0-9a-f]{4,8})\b", _name, ins)
            out.append("\t%-38s| %08X  (continues)" % (ins, a))
        out.append("")
    if stop is not None and covered is not None and covered < stop:
        if True:
            out.append("| The data this module's routines work on, kept beside them so the")
            out.append("| whole of %08X..%08X is one file and can be checked in one piece."
                       % (start if start is not None else items[0][0], stop))
            out += data_tail(image, covered, stop, gl_names, sites)
            out.append("")
    if forced:
        out.append("| The immediates below are set here, after their use, so that GNU as")
        out.append("| cannot shorten the move.l that carries them into a moveq.")
        for name in sorted(forced):
            out.append("\t.set\t%s,%s" % (name, forced[name]))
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


def prune_idioms():
    """Drop the decompiler's idiom macros the sources no longer use.

    CONCAT22, SUB41, the ZEXT and SEXT family: every one of them stands for
    something the 68000 does and C says plainly, and the passes above put the
    plain form back.  What is left over should not sit in the header pretending
    to be part of the program, so each line survives only if something still
    mentions it -- if a future decompilation brings one back, so does its
    definition.
    """
    used = "\n".join(f.read_text() for f in
                      list(SRC.glob("*.c")) + list(SRC.glob("*.s")))
    text = (INC / "bt.h").read_text()
    kept, dropped = [], []
    for line in text.split("\n"):
        m = re.match(r"#define (\w+)|typedef \w+ (\w+);\s*/\* the decompiler"
                     r"|extern long (__m68k_trap)\(", line)
        name = (m.group(1) or m.group(2) or m.group(3)) if m else None
        if name and re.match(r"CONCAT\d\d$|SUB\d\d$|ZEXT\d\d$|SEXT\d\d$|int3$|halt_baddata$"
                             r"|__m68k_trap$", name) \
           and not re.search(r"\b%s\b" % re.escape(name), used):
            dropped.append(name)
            continue
        kept.append(line)
    if not dropped:
        return
    out = "\n".join(kept)
    # and the comment above them, if nothing it introduced is left
    if "__m68k_trap" in dropped:
        out = out.replace("/* The 68000 trap instructions.  The real thing is a `trap #n` with the call\n"
                          "   number and arguments already pushed; see the GEMDOS, BIOS and XBIOS stubs in\n"
                          "   the library, which is where these end up. */\n", "")
    if not re.search(r"^#define (?:CONCAT|SUB|ZEXT|SEXT)", out, re.M):
        out = out.replace("/* The 68000 idioms the decompiler prints.  They are spelled out here rather\n"
                          "   than left as intrinsics so the sources compile as ordinary C. */\n", "")
    (INC / "bt.h").write_text(re.sub(r"\n{3,}", "\n\n", out))
    print("  bt.h            dropped %d unused idiom macros" % len(dropped))


def main():
    global SYMBOL_NAMES, PATCHED_SLOTS
    import extents
    PATCHED_SLOTS = extents.patched_slots()
    global SYMBOL_STARTS
    SYMBOL_NAMES = {a: n for a, n, _ in load_functions()}
    for a, n, _, _, _ in load_globals():
        SYMBOL_NAMES.setdefault(a, RENAME[a][1] if a in RENAME else n)
    SYMBOL_STARTS = sorted(SYMBOL_NAMES)

    SRC.mkdir(exist_ok=True)
    INC.mkdir(exist_ok=True)
    funcs, gl = load_functions(), load_globals()
    UNSIGNED_SLOT.update(unsigned_slots(funcs))
    jts, data = jump_tables(gl), prg()

    # ---- bt.h
    fixed, externs = globals_decls(gl, funcs)
    game_p, lib_p = prototypes(funcs)
    h = header()
    h.append("\n/* Three tables Ghidra folded into g_gate_facing's 128 bytes.  The spell\n"
             "   names are four classes of twenty-two, 0x58 bytes apart, which is the\n"
             "   stride the code multiplies by. */\n"
             "extern byte g_scroll_units_by_speed[10];   /* delay units, by g_scroll_speed */\n"
             "extern char *g_attribute_name_ptrs[5];     /* BT_ATTRIB: strength., I.Q., ... */\n"
             "extern char *g_spell_names_by_class[4][22];\n"
             "extern const byte g_light_radius_by_spell[12];  /* with g_light_turns"
             " and g_light_detect */\n"
             "extern TEXT_ELEMENT g_cast_rows[7];        /* one per character, drawn as a row */\n"
             "extern TEXT_ELEMENT g_cursor_element;      /* print_char's one-character run */\n")
    h.append("\n/* The three NPCs a summoning spell can put in slot 0: Dummy, Joe the\n"
             "   Sword and Thor.  Twenty-six bytes each, and cast_summon_npc copies them\n"
             "   straight into the party member it is creating. */\n"
             "typedef struct BT_SUMMON_NPC BT_SUMMON_NPC;\n"
             "struct BT_SUMMON_NPC {\n"
             "    /* +0x00 */ char                 pName[16];      /* space padded */\n"
             "    /* +0x10 */ byte                 fHostile;       /* non-zero: fights the party */\n"
             "    /* +0x11 */ byte                 pItems[4];      /* BT_ITEM, 0xFF for none */\n"
             "    /* +0x15 */ byte                 bSt;\n"
             "    /* +0x16 */ byte                 race;           /* BT_RACE, one byte here */\n"
             "    /* +0x17 */ byte                 bAc_bonus;      /* armour class is 10 minus this */\n"
             "    /* +0x18 */ byte                 bHp_random;     /* hit points are bHp_base */\n"
             "    /* +0x19 */ byte                 bHp_base;       /*   plus (random & bHp_random) */\n"
             "};\n")
    h.append("\n/* The window widgets wind_create asks for, as GEMDEFS.H spells them.  Each\n"
             "   bit is one piece of furniture on the frame. */\n"
             "typedef short WIND_ATTR;\n"
             "enum {\n"
             "    NAME                     = 0x0001,   /* title bar */\n"
             "    CLOSER                   = 0x0002,\n"
             "    FULLER                   = 0x0004,\n"
             "    MOVER                    = 0x0008,\n"
             "    INFO                     = 0x0010,   /* information line */\n"
             "    SIZER                    = 0x0020,\n"
             "    UPARROW                  = 0x0040,\n"
             "    DNARROW                  = 0x0080,\n"
             "    VSLIDE                   = 0x0100,\n"
             "    LFARROW                  = 0x0200,\n"
             "    RTARROW                  = 0x0400,\n"
             "    HSLIDE                   = 0x0800,\n"
             "};\n")
    h.append("\n/* What stepping onto a city square does, as city_cmd_forward reads it.\n"
             "   There is no 2: the caller tests `2 < action` to split the two codes that\n"
             "   keep the party in the city view from the two that take it out. */\n"
             "typedef short BT_CITY_ACTION;\n"
             "enum {\n"
             "    CITY_STAY                = 0,      /* stay put; the caller turns around */\n"
             "    CITY_ENTER               = 1,      /* step onto the square */\n"
             "    CITY_DUNGEON             = 3,      /* leave the city for a dungeon */\n"
             "    CITY_PARTY_LOST          = 0xFF,   /* the party died, or the game is over */\n"
             "};\n")
    h.append("\n/* Which disk a file is expected on.  open_file_with_disk_prompt takes\n"
             "   this: 0 and 1 name the game disks in the \"put the ... Disk in drive\"\n"
             "   prompt and pick up a B: prefix when the machine has two drives, while\n"
             "   2 is the character disk and is always drive A. */\n"
             "typedef short BT_DISK;\n"
             "enum {\n"
             "    DISK_PROGRAM             = 0,\n"
             "    DISK_PICTURE             = 1,\n"
             "    DISK_CHARACTER           = 2,\n"
             "};\n")
    h.append("\n/* Fixed addresses: the 68000 vector table and the ST's hardware.\n"
             "   These are places, not objects, so they are macros. */\n")
    h += fixed
    if PATCHED_SLOTS:
        h.append("\n/* Words inside an instruction that the program writes into while\n"
                 "   it runs: the chained interrupt and critical-error vectors. */\n")
        h += ["extern void *p_%08X;" % a for a in sorted(PATCHED_SLOTS)]
    h.append("\n/* Every global the program defines. */\n")
    externs = [retyped_globals(bool_flags(e)) for e in externs]
    for was, now in RENAME_ALL.items():
        externs = [re.sub(r"\b%s\b" % re.escape(was), now, e) for e in externs]
    h += externs
    h.append("\n/* The program's own routines. */\n")
    h += [slot_params(x) for x in game_p]
    h.append("\n/* The toolchain's library.  Declared, not recreated. */\n")
    h += lib_p
    h.append("\n/* The trap calls, spelled as OSBIND.H spells them.  gemdos() and its\n"
             "   fellows are variadic, so an argument that reaches them at the wrong\n"
             "   width shifts everything after it: these macros put the casts where\n"
             "   they cannot be left out. */\n")
    h += trap_macros()
    h.append("\n#endif /* BT_H */")
    (INC / "bt.h").write_text(add_enum_constants("\n".join(h)) + "\n")

    # ---- one file per module
    buckets = collections.OrderedDict((m[1], []) for m in MODULES if m[1])
    for f in funcs:
        m = module_of(f[0])
        if m[1]:
            buckets[m[1]].append(f)

    # where each module stops, which is where the next one starts
    module_end = {MODULES[i][1]: MODULES[i + 1][0] for i in range(len(MODULES) - 1)}
    module_end.setdefault(MODULES[-1][1], text_end())
    module_start = {m[1]: m[0] for m in MODULES}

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
                "registers and\n| several of these end in rte.  The library is here "
                "because the program cannot\n| run without it, not because it was "
                "reconstructed: these are its own instructions.", funcs, gl,
                start=module_start.get(name) if name in OWNS_ITS_DATA else None,
                stop=module_end.get(name) if name in OWNS_ITS_DATA else None))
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

    prune_idioms()

    for name, n in counts.items():
        print("  %-14s %3d functions" % (name, n))



    check_slots_used()
    check_fixups_used()
    check_late_used()
    check_final_used()
    check_whole_used()


def check_slots_used():
    """Every REUSED_SLOTS entry has to have matched a routine.

    A signature that matches nothing is skipped in silence, which looks
    exactly like a slot that needed no fixing.
    """
    missed = [sig for sig, _, _ in REUSED_SLOTS if sig not in SLOTS_SEEN]
    assert not missed, "REUSED_SLOTS never matched: %s" % missed


# ---------------------------------------------------------------------------
# K&R output, for the compiler the game was actually built with.
#
# tools/compiler/build.sh records how Mark Williams C was identified and how to
# run it.  It is pre-ANSI, and it rejects seven things in these sources.  Each
# one below was found by compiling and reading what it said, not guessed at:
#
#   * prototypes, in declarations and in definitions alike.  One definition
#     wraps onto a second line, so the scan joins lines until the parentheses
#     balance rather than assuming the signature is one line.
#   * void *, which does not exist.  void is a return type here and nothing
#     else; the pre-ANSI spelling of the pointer is char *.
#   * a comma before the closing brace, in an enum or an initialiser list.
#     globals.c ends 135 lists that way.
#   * an enumerator that does not fit an int, which is 16 bits here.  The
#     Line-A opcodes are 0xA000 and up, so that enum becomes macros.  Nothing
#     is lost: every one of these sits beside a typedef of short that carries
#     the type, and the enum is only a namespace for the constants.
#   * L'x', the wide character literal.  Ghidra writes them; the program's own
#     constants are plain.
#   * &array.  In K&R the name of an array already is its address and taking
#     another one is an error.  &a[i] is untouched.
#   * ((long (*)())p)() for a call through a cast function pointer, which needs
#     its deref spelled out as (*(long (*)())p)().
#
# Everything else compiles as it stands -- const, volatile, enum, typedef,
# signed, unsigned, function pointers, (void) casts -- which is more than one
# would expect of a 1987 compiler.
#
# So this is a translation of the emitted C, not a second code path through the
# generator.  The ANSI sources stay exactly as they are and make verify keeps
# checking them; --knr writes a second copy beside them for the ST compiler.
#
# register variables and invented locals are both handled below, and
# tools/verify_c.py measures the result: 159 of the 345 frames agree and 44
# functions match instruction for instruction.
#
# The 186 frames that still differ are mostly not ours to fix.  print_item_entry
# is the shape of it: the source needs its char c, assigned in three branches
# and printed once, but the program frames the function at zero because its
# compiler kept c in a scratch register.  2.1.7 spills it.  That is the same
# version gap as everywhere else -- the program is the better codegen -- and no
# arrangement of the C closes it.

VOID_STAR = re.compile(r"\bvoid(\s*)\*")   # the spacing is a column; keep it
# const and volatile are ANSI.  2.1.7 takes them, which is why the first probe
# said they were safe -- but 2.1.7 is not the compiler that built this, and
# 1.0.4 answers both with "missing semicolon".
# signed goes with them.  \b does not match inside unsigned, whose s follows an
# n, so only the standalone keyword is removed -- and plain char is signed here
# anyway, which is what the sweep for sign-extended globals established.
QUALIFIER = re.compile(r"\b(?:const|volatile|signed)\s+")
# \x03 is an ANSI escape.  Pre-ANSI C has octal and nothing else, and 1.0.4
# answers a hex one with "illegal character constant".
HEX_ESCAPE = re.compile(r"\\x([0-9a-fA-F]+)")
# The U suffix is ANSI as well.  1.0.4 reads 1U as the number 1 followed by an
# identifier U and says U is not defined.  L it does know.
U_SUFFIX = re.compile(r"\b(0[xX][0-9a-fA-F]+|\d+)[uU]([lL]?)\b")
# Names 1.0.4 will not let a program use.  entry is a reserved word in K&R C --
# listed in the original book, never implemented, and still reserved here, so a
# parameter called entry is answered with "argument list has incorrect syntax".
# index and out are its own library's, and it says they are not defined, which
# is a confusing way to say they are taken.  The original source cannot have
# used these either; what it used instead is not recoverable, so these are
# chosen to read rather than to be right.
RESERVED_NAMES = {"entry": "ent", "index": "idx", "out": "dst"}


def knr_rename_reserved(text):
    """Rename what the compiler has already claimed, in code but not in prose."""
    code = blank_comments(text)
    for name, to in RESERVED_NAMES.items():
        pat = re.compile(r"\b%s\b" % name)
        out, at = [], 0
        for m in pat.finditer(code):
            out.append(text[at:m.start()])
            out.append(to)
            at = m.end()
        out.append(text[at:])
        text = "".join(out)
        code = blank_comments(text)
    return text
ENUM_BLOCK = re.compile(r"^enum(?:\s+\w+)?\s*\{\n(?:.*?\n)*?\};", re.M)
ENUM_MEMBER = re.compile(r"^(\s*)(\w+)\s*=\s*(.+?),?(\s*/\*.*)?$")
INT16 = (-0x8000, 0x7FFF)
# ANSI allows a comma before the closing brace of an initialiser; nothing
# older does, and globals.c ends 135 lists that way.
TRAILING_COMMA = re.compile(r",(\s*\n\s*\})")
# Ghidra writes character and string constants with the wide-literal L, which
# is ANSI and did not exist yet.  The program's own are plain.
# The quote in the lookbehind matters: without it the L in 'L' is itself a
# character followed by a quote, and case L'L' loses both of them.
WIDE_LITERAL = re.compile(r"""(?<![A-Za-z0-9_'"])L(?=['"])""")
# &array is ANSI.  In K&R the name of an array already is its address, and
# taking another one is "lvalue required".  Element addresses, &a[i], are fine.
ADDR_OF = re.compile(r"&(\w+)\b(?!\s*\[)")
# Calling through a cast function pointer needs the deref spelled out: ANSI lets
# ((long (*)())p)() stand for it, K&R wants (*(long (*)())p)().
FNPTR_CALL = re.compile(r"\((\([\w ]+\(\*\)\(\)\))")
ARRAY_DECL = re.compile(r"^extern\s+.*?(\w+)\s*\[", re.M)
ARRAYS = set()


def knr_array_address(text):
    return ADDR_OF.sub(lambda m: m.group(1) if m.group(1) in ARRAYS else m.group(0),
                       text)


def knr_enum(block):
    """One enum block, as a 16-bit pre-ANSI compiler will take it.

    Two things go wrong.  A trailing comma before the closing brace is ANSI and
    nothing older allows it.  And an enumerator has to fit an int, which is 16
    bits here -- the Line-A opcodes are 0xA000 and up, so that whole enum has
    to become macros instead.  Only the constants matter either way: every one
    of these sits beside a typedef of short that carries the type."""
    head, rest = block.split("{", 1)
    body = rest.rsplit("};", 1)[0]
    lines = body.split("\n")
    nums = [int(x, 0) for x in re.findall(r"=\s*(0[xX][0-9a-fA-F]+|-?\d+)\s*[,\n]", body)]
    if nums and (max(nums) > INT16[1] or min(nums) < INT16[0]):
        out = []
        for line in lines:
            m = ENUM_MEMBER.match(line)
            if m:
                out.append("#define %-24s %s%s"
                           % (m.group(2), m.group(3).strip(), m.group(4) or ""))
            elif line.strip():
                out.append(line)
        return "\n".join(out)
    for i in range(len(lines) - 1, -1, -1):          # drop the trailing comma
        if ENUM_MEMBER.match(lines[i]):
            # before the comment: these carry prose, and prose has commas in it
            at = lines[i].split("/*")[0].rfind(",")
            if at >= 0:                              # in place, so the column stays
                lines[i] = lines[i][:at] + " " + lines[i][at + 1:]
            break
    return head + "{" + "\n".join(lines) + "};"


def knr_enums(text):
    return ENUM_BLOCK.sub(lambda m: knr_enum(m.group(0)), text)


# ---- register variables
#
# The program keeps locals in registers and saves them with movem at entry;
# these sources declare none, so those functions come out with a different
# frame and a different shape.  What the program says can be read straight off:
#
#   link.w A6,-0xa            frame, which counts the saved registers too
#   movem.l { D7 A5},(SP)     which registers, so how many variables of each
#
# Mark Williams C hands out d7, d6, d5, d4 to the register variables that hold
# values and a5, a4, a3 to the ones that hold addresses, both in the order they
# are declared -- probed, not assumed.  So a run down from D7 counts the first
# kind and a run down from A5 the second.  Anything else in the mask is the
# compiler's own scratch: d3 alone, with no d7 above it, is 13 functions here
# and none of them has a register variable at all.
#
# The frame is then 4 bytes for every register saved plus the locals that
# stayed on the stack, which is what check_frames() tests the reading against.

WIDE_ARGS = {}            # functions with a long parameter, by argument index
SHORT_OF_LOCALS = []      # the program has more register variables than we have locals
MOVEM_ENTRY = re.compile(r"movem\.l \{([^}]*)\},\(SP\)")
LINK_ENTRY = re.compile(r"link\.w A6,-(0x[0-9a-fA-F]+|\d+)")
# a declaration can carry a comment: "short gate;   /* pairs, then gates */"
LOCAL_DECL = re.compile(r"^  ((?:[A-Za-z_]\w*\s+)+\**\s*)(\w+)\s*((?:\[\d+\])+)?;\s*(?:/\*.*)?$")
DIMENSION = re.compile(r"\[(\d+)\]")
FUNC_MARK = re.compile(r"^/\* ---- (\w+)\s+([0-9A-F]{8}) ---- \*/$")


def program_registers(addr):
    """(data variables, address variables, bytes of stack locals) for a function."""
    f = ACACHE / ("%08x.s" % addr)
    if not f.exists():
        return None
    text = f.read_text()
    link = LINK_ENTRY.search(text)
    mm = MOVEM_ENTRY.search(text)
    if not link or not mm:
        return None
    regs = set(mm.group(1).split())
    ndata = naddr = 0
    for r in ("D7", "D6", "D5", "D4", "D3"):
        if r not in regs:
            break
        ndata += 1
    for r in ("A5", "A4", "A3"):
        if r not in regs:
            break
        naddr += 1
    return ndata, naddr, int(link.group(1), 0) - 4 * len(regs)


# A register parameter is still passed on the stack -- the compiler copies it
# into its register on entry, before anything else -- so the run of moves out
# of 8(a6) and up, straight after the movem, is the list of them.
# movea, not move, when the parameter is a pointer: draw_picture_by_name
# opens movea.l (0x8,A6),A5 and that is its name parameter.
PARAM_LOAD = re.compile(r"^[0-9a-f]+: movea?\.[bwl] \(0x[0-9a-f]+,A6\),(D[3-7]|A[3-5])[bwl]?\s*$")


def program_register_params(addr):
    """(value parameters, pointer parameters) the original declared register.

    The registers have to come out in allocation order, d7 then d6 and a5 then
    a4, because that is the order the compiler hands them to declarations and
    parameters are declared first.  A function that opens by loading d3 alone
    is doing something else -- delay_ticks keeps n * 7 there across its calls,
    and print_spell_name_padded the subscript -- and d3 is the compiler's own
    call-preserved scratch, not a variable the source named."""
    f = ACACHE / ("%08x.s" % addr)
    if not f.exists():
        return 0, 0
    lines = [l for l in f.read_text().splitlines() if l.strip()]
    if len(lines) < 3 or not MOVEM_ENTRY.search(lines[1]):
        return 0, 0
    want = ["D7", "D6", "D5", "D4", "D3", "A5", "A4", "A3"]
    ndata = naddr = 0
    for line in lines[2:]:
        m = PARAM_LOAD.match(line)
        if not m:
            break
        r = m.group(1)
        if r[0] == "D":
            if r != want[ndata]:
                break
            ndata += 1
        else:
            if r != want[5 + naddr]:
                break
            naddr += 1
    return ndata, naddr


def mark_params(line, ndata, naddr):
    """Put register on the first ndata value parameters and naddr pointer ones."""
    o = line.index("(")
    head, inside = line[:o], line[o + 1:-1]
    params = [p.strip() for p in inside.split(",") if p.strip()]
    if params == ["void"]:
        return line
    out = []
    for p in params:
        if "*" in p and naddr:
            p, naddr = "register " + p, naddr - 1
        elif "*" not in p and ndata:
            p, ndata = "register " + p, ndata - 1
        out.append(p)
    return "%s(%s)" % (head, ",".join(out))


def mark_registers(lines, at, ndata, naddr):
    """Put register on the first ndata value locals and naddr pointer ones.

    Declaration order is the whole of it: that is the order the compiler hands
    the registers out in.  Arrays and structs cannot go in a register and are
    passed over."""
    i = at
    while i < len(lines):
        m = declaration(lines[i])
        if not m:
            if lines[i].strip() == "" or lines[i].startswith("   "):
                i += 1
                continue
            break
        typ = m.group(1)
        if m.group(3):
            i += 1              # an array has no register to live in
            continue
        # &p->field and &p[i] are the address of what p points at, not of p:
        # the pointer itself can still live in a register.  sound_driver_tick
        # writes &pCh->nVibrato_pos, and reading that as &pCh cost it a5.
        if re.search(r"&\s*%s\b(?!\s*(?:->|\.|\[))" % re.escape(m.group(2)),
                     "\n".join(lines)):
            i += 1              # nor has anything whose address is taken
            continue
        if "*" in typ:
            if naddr:
                lines[i] = "  register " + lines[i][2:]
                naddr -= 1
        elif not typ.startswith("struct") and ndata:
            lines[i] = "  register " + lines[i][2:]
            ndata -= 1
        i += 1
    return ndata, naddr


# Which locals the program frames first, where we know and the decompiler's
# order does not.  Declaration order is allocation order, so naming the first
# few puts them on the program's own offsets even when the frame as a whole is
# still too big -- every reference to them then reads the same.
LOCAL_ORDER = {
    # The damage word at -0x2, the dice counter below it.
    "trap_triggered": ("damage", "n"),
    # The list count at -0x2, the key sharing the item's word below it.
    "prompt_which_item": ("nItems", "key"),
    # The chosen tune at -0x2, the instrument slot below it.
    "bard_play_tune_combat": ("tune", "bard_slot"),
    # The handle leads the frame, the counter next, the record last.
    "read_name_list": ("handle", "n", "rec"),
    # The padded name sits highest, its counter and source below.
    "print_spell_name_padded": ("str", "i", "pName"),
    # The counters lead, the two keyboard commands trail, resume above pause.
    "play_you_sample": ("j", "k", "cmd_resume", "cmd_pause"),
    # The section length is the one framed word; the counter and the walker
    # live in D7 and A5.
    "draw_icon_row": ("len", "n", "i", "dest"),
    # The slot walks in D7, the count in D6.
    "party_needs_sp_restore": ("slot", "n"),
    # The screen pointer leads the frame, the palette and its counter trail.
    "load_compressed_image": ("img", "res", "palette", "i"),
    # Both tower entries frame the key at -0x2 and the menu row below it.
    "kylearans_tower_entry": ("key", "first"),
    "harkyns_castle_entry": ("key", "first"),
    # The byte counter walks -0x2, the delay counter -0x4, the two keyboard
    # commands below them.
    "play_chant_sample": ("j", "k", "cmd_resume", "cmd_pause"),
    # The lev index at -0x2, the handle at -0x4, the seek offset at -0x8.
    "load_levs": ("idx", "handle", "offset"),
    # The program reads the x it compares out of -0x2: the mouse point comes
    # first, the buttons last.
    "mouse_in_area": ("mx", "my", "buttons"),
    # The counter walks -0x2 and the item lands at -0x4.
    "find_equipped_item_of_power": ("at", "item"),
    # The handle is the word at -0x2, the seek offset the long below it.
    "load_bpics": ("fhandle", "offset"),
    # -0x4 takes g_text_row straight off the global, nineteen times, and -0x2
    # takes what wait_for_input hands back.  Those are row and key, and between
    # them they are ninety-one of this routine's local references.
    "spidergod_statue_special": ("key", "row"),
    # Twenty-two bytes of locals, and every one of them accounted for:
    #   -0x2  what wait_for_input hands back            key
    #   -0x4  what prompt_cancel hands back             slot
    #   -0x6  built with ori.w #1, #2, #4, #8           classMask
    #   -0x8  read out of the table at 0x2e0f2          cost
    #   -0xa  g_text_row off the global                 menu_row
    #   -0xc  what msg_not_a_spellcaster hands back     nClasses
    #   -0xe  a field less fourteen, tested bge         conBonus
    #   -0x12 a long out of 0x374de, the experience     xp
    #   -0x16 written move.b D0b,(-0x16,A0) before
    #         each of the four ori.w                    classKeys
    # 2+2+2+2+2+2+2 and then the long and the four bytes is 22 exactly, which
    # is the frame less the one register in the movem.
    # Twenty-two bytes again, six words then the array then one more:
    #   -0x2   what wait_for_input hands back          key      29 uses, exact
    #   -0x4   the slot the loop is standing on        slot
    #   -0x6   cleared with clr.w                      mask
    #   -0x8   a byte masked andi.w #0x7f              power
    #   -0xa   cleared, then addq.w #1 round a loop    action
    #   -0xc   read from +0x24 of the character,
    #          which is pItems                         item
    #   -0x14  eight bytes reached through A6          keys
    #   -0x16  cleared after the prompt is printed     nOptions
    # Forty bytes of locals under four saved registers, and only five words
    # and an array in them:
    #   -0x2   what wait_for_input hands back           key   23 uses
    #   -0x4   cleared with clr.w                       n
    #   -0x6   a word given a constant, once            src_at
    #   -0x24  thirty bytes, and the two adda.l A6 in
    #          the routine are how it is reached        pic_name
    #   -0x26  g_party_row, straight off the global     saved_row
    #   -0x28  g_party_col, the same                    saved_col
    # 2+2+2 and then the thirty and two more twos is 40 exactly.  The other
    # seven names have no slot at all and are what the four saved registers
    # and the scratch ones hold.
    # Four words under two saved registers: -0x2 is cleared and counted to 5,
    # -0x4 and -0x6 are seeded from g_party_row and g_party_col and then walked,
    # -0x8 takes what get_wall_type hands back.
    "draw_dungeon_view": ("depth", "row", "col", "wall"),
    # Fourteen bytes under four saved registers, and the widths alone nearly
    # name them: a byte, two longs, a byte, a word.
    #   -0x2   a byte masked andi.w #0x3f                which
    #   -0x6   a long out of the table at 0x2dd7a        pNpc
    #   -0xa   a long out of the table at 0x2ca02        pRow
    #   -0xc   a byte out of the table at 0x2dd86        monster_id
    #   -0xe   cleared, then counted round the loop      at
    # 2+4+4+2+2 is 14 exactly.  ch, hp and hpRoll have no slot and are what
    # the four saved registers hold.
    # choose_spell_class frames 22 bytes: the two counters the menu builds at
    # -0x2/-0x4, the first row at -0x6, the key at -0x8, then the four class
    # letters and the four spell-level counts -- each char padded to a word --
    # with the odd byte at the bottom.
    # tavern: key at -0x2 off wait_for_input, the slot at -0x4 off
    # prompt_cancel, the six drinks at -0x6, first_row at -0x8 computed
    # sub.w from last_row at -0xa, and the gold amount long at -0xe.
    # award_treasure_and_xp under D3/D4: the two totals as the longs at
    # -0x4/-0x8, the item count, the xp word D4 accumulates into, the kill
    # scan counter at -0xe, the retry flag at -0x10.
    # dungeon_move keeps three words: every call's answer at -0x2, the
    # level byte at -0x4, the action at -0x6.
    # load_dungeon_pics under D5/D6/D7: the handle at -0x2 and the filename
    # digit at -0x4; the offset long below is reserved and read back.
    # cast_spell under D3: the zeroed pair first, then the to-hit chain, the
    # two armour classes, the effect word, and its two unpacked halves.
    # city_main_loop: the walk target row and column off their globals, the
    # key, and the scratch handle at the bottom.
    # roll_combat_initiative: the shared bonus word first, then the score,
    # group counter the loop leans on, the inner counter, the raw roll.
    "roll_combat_initiative": ("bonus", "init", "slot", "n", "mInit"),
    "load_citypics": ("fh", "i"),
    # report_attack_damage keeps three bytes: the seen flag, the picture,
    # and the halved race index.
    "report_attack_damage": ("fSeen", "pic", "msgIdx"),
    # spell_apport_arcane: the three position words first -- the program
    # stores them slot by slot -- then the loop counter and the key.
    "spell_apport_arcane": ("pos", "at", "key"),
    "input_string": ("at", "key"),
    "set_cast_row_color": ("row", "ch"),
    "spell_spellbind": ("group", "at"),
    # read_char_record: the counter, the two walking pointers, one checksum
    # byte -- the four b's are a single slot, see LOCAL_MERGE -- the wanted
    # sum and the running sum.
    "read_char_record": ("at", "pDst", "pSrc", "chk", "want", "sum"),
    "resolve_melee_attack": ("base", "tries", "res", "pick"),
    "prompt_member_number": ("key", "group", "flags", "top"),
    "use_item": ("key", "party_slot", "power", "item"),
}


def order_locals(text):
    """Put the named locals first, in the order the program frames them."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        m = FUNC_MARK.match(line)
        if not m or m.group(1) not in LOCAL_ORDER:
            continue
        brace = next((j for j in range(i, min(i + 60, len(lines))) if lines[j] == "{"), None)
        if brace is None:
            continue
        end = body_range(lines, brace)
        # comments are blank here: review_board opens with a paragraph about
        # its own frame, and reading the raw line stops the scan on it
        code = blank_comments("\n".join(lines)).split("\n")
        decls, j = [], brace + 1
        while j < end:
            d = declaration(lines[j].replace("register ", ""))
            if d:
                decls.append((j, d.group(2)))
            elif code[j].strip():
                break
            j += 1
        want = [n for n in LOCAL_ORDER[m.group(1)] if n in [x[1] for x in decls]]
        if not want:
            continue
        at = [k for k, n in decls]
        body = [lines[k] for k in at]
        names = [n for _, n in decls]
        first = [body[names.index(n)] for n in want]
        rest = [b for b, n in zip(body, names) if n not in want]
        for k, line in zip(at, first + rest):
            lines[k] = line
    return "\n".join(lines)


def knr_register_vars(text):
    """Every function in an emitted module, with its register variables back."""
    lines = text.split("\n")
    for i, line in enumerate(lines):
        m = FUNC_MARK.match(line)
        if not m:
            continue
        addr = int(m.group(2), 16)
        got = program_registers(addr)
        if not got or not (got[0] or got[1]):
            continue
        pd, pa = program_register_params(addr)
        for j in range(i, min(i + 60, len(lines))):
            if lines[j] == "{":
                sig = j - 2                  # the blank line the parameters go in
                if (pd or pa) and lines[sig].endswith(")") and lines[sig].count("(") == 1:
                    lines[sig] = mark_params(lines[sig], pd, pa)
                else:
                    pd = pa = 0              # a wrapped signature; leave it alone
                left = mark_registers(lines, j + 1, got[0] - pd, got[1] - pa)
                if any(left):
                    SHORT_OF_LOCALS.append((m.group(1), got[0], got[1], left))
                break
    return "\n".join(lines)


# ---- locals the original did not have
#
# The program frames 173 of these functions smaller than we do, most often by
# exactly two bytes.  The reason is always the same: Ghidra gives a name to a
# value the program kept in a scratch register, so
#
#     other = find_instrument(party_slot);
#     if (other == 0) {
#
# where the original wrote the call inside the test and had no local at all.
# The program's own frame says which: subtract four bytes for every register
# in the entry movem and what is left is the bytes of real stack locals.
#
# Only the plainest case is inlined -- a local assigned once, read once, in the
# very next statement -- because that keeps the order of evaluation exactly as
# it was.  And only as far as the frame requires: the count is an oracle, so
# nothing is inlined once the arithmetic agrees.

# Sizes, so the frame arithmetic can be trusted.  The base types, plus every
# typedef in the header that resolves to one -- BT_INPUT and BOOL16 are shorts,
# and there are eighty more like them.  A local whose type is not in here is a
# struct or something else this cannot size, and a function holding one is left
# alone rather than folded on a guess.
def blank_comments(text):
    """Comments and strings blanked, every line still in its place.

    code_only collapses a comment to one space, which is right for asking
    whether a name is taken and wrong here, where the answer is a line number.
    And a statement can begin with a star -- *(uint *)(..) = 0 is one -- so
    "does this line start like a comment" is not a test that works."""
    text = re.sub(r"/\*.*?\*/", lambda m: re.sub(r"[^\n]", " ", m.group(0)), text, flags=re.S)
    return re.sub(r'"(?:[^"\\\n]|\\.)*"',
                  lambda m: '"%s"' % (" " * (len(m.group(0)) - 2)), text)


SIZE_OF = {"char": 1, "byte": 1, "short": 2, "ushort": 2, "int": 2,
           "long": 4, "uint": 4, "ulong": 4,
           # the two structs that live on a stack: a character record is 100
           # bytes -- Fread and Fwrite move 0x64 of them -- and a directory
           # entry is the 17 bytes read_name_list reads
           "BT_CHARACTER": 100, "BT_DIRENT": 17}
TYPEDEF = re.compile(r"^typedef\s+(?:unsigned\s+|signed\s+)?(\w+)\s+(\w+);", re.M)
# "return 0;" and "goto LAB_1;" parse as a declaration of 0 and of LAB_1
KEYWORD = frozenset("return goto break continue case else do if while switch".split())


def declaration(line):
    """The (type, name) a line declares, or None if it is a statement."""
    m = LOCAL_DECL.match(line)
    return m if m and m.group(1).strip() not in KEYWORD else None
ASSIGN = re.compile(r"^(\s+)(\w+) = (.+);$")


def local_size(ctype):
    """Bytes, or None when the type is one this cannot size."""
    if "*" in ctype:
        return 4
    return SIZE_OF.get(ctype.strip().split()[-1])


def declared_size(m):
    """What one declaration costs, arrays included.

    roll_dice keeps short rolls[200] on its stack -- 400 of the 408 bytes the
    program frames it for.  A parser that cannot see the brackets calls that
    function short of a variable when nothing is missing at all."""
    base = local_size(m.group(1))
    if base is None:
        return None
    for n in DIMENSION.findall(m.group(3) or ""):
        base *= int(n)
    return base


def frame_bytes(sizes):
    """What those locals cost in the frame.

    A one-byte local still takes two: the compiler keeps the next one on an
    even address, and start_detection proves it -- a single byte turns, and a
    frame of two.  Counting the bytes raw called seven functions short of a
    variable that was never missing."""
    return sum(n + (n & 1) for n in sizes)


def body_range(lines, open_brace):
    depth = 0
    for i in range(open_brace, len(lines)):
        depth += lines[i].count("{") - lines[i].count("}")
        if depth == 0:
            return i
    return len(lines)


def next_statement(lines, i, end):
    """The next line that is code rather than a comment or a blank."""
    j = i + 1
    while j < end and (not lines[j].strip() or lines[j].lstrip().startswith(("/*", "*"))
                       or lines[j].rstrip().endswith("*/")):
        j += 1
    return j if j < end else None


def drop_unused(lines, code, start, end, decls):
    """Delete a local nothing reads.  True if one went.

    The decompiler leaves these behind where it could not work out what a slot
    was for -- check_xp_threshold and adventurers_guild_menu each declare an
    `unused` that is exactly that.  A compiler still gives them frame space, so
    they are two bytes of difference each and nothing else."""
    for at, (name, _) in list(decls.items()):
        word = re.compile(r"\b%s\b" % re.escape(name))
        if any(word.search(code[i]) for i in range(start, end) if i != at):
            continue
        del lines[at]
        return True
    return False


def inline_one(lines, code, start, end, decls):
    """Fold away one single-use temporary.  True if one went."""
    for at, (name, _) in list(decls.items()):
        # occurrences, not lines: one line can hold three of them, and one of
        # those can be an assignment, which is how (call()) = x got written once
        word = re.compile(r"\b%s\b" % re.escape(name))
        hits = [(i, len(word.findall(code[i]))) for i in range(start, end)
                if i != at and word.search(code[i])]
        if len(hits) != 2 or sum(n for _, n in hits) != 2:
            continue
        a, b = hits[0][0], hits[1][0]
        if written_to(name).search(code[b]):
            continue                      # the second one is written, not read
        m = ASSIGN.match(code[a]) and ASSIGN.match(lines[a])
        if not m or m.group(2) != name or re.search(r"\b%s\b" % re.escape(name), m.group(3)):
            continue
        if next_statement(lines, a, end) != b:
            continue
        lines[b] = re.sub(r"\b%s\b" % re.escape(name), "(%s)" % m.group(3), lines[b])
        del lines[a]
        del lines[at]
        return True
    return False


def inline_comma(lines, code, start, end, decls):
    """Fold (x = f(), x == 0) back to (f() == 0).

    The decompiler writes a call inside a condition as an assignment and a
    comma, because it has given the answer a name.  Only where the expression
    does not mention the name itself -- (at = at + -1, out[at]) is a
    pre-decrement and means something else."""
    for at, (name, _) in list(decls.items()):
        word = re.compile(r"\b%s\b" % re.escape(name))
        hits = [i for i in range(start, end) if i != at and word.search(code[i])]
        for a in hits:
            m = re.search(r"\(%s = ((?:[^,;()]|\([^()]*\))+?), " % re.escape(name),
                          lines[a])
            if not m or word.search(m.group(1)):
                continue
            rest = lines[a][m.end():]
            if len(word.findall(rest)) != 1 or written_to(name).search(rest):
                continue
            later = [i for i in hits if i > a]
            if later:
                nm = ASSIGN.match(lines[later[0]])
                if not nm or nm.group(2) != name:
                    continue
            lines[a] = (lines[a][:m.start()] + "("
                        + word.sub("(%s)" % m.group(1), rest))
            return True
    return False


def written_to(name):
    """A pattern for the name being assigned, compound-assigned or stepped.

    Plain = is not enough: rating += 2 both reads and writes, and folding the
    call into it gives (calc_hit_rating(...)) += 2, which is not an lvalue."""
    n = re.escape(name)
    return re.compile(r"\b%s\b\s*(?:[-+*/|&^%%<>]*=[^=]|\+\+|--)|(?:\+\+|--)\s*\b%s\b" % (n, n))


def inline_pair(lines, code, start, end, decls):
    """Fold one assignment and the read that follows it, even where the name is
    used again later.

    inline_one wants the whole variable to have two occurrences, which is the
    safe case and also the rare one: spidergod_statue_special reuses `result`
    for forty-two of them, every one an independent call-then-test.  Each pair
    can go on its own terms, and the declaration follows once they all have.

    The read has to be the very next statement and at the same indentation, so
    an assignment at the end of a branch is never folded into the statement
    after the brace; and the next mention after it has to be another
    assignment, or the value would still be wanted."""
    for at, (name, _) in list(decls.items()):
        word = re.compile(r"\b%s\b" % re.escape(name))
        written = written_to(name)
        hits = [i for i in range(start, end) if i != at and word.search(code[i])]
        for a in hits:
            m = ASSIGN.match(lines[a])
            if not m or m.group(2) != name or word.search(m.group(3)):
                continue
            if len(word.findall(code[a])) != 1:
                continue
            b = next_statement(lines, a, end)
            if b is None or b not in hits or len(word.findall(code[b])) != 1:
                continue
            if written.search(code[b]):
                continue
            if len(lines[a]) - len(lines[a].lstrip()) != len(lines[b]) - len(lines[b].lstrip()):
                continue
            later = [i for i in hits if i > b]
            if later:
                nm = ASSIGN.match(lines[later[0]])
                if not nm or nm.group(2) != name:
                    continue
            lines[b] = word.sub("(%s)" % m.group(3), lines[b])
            del lines[a]
            return True
    return False


def knr_inline_temps(text):
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        m = FUNC_MARK.match(lines[i])
        if not m:
            i += 1
            continue
        got = program_registers(int(m.group(2), 16))
        if got is None:
            got = program_stack_only(int(m.group(2), 16))
        if got is None:
            i += 1
            continue
        target = got[2]
        brace = next((j for j in range(i, min(i + 60, len(lines))) if lines[j] == "{"), None)
        if brace is None:
            i += 1
            continue
        end = body_range(lines, brace)
        while True:
            code = blank_comments("\n".join(lines)).split("\n")
            decls, j = {}, brace + 1
            while j < end:
                d = declaration(lines[j].replace("register ", ""))
                if d:
                    if "register" not in lines[j]:
                        decls[j] = (d.group(2), d)
                elif code[j].strip():   # a comment between declarations is
                    break               # not the end of them
                j += 1
            sizes = [declared_size(d) for _, d in decls.values()]
            if None in sizes:        # something here cannot be sized; do not guess
                break
            if frame_bytes(sizes) <= target:
                break
            if not (drop_unused(lines, code, brace + 1, end, decls)
                    or inline_one(lines, code, brace + 1, end, decls)
                    or inline_pair(lines, code, brace + 1, end, decls)
                    or inline_comma(lines, code, brace + 1, end, decls)):
                break
            end = body_range(lines, brace)
        i = end
    return "\n".join(lines)


def program_stack_only(addr):
    """(0, 0, stack bytes) for a function that saves no registers."""
    f = ACACHE / ("%08x.s" % addr)
    if not f.exists():
        return None
    link = LINK_ENTRY.search(f.read_text())
    if not link:
        m = re.search(r"link\.w A6,(0x0|0)\s", f.read_text())
        return (0, 0, 0) if m else None
    return 0, 0, int(link.group(1), 0)


# ---- arguments, at the width the callee expects
#
# ANSI converts an argument to the declared parameter type; K&R has no
# prototypes and cannot, so the caller has to say it.  Write
#
#     huffman_decompress(g_pChant_data, 27000)
#
# in K&R and 27000 goes on the stack as a 16-bit int, while the callee reads a
# long.  The program pushes move.l #27000, so the original source said so --
# 27000L, or a cast.  Without this the K&R sources are not merely different
# from the program, they are wrong.
#
# Only the four-byte integer parameters need it.  A pointer argument is already
# four bytes and a char or short argument is promoted to int, which is the two
# bytes a short parameter wants.
#
# This fixed 8 of the 15 places where an operand width differed from the program
# and 6 of the 11 where a call was passed the wrong bytes.  What it does not
# reach, and tools/audit_c.py names, is two kinds of thing:
#
#   * an index computed in 16 bits that the program computes in 32, as in
#     add_monster_to_group, where movea.l D0,A3 takes the whole muls.w product
#     and we truncate.  The original wrote the cast on the subscript.
#   * a call given fewer arguments than the program passes.  play_song_tune
#     reads only its first parameter, but every caller pushes two, which K&R
#     allows and Ghidra dropped.  Putting them back means reading each call
#     site off the disassembly, not a rule.

WIDE_PARAM = ("long", "ulong", "uint")
DECLARED = re.compile(r"^[A-Za-z_][\w ]*?\**\s*(\w+)\(([^;()]*)\);", re.M)
MACRO = re.compile(r"^#define (\w+)\(", re.M)


def wide_params(header):
    """{function: [indices of its four-byte integer parameters]} from the ANSI header."""
    macros = set(MACRO.findall(header))
    out = {}
    for name, args in DECLARED.findall(header):
        if name in macros or "..." in args:
            continue
        wide = [i for i, a in enumerate(args.split(","))
                if "*" not in a and a.strip().split()[0] in WIDE_PARAM]
        if wide:
            out[name] = wide
    return out


def call_args(text, at):
    """Split the argument list starting at the open paren; returns spans."""
    depth, start, spans = 0, at + 1, []
    i = at
    while i < len(text):
        c = text[i]
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
            if depth == 0:
                spans.append((start, i))
                return spans, i
        elif c == "," and depth == 1:
            spans.append((start, i))
            start = i + 1
        elif c in "\"'":
            i += 1
            while i < len(text) and text[i] != c:
                i += 2 if text[i] == "\\" else 1
        i += 1
    return None, at


def widen_arguments(text, wide):
    """Cast every argument whose parameter is a long to long."""
    for name, idxs in wide.items():
        out, pos = [], 0
        pat = re.compile(r"\b%s\s*\(" % re.escape(name))
        while True:
            m = pat.search(text, pos)
            if not m:
                break
            # A definition begins its line -- "void f(long value)" starts at
            # column zero, return type and all.  A call is inside a body and so
            # is indented.  Casting a parameter list is nonsense.
            bol = text.rfind("\n", 0, m.start()) + 1
            if bol < len(text) and text[bol] not in " \t":
                pos = m.end()
                continue
            spans, close = call_args(text, m.end() - 1)
            if not spans:
                pos = m.end()
                continue
            edits = []
            for i in idxs:
                if i >= len(spans):
                    continue
                a, b = spans[i]
                arg = text[a:b].strip()
                if not arg or arg.startswith("(long)"):
                    continue
                edits.append((a, b, "(long)(%s)" % arg if not re.match(r"^[\w.]+$", arg)
                              else "(long)%s" % arg))
            for a, b, rep in reversed(edits):
                text = text[:a] + rep + text[b:]
            pos = m.end()
        # text changed under us; the loop above already walked it once
    return text


def knr_param_name(decl):
    """The identifier a parameter declaration declares.

    Array parameters lose their brackets first, so `byte pBuf[]` gives pBuf
    rather than nothing."""
    d = re.sub(r"\[[^\]]*\]\s*$", "", decl.strip())
    m = re.search(r"(\w+)\s*$", d)
    assert m, "no name in parameter %r" % decl
    return m.group(1)


def knr_definition(line):
    """Old-style a definition's parameter list.  Returns the lines to emit."""
    o = line.index("(")
    head, inside = line[:o], line[o + 1:-1]
    params = [p.strip() for p in inside.split(",") if p.strip()]
    if params == ["void"]:
        params = []
    names = ", ".join(knr_param_name(p) for p in params)
    return ["%s(%s)" % (head, names)] + ["%s;" % p for p in params]


def to_knr(text):
    """An emitted .c file, as Mark Williams C will take it.

    A definition is a line at column zero ending in ')' with a blank line and
    an opening brace under it, which is the shape everything here is written
    in.  The blank line goes: the parameter declarations stand there instead."""
    text = QUALIFIER.sub("", knr_enums(VOID_STAR.sub(r"char\1*", text)))
    text = HEX_ESCAPE.sub(lambda m: "\\%03o" % int(m.group(1), 16), text)
    text = knr_rename_reserved(U_SUFFIX.sub(r"\1\2", text))
    text = TRAILING_COMMA.sub(r"\1", WIDE_LITERAL.sub("", text))
    text = FNPTR_CALL.sub(r"(*\1", knr_array_address(text))
    text = order_locals(knr_inline_temps(knr_register_vars(text)))
    text = widen_arguments(text, WIDE_ARGS)
    lines, out, i = text.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        if (line[:1].strip() and not line[0] in "#/*" and "(" in line
                and "(*" not in line):
            j, joined = i, line              # draw_dungeon_view wraps its five
            while joined.count("(") > joined.count(")") and j + 1 < len(lines):
                j += 1
                joined = joined.rstrip() + " " + lines[j].strip()
            if (joined.endswith(")") and j + 2 < len(lines)
                    and lines[j + 1] == "" and lines[j + 2] == "{"):
                out += knr_definition(joined)
                out.append("{")
                i = j + 3
                continue
        out.append(line)
        i += 1
    return "\n".join(out)


PROTOTYPE = re.compile(r"^[A-Za-z_][^;]*\([^()]*\)\s*;")
# A trap macro names its own opcode -- #define Malloc(a) gemdos(Malloc, ...) --
# and a 1986 preprocessor has no rule against expanding a macro inside its own
# expansion, so it sees Malloc with no arguments and stops.  ANSI added that
# rule; 2.1.7 follows it and 1.0.4 does not.  The opcode goes in as its number.
TRAP_MACRO = re.compile(r"^#define (\w+)\(([^)]*)\) (gemdos|bios|xbios)\(\1(.*)$", re.M)


def knr_trap_macros(text, codes):
    def repl(m):
        return "#define %s(%s) %s(%d%s" % (m.group(1), m.group(2), m.group(3),
                                           codes[m.group(1)], m.group(4))
    return TRAP_MACRO.sub(lambda m: repl(m) if m.group(1) in codes else m.group(0), text)


def knr_header(text):
    """bt.h, the same way: every prototype loses its parameters.

    Macros are left alone -- the vector-table ones are (*(char * volatile *)0)
    and the trap ones put casts where they cannot be left out, and neither is a
    prototype."""
    codes = dict((n, int(c)) for n, c in
                 re.findall(r"^    (\w+)\s+= (\d+),?\s*$", text, re.M))
    out = []
    head = knr_rename_reserved(U_SUFFIX.sub(r"\1\2",
           HEX_ESCAPE.sub(lambda m: "\\%03o" % int(m.group(1), 16),
                          QUALIFIER.sub("", knr_trap_macros(knr_enums(text), codes)))))
    for line in head.split("\n"):
        if (line[:1].strip() and not line.startswith("#") and "(*" not in line
                and PROTOTYPE.match(line)):
            line = re.sub(r"\([^()]*\)\s*;", "();", line, count=1)
        out.append(VOID_STAR.sub(r"char\1*", line))
    return "\n".join(out)


def write_knr():
    """A K&R copy of what main() just wrote, in knr/.

    The .s modules are not copied: they are GNU as syntax, they are already
    checked instruction for instruction by make verify, and Mark Williams' own
    assembler spells things differently."""
    KNR.mkdir(exist_ok=True)
    ansi = (INC / "bt.h").read_text()
    WIDE_ARGS.update(wide_params(ansi))
    head = knr_header(ansi)
    # a typedef of a typedef: BOOL8 is a byte is a char, and all three have to
    # resolve or the functions using them cannot be sized and are left alone
    chain = dict((n, b) for b, n in TYPEDEF.findall(head))
    for _ in range(len(chain)):
        for n, b in chain.items():
            if n not in SIZE_OF and b in SIZE_OF:
                SIZE_OF[n] = SIZE_OF[b]
    ARRAYS.update(ARRAY_DECL.findall(head))       # what &name must not be taken of
    (KNR / "bt.h").write_text(head)
    n = 0
    for f in sorted(SRC.glob("*.c")):
        (KNR / f.name).write_text(to_knr(f.read_text()))
        n += 1
    print("  %-14s %3d C modules and bt.h, K&R, in %s/" % ("knr", n, KNR.name))
    if SHORT_OF_LOCALS:
        print("  %-14s %3d functions want more register variables than they have"
              " locals to give" % ("", len(SHORT_OF_LOCALS)))
        for name, nd, na, left in SHORT_OF_LOCALS[:5]:
            print("      %-28s wanted %d value %d address, %d and %d unplaced"
                  % (name, nd, na, left[0], left[1]))


if __name__ == "__main__":
    # --knr-only writes knr/ from src/ as it stands.  gen_data.py rewrites
    # globals.c after this runs, so the K&R copy has to be taken afterwards or
    # it is a globals.c behind -- which is invisible until a global changes
    # shape, and then it is a conflicting declaration.
    if "--knr-only" in sys.argv:
        write_knr()
    else:
        main()
        if "--knr" in sys.argv:
            write_knr()
