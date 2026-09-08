#!/usr/bin/env python3
"""Check the K&R sources against the program, the way verify_asm checks the .s.

The comparison is between what Mark Williams C makes of knr/ and what the
program actually contains.  Both sides are normalised to the same spelling
first, because they are written differently:

    program   move.w D0w,(-0x2,A6)      movem.l {  D7 A5},(SP)
    compiler  move   d0, -2(a6)         movem.l $8320, (a7)

Sizes go, because the program's disassembly carries them and the compiler's
source often does not.  Immediates become decimal.  Anything that is an
address -- a symbol on one side, a linked address on the other -- becomes G,
and a branch target becomes L, since neither can agree until the thing is
linked.  What is left is the instruction and its registers, which is the part
that has to match.

Usage: verify_c.py <directory of .s files the ST compiler wrote>
"""
import re, sys, pathlib, collections

ROOT = pathlib.Path(__file__).resolve().parents[1]
ACACHE = ROOT / ".cache_asm"
FUNCS = ROOT.parent / "extracted" / "symbols" / "functions.txt"

REGS = re.compile(r"\b([da])([0-7])[wbl]?\b", re.I)

# Two spellings of one instruction.  bcc and bhs are the same opcode, and so
# are bcs and blo; which one a disassembler prints says nothing about the code.
ALIAS = {"bhs": "bcc", "blo": "bcs", "bhi": "bhi", "movea": "move", "adda": "add",
         "suba": "sub", "cmpa": "cmp", "moveq": "moveq"}


LINK_NAMES = {
    # The names the linker sees.  Three reasons a name is here.
    #
    # One: MWC appends '_' to every C identifier and its ld keeps only the
    # first 16 characters, so a name has to be unique within fifteen.  These
    # were not -- g_monster_group_count and g_monster_group_type were both
    # g_monster_group_.  ctrl_cnts USED to be here too, on the grounds that it
    # "collided with a real symbol in LIBAES's crystal.o" -- but that collision
    # is the design: header.o declares ctrl_cnts_ undefined and crystal.o
    # defines it, and the table is the archive's, not ours.  See
    # FROM_ARCHIVE_GLOBALS.
    #
    # Two: the VDI arrays.  LIBVDI's modules reach for contrl/intin/intout/
    # ptsin/ptsout by those names, and the program's own arrays are the ones
    # they mean, so ours answer to them.
    # Three: the AES parameter block, which is the same thing one level up.
    # LIBAES's header.o defines c/control/global/int_in/int_out/addr_in/
    # addr_out itself, as commons, and every binding in the archive fills them
    # in before calling crystal.  Declared under our own names as well they
    # are allocated twice -- the link came out 260 bytes of bss over the
    # program with the whole block sitting in it a second time, unreferenced.
    # gl_apid and ad_c need no entry: those two we already spell the
    # archive's way, which is why they are the only bss the program shares
    # with the archive that came out at the right address.
    "vdi_intin":                "intin",
    "vdi_ptsin":                "ptsin",
    "vdi_ptsout":               "ptsout",
    "aes_pblock":               "c",
    "aes_control":              "control",
    "aes_global":               "global",
    "aes_int_in":               "int_in",
    "aes_int_out":              "int_out",
    "aes_addr_in":              "addr_in",
    "aes_addr_out":             "addr_out",
    "chain_prev_handler_a":     "chain_prev_hnd_a",
    "chain_prev_handler_b":     "chain_prev_hnd_b",
    "g_ahead_wall_src_dx":      "g_ahead_wall_dx",
    "clear_requester_body":     "clear_req_body",
    "g_side_wall_src_dx":       "g_side_wall_dx",
    "g_dungeon_palette":        "g_dungeon_pal",
    "g_dungeon_palette_ptr":    "g_dungeon_palptr",
    "g_item_type_name_ptrs":    "g_item_type_ptrs",
    "g_item_type_name_strings": "g_item_type_strs",
    "g_monster_group_count":    "g_mgroup_count",
    "g_monster_group_id":       "g_mgroup_id",
    "g_score_t0_loop_p0":       "g_sc_t0_loop_p0",
    "g_score_t0_loop_p1":       "g_sc_t0_loop_p1",
    "g_score_t0_loop_p2":       "g_sc_t0_loop_p2",
    "g_score_t0_loop_p3":       "g_sc_t0_loop_p3",
    "g_score_t0_once_p0":       "g_sc_t0_once_p0",
    "g_score_t0_once_p1":       "g_sc_t0_once_p1",
    "g_score_t0_once_p2":       "g_sc_t0_once_p2",
    "g_score_t0_once_p3":       "g_sc_t0_once_p3",
    "g_score_t1_loop_p0":       "g_sc_t1_loop_p0",
    "g_score_t1_loop_p1":       "g_sc_t1_loop_p1",
    "g_score_t1_loop_p2":       "g_sc_t1_loop_p2",
    "g_score_t1_loop_p3":       "g_sc_t1_loop_p3",
    "g_score_t1_once_p0":       "g_sc_t1_once_p0",
    "g_score_t1_once_p1":       "g_sc_t1_once_p1",
    "g_score_t1_once_p2":       "g_sc_t1_once_p2",
    "g_score_t1_once_p3":       "g_sc_t1_once_p3",
    "g_score_t2_loop_p0":       "g_sc_t2_loop_p0",
    "g_score_t2_loop_p1":       "g_sc_t2_loop_p1",
    "g_score_t2_loop_p2":       "g_sc_t2_loop_p2",
    "g_score_t2_loop_p3":       "g_sc_t2_loop_p3",
    "g_score_t2_once_p0":       "g_sc_t2_once_p0",
    "g_score_t2_once_p1":       "g_sc_t2_once_p1",
    "g_score_t2_once_p2":       "g_sc_t2_once_p2",
    "g_score_t2_once_p3":       "g_sc_t2_once_p3",
    "g_score_t3_loop_p0":       "g_sc_t3_loop_p0",
    "g_score_t3_loop_p1":       "g_sc_t3_loop_p1",
    "g_score_t3_loop_p2":       "g_sc_t3_loop_p2",
    "g_score_t3_loop_p3":       "g_sc_t3_loop_p3",
    "g_score_t3_once_p0":       "g_sc_t3_once_p0",
    "g_score_t3_once_p1":       "g_sc_t3_once_p1",
    "g_score_t3_once_p2":       "g_sc_t3_once_p2",
    "g_score_t3_once_p3":       "g_sc_t3_once_p3",
    "g_score_t4_loop_p0":       "g_sc_t4_loop_p0",
    "g_score_t4_loop_p1":       "g_sc_t4_loop_p1",
    "g_score_t4_loop_p2":       "g_sc_t4_loop_p2",
    "g_score_t4_loop_p3":       "g_sc_t4_loop_p3",
    "g_score_t4_once_p0":       "g_sc_t4_once_p0",
    "g_score_t4_once_p1":       "g_sc_t4_once_p1",
    "g_score_t4_once_p2":       "g_sc_t4_once_p2",
    "g_score_t4_once_p3":       "g_sc_t4_once_p3",
    "g_score_t5_loop_p0":       "g_sc_t5_loop_p0",
    "g_score_t5_loop_p1":       "g_sc_t5_loop_p1",
    "g_score_t5_loop_p2":       "g_sc_t5_loop_p2",
    "g_score_t5_loop_p3":       "g_sc_t5_loop_p3",
    "g_score_t5_once_p0":       "g_sc_t5_once_p0",
    "g_score_t5_once_p1":       "g_sc_t5_once_p1",
    "g_score_t5_once_p2":       "g_sc_t5_once_p2",
    "g_score_t5_once_p3":       "g_sc_t5_once_p3",
    "redraw_status_area":       "redraw_status",
    "redraw_status_area2":      "redraw_status2",
}


def addresses():
    out = {}
    for line in FUNCS.read_text().splitlines():
        p = line.split(None, 2)
        if len(p) >= 2 and len(p[0]) == 8:
            try:
                a = int(p[0], 16)
            except ValueError:
                continue
            out[p[1]] = a
            if p[1] in LINK_NAMES:
                out[LINK_NAMES[p[1]]] = a
    return out


def mask_regs(mask):
    """A movem mask as the register list it stands for, d0..d7 then a0..a7."""
    names = ["d%d" % i for i in range(8)] + ["a%d" % i for i in range(8)]
    return "/".join(n for i, n in enumerate(names) if mask & (1 << i))


# The size is part of the instruction and has to be compared: a byte read where
# the program reads a word is a wrong type, not a spelling.  The program's
# disassembly always carries the suffix; the assembly source leaves it off when
# it means word, so the two only line up once the default is filled in.
BRANCH = set("""bra bsr beq bne bge bgt ble blt bcc bcs bhi bls bmi bpl bvc bvs
                bhs blo""".split())
SIZED = set("""move add sub cmp cmpi addi subi andi ori eori clr tst neg not and or
eor lsl lsr asl asr rol ror addq subq muls mulu divs divu ext link""".split())


def split_op(line):
    m = re.match(r"\s*([a-z]+)(\.[bwls])?\s*(.*)", line.strip().lower())
    if not m:
        return line.strip().lower(), ""
    op = ALIAS.get(m.group(1), m.group(1))
    size = (m.group(2) or "")[1:]
    # A branch's .b/.w/.s is how far it reaches, which the assembler picks; it
    # says nothing about the code and must not count as a difference.
    if op in BRANCH or size == "s":
        size = ""
    if not size and op in SIZED:
        size = "w"                       # what the assembler assumes
    return (op + "." + size if size else op), m.group(3)


def regs(text):
    # \b matters: 0x0002b208 contains an a7 that is not a register, and
    # replacing it turns an address into 0x0002sp08.
    return re.sub(r"\ba7\b", "sp",
                  REGS.sub(lambda m: m.group(1).lower() + m.group(2), text))


def norm_program(line):
    """Ghidra's spelling: move.w D0w,(-0x2,A6) and jsr 0x0002b26a.l"""
    op, rest = split_op(line)
    if op.startswith("movem"):
        m = re.search(r"\{([^}]*)\}", rest)
        return "movem " + "/".join(sorted(x.lower() for x in m.group(1).split())) if m else "movem ?"
    rest = re.sub(r"\((-?0x[0-9a-f]+),(a[0-7]|sp)\)",
                  lambda m: "%d(%s)" % (int(m.group(1), 16), m.group(2)), regs(rest))
    # an immediate that large is an address the linker chose, not a number
    rest = re.sub(r"#(-?0x[0-9a-f]+)",
                  lambda m: "G" if int(m.group(1), 16) >= 0x10000
                  else "#%d" % int(m.group(1), 16), rest)
    # a byte immediate is the same byte either way round: Ghidra writes
    # move.b #-128 where the assembler spells #128
    if op.endswith(".b"):
        rest = re.sub(r"#(-?\d+)",
                      lambda m: "#%d" % (int(m.group(1)) & 0xff), rest)
    rest = re.sub(r"\(0x[0-9a-f]+\)(\.l)?", "G", rest)         # absolute, (0x2ca02).l
    rest = re.sub(r"\b0x[0-9a-f]+\.l\b", "G", rest)
    if (op[0] == "b" and op not in ("bset", "bclr", "btst", "bchg")) or op.startswith("db"):
        rest = re.sub(r"#?\b-?0x[0-9a-f]+\b", "L", rest)      # branch target
    rest = re.sub(r"(^|,)(-?0x[0-9a-f]+)($|,)",                 # bare immediate: moveq
                  lambda m: "%s#%d%s" % (m.group(1), int(m.group(2), 16), m.group(3)), rest)
    rest = re.sub(r"\b0x[0-9a-f]+\b", "G", rest)              # anything left is an address
    return "%s %s" % (op, ",".join(x.strip() for x in rest.split(",")))


def norm_mwc(line):
    """Mark Williams' spelling: move d0, -2(a6) and jsr gemdos_"""
    op, rest = split_op(line)
    if op.startswith("movem"):
        m = re.search(r"[$#](\d+)", rest)
        return "movem " + "/".join(sorted(mask_regs(int(m.group(1))).split("/"))) if m else "movem ?"
    rest = regs(rest)
    rest = re.sub(r"\$(-?\d+)", r"#\1", rest)
    # an immediate that large is an address on the program side too
    rest = re.sub(r"#(-?\d+)\b",
                  lambda m: "G" if int(m.group(1)) >= 0x10000 else m.group(0), rest)
    if op in ("asr", "asl", "lsr", "lsl", "asr.w", "asl.w", "lsr.w", "lsl.w", "ror", "rol", "ror.w", "rol.w"):
        rest = re.sub(r"^#1,\s*(-?\d+\(a[0-7]\))$", r"\1", rest.strip())
    rest = re.sub(r"\$0x([0-9a-f]+)", lambda m: "#%d" % int(m.group(1), 16), rest)
    if op.endswith(".b"):
        rest = re.sub(r"#(-?\d+)",
                      lambda m: "#%d" % (int(m.group(1)) & 0xff), rest)
    if op[0] == "b" and op not in ("bset", "bclr", "btst", "bchg"):
        rest = re.sub(r"\bl\d+\b", "L", rest)
    if op in ("jsr", "bsr") and "(a" not in rest:
        rest = "G"          # every call is to a symbol; lrmul has no underscore
    rest = re.sub(r"\$l\d+\b", "G", rest)                 # address of a string literal
    rest = re.sub(r"\$?\b[a-z_][\w]*_(?:\+\d+)?\b", "G", rest)   # symbol, maybe +offset
    rest = re.sub(r"\bl\d+\b", "L" if op.startswith("db") else "G", rest)
    return "%s %s" % (op, ",".join(x.strip() for x in rest.split(",")))


def mwc_functions(path):
    out, cur, name = {}, [], None
    for l in path.read_text(errors="replace").replace("\r", "").splitlines():
        m = re.match(r"^(\w+)_:\s*$", l)
        if m:
            if name:
                out[name] = cur
            name, cur = m.group(1), []
        elif name is not None and l.startswith("\t") and not l.lstrip().startswith((".", "/")):
            cur.append(l)
    if name:
        out[name] = cur
    return out


def main(where):
    addr, tot, exact = addresses(), 0, 0
    first = collections.Counter()
    for f in sorted(pathlib.Path(where).glob("*.s")):
        for name, body in mwc_functions(f).items():
            a = addr.get(name)
            src = ACACHE / ("%08x.s" % a) if a else None
            if not src or not src.exists():
                continue
            P = [norm_program(l.split(":", 1)[1])
                 for l in src.read_text().splitlines() if ":" in l and l.strip()]
            M = [norm_mwc(l) for l in body]
            tot += 1
            if P == M:
                exact += 1
                continue
            i = 0
            while i < min(len(P), len(M)) and P[i] == M[i]:
                i += 1
            first["%s | %s" % (P[i] if i < len(P) else "-", M[i] if i < len(M) else "-")] += 1
    print("%d C functions compared against the program" % tot)
    print("%d match instruction for instruction, operands included (%.0f%%)"
          % (exact, 100.0 * exact / tot if tot else 0))
    print("\nwhere the rest first differ, program on the left:")
    for k, v in first.most_common(12):
        print("  %4d  %s" % (v, k))


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else ".")
