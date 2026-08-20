#!/usr/bin/env python3
"""Ghidra's Motorola listing, turned into something GNU as accepts.

Ghidra prints operands the way a Motorola manual does -- (0x4,SP), (A0)+, a
register with its size glued on -- and GNU as wants percent-prefixed registers,
the displacement in front of the parentheses, and a size on a few instructions
that Ghidra leaves bare.  This is the whole of the difference; nothing here
changes an instruction, only how it is spelled.
"""
import re

REG = re.compile(r"\b([DA][0-7])[wbl]?\b")
SPECIAL = {"SP": "%sp", "SR": "%sr", "CCR": "%ccr", "USP": "%usp", "PC": "%pc"}
# these take a size in GNU as and Ghidra prints them bare
NEEDS_SIZE = {"move", "andi", "ori", "eori", "moveq", "cmpi", "addi", "subi"}


def _regs(text):
    text = REG.sub(lambda m: "%" + m.group(1).lower(), text)
    for k, v in SPECIAL.items():
        text = re.sub(r"\b%s\b" % k, v, text)
    return text


def _movem_list(inner):
    """{  A1 A0 D0} is a register set; GNU as writes it %d0/%a0/%a1."""
    regs = re.findall(r"[DA][0-7]", inner)
    order = sorted(regs, key=lambda r: (r[0], int(r[1])))
    return "/".join("%" + r.lower() for r in order)


def _operand(op, labels):
    op = op.strip()
    m = re.match(r"^\{(.*)\}$", op)
    if m:
        return _movem_list(m.group(1))

    # -(An) and (An)+ survive untouched apart from the register spelling
    # (d,An), (d,An,Xn*s) and (d,PC) move the displacement in front
    def disp(mo):
        parts = [p.strip() for p in mo.group(0)[1:-1].split(",")]
        if len(parts) < 2:
            return mo.group(0)
        d, base = parts[0], parts[1]
        if len(parts) == 2:
            # GNU as drops a zero displacement and shortens the instruction;
            # the original keeps the word, so say the size explicitly.  The
            # indexed form has only a byte there, so it is left alone.
            if re.match(r"^(0x0+|0)$", d):
                d += ":w"
            return "%s(%s)" % (d, base)
        idx = parts[2]
        sz = ".w" if re.match(r"[DA][0-7]w", idx) else ".l"
        idx = re.sub(r"\*0x\d+$", "", idx)
        return "%s(%s,%s%s)" % (d, base, idx, sz)

    op = re.sub(r"\((?:0x[0-9a-fA-F]+|-?\d+),[^()]*?\)(?!\.)", disp, op)
    # an absolute address keeps the size the listing gives it, or GNU as picks
    # the short form for anything that fits and the encoding changes
    op = re.sub(r"\((0x[0-9a-fA-F]+)\)\.([wl])", r"\1:\2", op)
    op = re.sub(r"^(0x[0-9a-fA-F]+)\.([wl])$", r"\1:\2", op)
    op = _regs(op)

    # An absolute address that names something becomes the name.  This has to
    # happen whether or not the listing gave the operand a size, because a bare
    # number would nail the reference to where the original happened to put it,
    # and nothing in this build lands there.
    def named(mo):
        v = int(mo.group(1), 16)
        name = labels(v) if callable(labels) else labels.get(v)
        return name + (mo.group(2) or "") if name else mo.group(0)

    return re.sub(r"\b0x([0-9a-fA-F]{4,8})(:[wl])?", named, op)


def convert(instr, labels, addr=None):
    """One Ghidra instruction line to one GNU as line."""
    parts = instr.split(None, 1)
    mnem = parts[0]
    rest = parts[1] if len(parts) > 1 else ""

    base = mnem.split(".")[0]
    if base in NEEDS_SIZE and "." not in mnem:
        mnem = base + (".l" if base == "moveq" else ".w")

    ops, depth, cur = [], 0, ""
    for ch in rest:
        if ch in "({":
            depth += 1
        elif ch in ")}":
            depth -= 1
        if ch == "," and depth == 0:
            ops.append(cur)
            cur = ""
        else:
            cur += ch
    if cur.strip():
        ops.append(cur)

    # (d,PC) is a displacement from the extension word.  Where the place it
    # reaches has a name, say the name: this build's code is a different size
    # and a number would point at nothing.
    if addr is not None:
        def pcrel(mo):
            d = mo.group(1)
            target = addr + 2 + int(d, 16 if d.startswith("0x") else 10)
            name = labels(target) if callable(labels) else labels.get(target)
            return "%s(%%pc)" % name if name else mo.group(0)
        ops = [re.sub(r"\((0x[0-9a-fA-F]+|-?\d+),PC\)", pcrel, o) for o in ops]
    ops = [_operand(o, labels) for o in ops]
    # A byte-sized immediate still occupies a word, and GNU as writes a negative
    # one into both halves of it.  Give it the unsigned value instead.
    if mnem.endswith(".b") and ops and re.match(r"^#-0x[0-9a-fA-F]+$", ops[0]):
        ops[0] = "#0x%02x" % (int(ops[0][1:], 16) & 0xFF)
    # Ghidra writes moveq's source without the immediate marker
    if base == "moveq" and ops and not ops[0].startswith("#"):
        ops[0] = "#" + ops[0]
    if base == "trap" and ops and not ops[0].startswith("#"):
        ops[0] = "#" + ops[0]
    # link's frame size is an immediate, which the listing leaves unmarked
    if base == "link" and len(ops) == 2 and not ops[1].startswith("#"):
        ops[1] = "#" + ops[1]
    return (mnem + ("\t" + ",".join(ops) if ops else "")).rstrip()
