#!/usr/bin/env python3
"""Disassemble the code the database left between functions.

Four of the library's routines end in a jump and continue a few bytes later,
past the routine they jump to -- _ldiv, _lmul, _lrem and _ulmul all hand off to
a shared core and come back to a tail that Ghidra never attached to a function.
linea_init falls straight through into one as well.

The database has no function covering those bytes, so they are disassembled here
instead, and the absolute addresses in them are put back as symbols the same way
everything else is.  Leaving them out is not an option: the tails are where the
routines return from, and without them _ulmul jumps into whatever follows.
"""
import re, subprocess, tempfile, pathlib


def listing(image, lo, hi, resolve, raw=False, marks=()):
    """[(address, gas source, label)] for the bytes in [lo, hi)."""
    import gen_c
    with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
        f.write(gen_c.read_at(image, lo, hi - lo))
        path = f.name
    text = subprocess.run(["m68k-elf-objdump", "-D", "-b", "binary", "-m", "m68k",
                           "-M", "m68000", "--adjust-vma=0x%x" % lo, path],
                          capture_output=True, text=True).stdout
    pathlib.Path(path).unlink()

    rows, raw_words, size = [], {}, {}
    for line in text.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{4} )+)\s*\t(.*)$", line)
        if m:
            words = [int(w, 16) for w in m.group(2).split()]
            at = int(m.group(1), 16)
            raw_words[at] = words
            size[at] = len(words) * 2
            rows.append([at, re.sub(r"\s+", " ", m.group(3)).strip(), words[0]])

    # A Line-A opcode is not an instruction any assembler will take, and objdump
    # reads it as something from a later 68000 that never existed on an ST.  Put
    # the word back as a word; that is what the original is.
    for i, (addr, ins, word) in enumerate(rows):
        if (word & 0xF000) in (0xA000, 0xF000):
            rows = rows[:i] + [[addr, ".short\t0x%04x\t| Line-A" % word, word]]
            if addr + 2 < hi:
                rows += listing(image, addr + 2, hi, resolve, raw=True)
            break
    rows = [r[:2] for r in rows]

    own = {a for a, _ in rows}
    local = {}
    for _, ins in rows:
        for t in re.findall(r"(?:0x|\b)([0-9a-f]{4,8})\b", ins):
            try:
                v = int(t, 16)
            except ValueError:
                continue
            if v in own:
                local[v] = ".L%08X" % v

    def sub(mo):
        v = int(mo.group(1), 16)
        if v in local:
            return local[v]
        name = resolve(v)
        # spell out the size, or GNU as picks absolute short for a symbol it
        # has not seen and the instruction comes out two bytes shorter
        return name + ":l" if name else mo.group(0)

    if raw:
        return [[a, i, None] for a, i in rows]

    out = []
    for addr, ins in rows:
        # An instruction whose operand the program patches at run time cannot be
        # written as an instruction: something else has to be able to name the
        # word it writes into.  vbl_isr ends in a jmp that install_interrupts
        # aims by storing the old vector into its address field.
        inside = sorted(m for m in marks if addr < m < addr + size.get(addr, 2))
        if inside:
            words = raw_words[addr]
            for k, w in enumerate(words):
                at = addr + k * 2
                if at in inside:
                    out.append((at, None, ".L%08X" % at))
                out.append((at, ".short\t0x%04x" % w, None))
            continue
        # objdump writes an absolute operand as a bare hex number
        ins = re.sub(r"(?<![\w.])(?:0x)?([0-9a-f]{4,8})\b(?![:\]])", sub, ins)
        ins = re.sub(r"^(\S+)\s+", r"\1\t", ins, count=1)
        out.append((addr, ins, local.get(addr)))
    return out
