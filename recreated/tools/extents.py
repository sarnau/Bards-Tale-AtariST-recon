#!/usr/bin/env python3
"""Where each function ends.

The database gives every function's first instruction and the listing gives all
the rest, but not how long the last one is, and that is what separates code from
the data lying between functions.  One disassembly of the bytes at the last
instruction settles it.  The answer is cached, because it does not change.
"""
import sys, json, re, subprocess, tempfile, pathlib

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_c

CACHE = pathlib.Path(__file__).resolve().parents[1] / ".cache" / "extents.json"


def compute():
    data = gen_c.relocated()
    out = {}
    for addr, name, _ in gen_c.load_functions():
        listing = gen_c.ACACHE / ("%08x.s" % addr)
        last = addr
        for line in listing.read_text().splitlines():
            if ": " in line:
                last = int(line.split(": ", 1)[0], 16)
        blob = gen_c.read_at(data, last, 12)
        with tempfile.NamedTemporaryFile(suffix=".bin", delete=False) as f:
            f.write(blob)
            path = f.name
        text = subprocess.run(["m68k-elf-objdump", "-D", "-b", "binary",
                               "-m", "m68k", path], capture_output=True,
                              text=True).stdout
        pathlib.Path(path).unlink()
        n = 0
        for line in text.splitlines():
            m = re.match(r"^\s*0:\s+((?:[0-9a-f]{4} )+)", line)
            if m:
                n = len(m.group(1).split())* 2
                break
        out[name] = [addr, last + (n or 2)]
    return out


def load():
    if CACHE.exists():
        return json.loads(CACHE.read_text())
    out = compute()
    CACHE.write_text(json.dumps(out))
    return out


if __name__ == "__main__":
    e = load()
    print("%d functions, text covered %d bytes"
          % (len(e), sum(b - a for a, b in e.values())))


RETURNS = ("rts", "rte", "jmp", "bra", "rtr")


def claimed_gaps():
    """Gaps that belong to the routine in front of them.

    Four of the library's long-arithmetic routines jump away to a shared core
    and continue in a tail past it, and linea_init runs straight on into one.
    The database ends each function at the jump, so those tails belong to no
    function at all -- and without them the routines return into whatever
    happens to follow.

    A gap is claimed when the routine before it does not end in a return or an
    unconditional jump, or when one of its instructions points into the gap.
    """
    import gen_c
    ext = load()
    names = {a for a, _, _ in gen_c.load_functions()}
    names |= {a for a, _, _, _, _ in gen_c.load_globals()}
    bounds = sorted(names)

    out = {}
    for name, (start, end) in sorted(ext.items(), key=lambda kv: kv[1][0]):
        nxt = next((a for a in bounds if a > end), None)
        if nxt is None or nxt <= end:
            continue
        if any(start < a < nxt for a in names):
            continue
        rows = []
        for line in (gen_c.ACACHE / ("%08x.s" % start)).read_text().splitlines():
            if ": " in line:
                at, ins = line.split(": ", 1)
                rows.append((int(at, 16), ins.strip()))
        if not rows:
            continue
        falls = not rows[-1][1].split(".")[0].split()[0].startswith(RETURNS)

        targets = set()
        for at, ins in rows:
            for t in re.findall(r"\b0x([0-9a-f]{8})\b", ins):
                targets.add(int(t, 16))
            # (d,PC) is a displacement from the extension word, not an address
            for d in re.findall(r"\((0x[0-9a-f]+|-?\d+),PC\)", ins):
                targets.add(at + 2 + int(d, 16 if d.startswith("0x") else 10))
        points = any(end <= t < nxt for t in targets)
        if falls or points:
            out[start] = (end, tail_end(end, nxt))
    return out


def tail_end(lo, hi):
    """Where the continuation stops being code.

    A tail runs as far as the instructions reach and no further.  vbl_isr's is
    a single rte, and the four bytes after it are where install_interrupts
    saves the old vector -- data, not instructions, and disassembling them
    wrecks both.  So the instructions are walked: fall through, follow the
    branches that stay inside the gap, and stop at a return.
    """
    import gen_c, gapcode
    rows = gapcode.listing(gen_c.relocated(), lo, hi, lambda v: None)
    if not rows:
        return hi
    index = {r[0]: i for i, r in enumerate(rows)}
    seen, queue = set(), [0]
    while queue:
        i = queue.pop()
        if i in seen or i >= len(rows):
            continue
        seen.add(i)
        word = rows[i][1].replace("\t", " ").split()
        mnem = word[0].split(".")[0].rstrip("s") if word else ""
        target = None
        for t in re.findall(r"(?:\b0x|\.L)([0-9a-fA-F]{4,8})\b", rows[i][1]):
            if int(t, 16) in index:
                target = index[int(t, 16)]
        if target is not None:
            queue.append(target)
        if mnem.startswith(("rts", "rte", "rtr", "jmp", "bra")):
            continue
        queue.append(i + 1)
    last = max(seen)
    return rows[last + 1][0] if last + 1 < len(rows) else hi


def patched_slots():
    """Addresses the program stores into that land inside an instruction.

    Two of the handlers end in a jump whose target is filled in at run time:
    install_interrupts stores the old VBL vector into vbl_isr's final jmp, and
    install_critical_handler does the same with the critical-error one.  The
    word being written is in the middle of an instruction, so it needs a name,
    and the instruction has to be emitted as words rather than as an
    instruction.
    """
    import gen_c
    ext = load()
    starts = {a for a, _, _ in gen_c.load_functions()}
    tails = claimed_gaps()

    # every instruction boundary in the program
    bounds = set()
    for addr in starts:
        for line in (gen_c.ACACHE / ("%08x.s" % addr)).read_text().splitlines():
            if ": " in line:
                bounds.add(int(line.split(": ", 1)[0], 16))
    for lo, hi in tails.values():
        bounds.add(lo)

    refs = set()
    for addr in starts:
        for t in re.findall(r"\b0x([0-9a-f]{8})\b",
                            (gen_c.ACACHE / ("%08x.s" % addr)).read_text()):
            refs.add(int(t, 16))

    out = set()
    for r in refs:
        if r in bounds or r in starts or not (0x10000 <= r < 0x2B3F6):
            continue
        # inside some routine's code, and not at an instruction boundary
        if any(lo <= r < hi for lo, hi in ext.values()) or \
           any(lo <= r < hi for lo, hi in tails.values()):
            out.add(r)
    return out
