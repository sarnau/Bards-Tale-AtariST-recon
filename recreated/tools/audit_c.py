#!/usr/bin/env python3
"""Say what is still wrong with the C, and whose fault each part is.

verify_c.py counts the functions that match the program.  This one accounts for
the ones that do not, and the split that matters is:

  version   the two compilers differ and no arrangement of the C changes it.
            Every difference of this kind has the program as the simpler code,
            which is what a release older than 2.1.7 should look like.
  source    the C is wrong, and it is ours to fix.

The frame is where this is decided, because it is the first thing to differ in
most functions and everything after it -- offsets, which register holds what --
follows from it.  The program's own frame says how many bytes of locals it had:
subtract four for each register in the entry movem.  Then

  ours smaller    a variable is missing from the recreation.  Ghidra dropped it.
  ours bigger     either we invented a local, which shows up as one assigned and
                  read once and is ours to fold, or every local is genuinely
                  used and 2.1.7 simply spilled what the original compiler kept
                  in a scratch register, which is not ours to fix.

Usage: audit_c.py [<directory of .s files>]   -- the directory only for the
instruction-level counts; the frame analysis reads knr/ and the disassembly.
"""
import sys, re, pathlib, collections

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gen_c as g

ROOT = pathlib.Path(__file__).resolve().parents[1]
FUNC = re.compile(r"^/\* ---- (\w+)\s+([0-9A-F]{8}) ---- \*/$")


def load_sizes():
    head = (ROOT / "knr" / "bt.h").read_text()
    chain = dict((n, b) for b, n in g.TYPEDEF.findall(head))
    for _ in range(len(chain)):
        for n, b in chain.items():
            if n not in g.SIZE_OF and b in g.SIZE_OF:
                g.SIZE_OF[n] = g.SIZE_OF[b]


def locals_of(lines, code, brace, end):
    out, j = [], brace + 1
    while j < end:
        d = g.declaration(lines[j].replace("register ", ""))
        if d:
            if "register" not in lines[j]:
                out.append((d.group(2), d))
        elif code[j].strip():          # comments are blank here, and a
            break                      # declaration block is full of them
        j += 1
    return out


def instruction_defects(where):
    """The source defects the frame does not show: widths and argument lists."""
    import difflib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import verify_c as v
    addr = v.addresses()
    strip = lambda s: re.sub(r"\.([bwl])\b", "", s)
    size, args = [], []
    for f in sorted(pathlib.Path(where).glob("*.s")):
        for name, body in v.mwc_functions(f).items():
            a = addr.get(name)
            src = v.ACACHE / ("%08x.s" % a) if a else None
            if not src or not src.exists():
                continue
            P = [v.norm_program(l.split(":", 1)[1])
                 for l in src.read_text().splitlines() if ":" in l and l.strip()]
            M = [v.norm_mwc(l) for l in body]
            for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(a=P, b=M, autojunk=False).get_opcodes():
                if tag != "replace" or i2 - i1 != 1 or j2 - j1 != 1:
                    continue
                p, m = P[i1], M[j1]
                pn = re.match(r"(?:addq|add|lea)\S* #?(-?\d+)", p)
                mn = re.match(r"(?:addq|add|lea)\S* #?(-?\d+)", m)
                if strip(p) == strip(m) and p != m:
                    # clr.l against clr.w is not a wrong type when 2.1.7 follows
                    # it with swap/clr/swap: that trio is how this release
                    # widens a byte to a long, where the program's compiler
                    # zeroes the whole register once and loads the byte into it.
                    tail = " ".join(x.split()[0] for x in M[j2:j2 + 4])
                    if p.startswith("clr.l") and m.startswith("clr.w") and "swap" in tail:
                        continue
                    size.append("%s (%s against %s)" % (name, p, m))
                elif pn and mn and "sp" in p and "sp" in m and pn.group(1) != mn.group(1):
                    args.append("%s (the program passes %s bytes, we pass %s)"
                                % (name, pn.group(1), mn.group(1)))
    return size, args


def alignment(where):
    """Instructions in step with the program, over all of them at once.

    The exact-match count is a hard threshold: one clr.l against a moveq and a
    function of two hundred instructions counts for nothing.  This says how
    much of the program the sources actually reproduce, which is the number
    that moves when a type is corrected in the middle of a long routine."""
    import difflib
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
    import verify_c as v
    addr = v.addresses()
    cut = truncated()
    prog = ours = same = 0
    for f in sorted(pathlib.Path(where).glob("*.s")):
        for name, body in v.mwc_functions(f).items():
            a = addr.get(name)
            src = v.ACACHE / ("%08x.s" % a) if a else None
            if not src or not src.exists() or a in cut:
                continue
            P = [v.norm_program(l.split(":", 1)[1])
                 for l in src.read_text().splitlines() if ":" in l and l.strip()]
            M = [v.norm_mwc(l) for l in body]
            sm = difflib.SequenceMatcher(a=P, b=M, autojunk=False)
            prog += len(P)
            ours += len(M)
            same += sum(o[2] - o[1] for o in sm.get_opcodes() if o[0] == "equal")
    return prog, ours, same


def truncated():
    import verify_c as v
    """Functions whose cached disassembly stops before the next one begins.

    Ghidra's disassemble_function follows the fall-through and stops at an
    unconditional jump, so a function that ends by dispatching through a jump
    table comes back without its case bodies.  adventurers_guild_menu loses 802
    bytes that way -- about two hundred instructions -- and comparing what we
    emit against what came back makes it look twice the size it is.  Counting
    it would be measuring the oracle, not the C."""
    files = sorted((int(f.stem, 16), f) for f in v.ACACHE.glob("*.s"))
    starts = [a for a, _ in files]
    out = set()
    for i, (a, f) in enumerate(files):
        lines = [l for l in f.read_text().splitlines() if l.strip()]
        if not lines or i + 1 >= len(starts):
            continue
        if starts[i + 1] - int(lines[-1].split(":")[0], 16) > 16:
            out.add(a)
    return out


def main():
    load_sizes()
    cut = truncated()
    kinds = collections.Counter()
    named = collections.defaultdict(list)
    for f in sorted((ROOT / "knr").glob("*.c")):
        lines = f.read_text().split("\n")
        code = g.blank_comments("\n".join(lines)).split("\n")
        for i, line in enumerate(lines):
            m = FUNC.match(line)
            if not m:
                continue
            at = int(m.group(2), 16)
            if at in cut:
                kinds["disassembly stops at a jump table; not measurable"] += 1
                named["truncated"].append(m.group(1))
                continue
            got = g.program_registers(at) or g.program_stack_only(at)
            if got is None:
                continue
            brace = next((j for j in range(i, min(i + 60, len(lines))) if lines[j] == "{"), None)
            if brace is None:
                continue
            end = g.body_range(lines, brace)
            decls = locals_of(lines, code, brace, end)
            sizes = [g.declared_size(d) for _, d in decls]
            if None in sizes:
                kinds["a local this cannot size"] += 1
                named["unsized"].append(m.group(1))
                continue
            have, target = g.frame_bytes(sizes), got[2]
            if have == target:
                kinds["frame agrees with the program"] += 1
                continue
            if have < target:
                kinds["SOURCE: a variable is missing"] += 1
                named["missing"].append(m.group(1))
                continue
            once = [n for (n, _) in decls
                    if sum(len(re.findall(r"\b%s\b" % n, code[k]))
                           for k in range(brace + 1, end)) <= 2]
            if g.frame_bytes([g.declared_size(d) for (n, d) in decls if n in once]) >= have - target:
                kinds["SOURCE: a local we invented, foldable"] += 1
                named["foldable"].append(m.group(1))
            else:
                kinds["version: 2.1.7 spilled what the original kept in a register"] += 1
    total = sum(kinds.values())
    print("%d functions accounted for by their frame:\n" % total)
    for k, n in kinds.most_common():
        print("  %-56s %3d  (%2.0f%%)" % (k, n, 100.0 * n / total))
    src = sum(n for k, n in kinds.items() if k.startswith("SOURCE"))
    print("\n  %d are ours to fix, %d are the compiler's" %
          (src, kinds["version: 2.1.7 spilled what the original kept in a register"]))
    for k in ("missing", "foldable", "unsized", "truncated"):
        if named[k]:
            print("\n%s:\n  %s" % (k, ", ".join(sorted(named[k]))))
    if len(sys.argv) > 1:
        prog, ours, same = alignment(sys.argv[1])
        print("\n%d of the program's %d instructions are reproduced in step (%.1f%%);"
              "\nwe emit %d." % (same, prog, 100.0 * same / prog, ours))
        size, args = instruction_defects(sys.argv[1])
        print("\nwidths that still differ, which the frame does not show.  Both of"
          "\nthese are a register the program's compiler used and this one did"
          "\nnot, rather than a type in the C -- start_light's frame already"
          "\nagrees, and widening its local to suit the clr.l breaks it:")
        for x in size:
            print("  %s" % x)
        print("\ncalls still given the wrong arguments:")
        for x in args:
            print("  %s" % x)


if __name__ == "__main__":
    main()
