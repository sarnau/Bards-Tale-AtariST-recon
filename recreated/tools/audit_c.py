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
                out.append((d.group(2), d.group(1)))
        elif lines[j].strip() and not lines[j].startswith("   "):
            break
        j += 1
    return out


def main():
    load_sizes()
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
            got = g.program_registers(at) or g.program_stack_only(at)
            if got is None:
                continue
            brace = next((j for j in range(i, min(i + 60, len(lines))) if lines[j] == "{"), None)
            if brace is None:
                continue
            end = g.body_range(lines, brace)
            decls = locals_of(lines, code, brace, end)
            sizes = [g.local_size(t) for _, t in decls]
            if None in sizes:
                kinds["a local this cannot size"] += 1
                named["unsized"].append(m.group(1))
                continue
            have, target = sum(sizes), got[2]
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
            if sum(g.local_size(t) for (n, t) in decls if n in once) >= have - target:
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
    for k in ("missing", "foldable", "unsized"):
        if named[k]:
            print("\n%s:\n  %s" % (k, ", ".join(sorted(named[k]))))


if __name__ == "__main__":
    main()
