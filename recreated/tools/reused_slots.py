#!/usr/bin/env python3
"""Report locals that hold more than one kind of thing.

The original reused stack slots, and the decompiler follows it, so one
variable often carries two or three unrelated values in turn.  A rename cannot
fix that -- whatever name it gets is wrong for at least one of the uses -- so
these are the places that need splitting, not naming.

What counts as "another kind": assigned from a different function, or from a
different global or struct field, or used as a loop counter as well.  Constants
and plain arithmetic are ignored, because those fit whatever the slot is for.
"""
import re, sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
SKIP = {"Random", "roll_dice"}          # a die roll fits anywhere


def sources(name, body):
    """The kinds of thing assigned to this local, as a set of labels."""
    kinds = set()
    for m in re.finditer(r"\b%s\s*=\s*([^;\n]+)" % re.escape(name), body):
        rhs = m.group(1).strip()
        if re.match(r"^%s\s*[-+]" % re.escape(name), rhs):
            continue                                  # x = x + 1
        # a leading cast, then the name -- and the name is the whole run of
        # word characters, not whatever a greedy prefix leaves behind
        c = re.match(r"^(?:\((?:const |volatile )?[\w ]+\*?\)\s*)?(\w+)\s*\(", rhs)
        if c:
            kinds.add("call:" + c.group(1)); continue
        if re.match(r"^-?\d|^0x|^'", rhs):
            continue                                  # a constant fits anywhere
        g = re.search(r"\b(g_\w+)", rhs)
        if g:
            kinds.add("global:" + g.group(1)); continue
        f = re.findall(r"\.(\w+)\s*$|\.(\w+)\b", rhs)
        if f:
            last = [x for pair in f for x in pair if x][-1:]
            if last:
                kinds.add("field:" + last[0]); continue
        kinds.add("expr")
    if re.search(r"for \(\s*%s\s*=" % re.escape(name), body):
        kinds.add("loop")
    return kinds


def main():
    total = 0
    for path in sorted((ROOT / "src").glob("*.c")):
        if path.name == "globals.c":
            continue
        text = path.read_text()
        rows = []
        for m in re.finditer(r"\n([\w \*]+?)\b(\w+)\(([^;{]*)\)\n\n\{(.*?)\n\}\n", text, re.S):
            fn, body = m.group(2), m.group(4)
            decls, _, rest = body.partition("\n  \n")
            for d in re.finditer(r"^  [\w \*]+?\**(\w+)\s*(?:\[\d+\])?;$", decls, re.M):
                name = d.group(1)
                k = {x for x in sources(name, rest)
                     if x != "expr" and x.split(":")[-1] not in SKIP}
                calls = {x for x in k if x.startswith("call:")}
                # Two different functions answering into one slot is a real
                # reuse.  Two different globals usually is not -- it is one
                # value fetched from two places on two branches -- so that
                # alone does not count.
                if len(calls) > 1 or (calls and "loop" in k):
                    rows.append((fn, name, sorted(k)))
        if rows:
            print("%s" % path.name)
            for fn, name, k in rows:
                print("   %-30s %-12s %s" % (fn, name, ", ".join(k)))
            total += len(rows)
    print("\n%d slots hold more than one kind of thing" % total)


if __name__ == "__main__":
    sys.exit(main())
