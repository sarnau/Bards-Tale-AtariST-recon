#!/usr/bin/env python3
"""Full diff for one function, with the program's real address on every P line.

    python3 tools/trace_diff.py <build dir> <function> [<function> ...]

Same alignment as measure_mwc.py, but each program-side instruction carries
its address, so a diff hunk can be looked up directly in the program's own
disassembly (.cache_asm/<addr>.s) or in the relocated image, without
re-deriving index positions by hand each time.
"""
import difflib
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import verify_c as V
import measure_mwc as M


def load_with_addr(where):
    addr = V.addresses()
    out = {}
    for f in sorted(pathlib.Path(where).glob("*.s")):
        for name, body in V.mwc_functions(f).items():
            a = addr.get(name)
            src = V.ACACHE / ("%08x.s" % a) if a else None
            if not src or not src.exists():
                continue
            P, PA = [], []
            for l in src.read_text().splitlines():
                if ":" not in l or not l.strip():
                    continue
                pa, rest = l.split(":", 1)
                P.append(V.norm_program(rest))
                PA.append(int(pa, 16))
            O = [V.norm_mwc(l) for l in body]
            out[name] = (P, PA, O)
    return out


def main(argv):
    if len(argv) < 3:
        print(__doc__)
        return 2
    fns = load_with_addr(argv[1])
    for name in argv[2:]:
        if name not in fns:
            print("== %s: not found" % name)
            continue
        P, PA, O = fns[name]
        sm = difflib.SequenceMatcher(a=P, b=O, autojunk=False)
        print("== %s" % name)
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag == "equal":
                continue
            pshow = ["%08x %s" % (PA[i], P[i]) for i in range(i1, i2)]
            oshow = O[j1:j2]
            print("  %-8s" % tag)
            for l in pshow: print("     P  " + l)
            for l in oshow: print("     O           " + l)
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
