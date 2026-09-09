#!/usr/bin/env python3
"""Per-function diff between what MWC compiled and what the program has.

    python3 tools/measure_mwc.py <dir>                every mismatch, worst last
    python3 tools/measure_mwc.py <dir> fn ...         the diff for those functions

<dir> holds the .s files CC.TTP wrote with -S.

IT REFUSES TO REPORT ON A SHORT FILE, which is the whole reason this exists
rather than a script in a scratchpad.  A compile that has not finished leaves
a .s with the functions written so far and nothing to say it is unfinished;
measured, it reports only the mismatches among the functions that made it,
and every function still missing looks like one that matches.  Waiting 6000
frames for combat.c -- which needs closer to 9000 -- read as seven mismatches
where there were fifteen, and made a change that improved a function by four
instructions look like it had made it exact.

So every module is checked against the number of functions its C defines
before a single score is printed.
"""
import difflib
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import verify_c as V

# What a .s is named after, so its function count can be checked against the C.
# Asked of stage_mwc rather than copied: this list was a copy once, and it went
# stale the moment the modules were split -- five new units and a rename from
# 00.s..16.s to one character each, none of which it knew.  Every .s then
# failed the isdigit() test, complete() returned None for all of them, and the
# refusal that exists to catch a short compile could not fire at all.
# stage_mwc.objname is the one place that knows the naming; the isr.s and
# digi.s slots stay in the list so the indices line up, and complete() skips
# them on its own because knr/ has no such file.
import stage_mwc
MODULES = stage_mwc.MODULES
STEM = dict((stage_mwc.objname(i).lower(), i) for i in range(len(MODULES)))

DEFINITION = re.compile(r"^[A-Za-z_][\w \*]*\w\([^;]*$", re.M)


def complete(path):
    """(found, wanted) functions for one .s, or None if it is not a C module."""
    i = STEM.get(path.stem.lower())
    if i is None:
        return None
    src = ROOT / "knr" / MODULES[i]
    if not src.exists():
        return None
    return len(V.mwc_functions(path)), len(DEFINITION.findall(src.read_text()))


def load(where):
    addr = V.addresses()
    out, short, seen, dup = {}, [], {}, []
    for f in sorted(pathlib.Path(where).glob("*.s")):
        n = complete(f)
        if n and n[0] < n[1]:
            short.append("  %s has %d of %s's %d functions -- the compile did not finish"
                         % (f.name, n[0], MODULES[STEM[f.stem.lower()]], n[1]))
        for name, body in V.mwc_functions(f).items():
            if name in seen:
                dup.append("  %-28s is in both %s and %s" % (name, seen[name], f.name))
            seen[name] = f.name
            a = addr.get(name)
            src = V.ACACHE / ("%08x.s" % a) if a else None
            if not src or not src.exists():
                continue
            P = [V.norm_program(l.split(":", 1)[1])
                 for l in src.read_text().splitlines() if ":" in l and l.strip()]
            out[name] = (P, [V.norm_mwc(l) for l in body])
    # A directory reused across sessions accumulates .s files from more than
    # one naming generation -- 00.s..16.s from stage_mwc.py alongside older
    # per-module names like COMBAT.s -- and the loop above simply overwrites,
    # so the alphabetically later file wins with nothing said.  Uppercase
    # module names sort after every two-digit number, so the STALE one always
    # won.  That silently produced wrong numbers for several functions, in
    # both directions: some read as broken when they were exact, and one read
    # as exact when it was not.  It happened twice, the second time after a
    # note had been written telling the next session to check the directory
    # first, which is how we know a note is the wrong instrument.  So this is
    # a refusal, not a warning, and the real fix is upstream: stage a fresh
    # directory per measurement pass and the case cannot arise.
    if dup:
        print("REFUSING TO MEASURE: two .s files define the same function, and")
        print("whichever sorts later would silently win.  Stage a fresh directory")
        print("(stage_mwc.py <new-dir>) rather than reusing this one.")
        print("\n".join(dup))
        raise SystemExit(2)
    if short:
        print("REFUSING TO MEASURE: a short .s reports the functions it is missing")
        print("as matching, which reads as progress.  Recompile and wait longer.")
        print("\n".join(short))
        raise SystemExit(2)
    return out


def covered(where):
    """Which modules the directory actually holds, and which it does not.

    The completeness check above catches a .s that stopped early.  It cannot
    catch one that is not there yet -- measuring while the compiler is still
    working through the list simply leaves that module out, and the count at
    the bottom quietly drops by its whole function count.  That read as a
    regression once and cost a while to unpick, so the modules present are
    printed rather than assumed.
    """
    have = set(STEM[f.stem.lower()] for f in pathlib.Path(where).glob("*.s")
               if f.stem.lower() in STEM)
    return ([MODULES[i] for i in sorted(have) if i < len(MODULES)],
            [m for i, m in enumerate(MODULES) if i not in have])


def score(P, M):
    sm = difflib.SequenceMatcher(a=P, b=M, autojunk=False)
    return sum(b.size for b in sm.get_matching_blocks()), max(len(P), len(M)), sm


def main(argv):
    if len(argv) < 2:
        print(__doc__)
        return 2
    fns = load(argv[1])
    want = argv[2:]
    if not want:
        rows = [(score(P, M)[1] - score(P, M)[0], n) for n, (P, M) in fns.items() if P != M]
        for d, n in sorted(rows):
            same, tot, _ = score(*fns[n])
            print("  %4d  %-32s %d/%d" % (d, n, same, tot))
        here, missing = covered(argv[1])
        print("\n  %d of %d functions exact, %d to go"
              % (len(fns) - len(rows), len(fns), len(rows)))
        print("  measured %s" % ", ".join(here))
        if missing:
            print("  NOT in this directory, so not measured: %s" % ", ".join(missing))
        return 0
    for n in want:
        if n not in fns:
            print("== %s: not in these .s files" % n)
            continue
        P, M = fns[n]
        same, tot, sm = score(P, M)
        print("== %s  %d/%d%s" % (n, same, tot, "  EXACT" if P == M else ""))
        for tag, i1, i2, j1, j2 in sm.get_opcodes():
            if tag != "equal":
                print("  %-8s P[%d:%d]=%s  M[%d:%d]=%s"
                      % (tag, i1, i2, P[i1:i2], j1, j2, M[j1:j2]))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
