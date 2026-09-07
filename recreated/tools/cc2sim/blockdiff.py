#!/usr/bin/env python3
"""A second opinion on measure_mwc, for when difflib's alignment is the thing
that moved rather than the code.

measure_mwc scores max(len) - difflib matching.  That is the right metric almost
always, but it aligns the two instruction streams GLOBALLY, so in a function
with a large near-duplicated region a change can shift the alignment and swing
the score without the object getting worse -- spidergod_statue_special's
chained-assignment pass reads 116 -> 126 while everything else says it improved.

This reports three things difflib cannot mislead:

  * the two instruction counts (the program's is the target)
  * how many basic blocks match by labelmatch's structural colour
  * the instruction MULTISET difference, which ignores order entirely

    python3 blockdiff.py <function> <our.s>
"""
import sys, collections, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import labelmatch as LM

def report(fn, path):
    pi, pt, _ = LM.load_program(fn)
    mi, mt, _ = LM.load_ours(fn, path)
    pb, mb = LM.blocks(pi, pt), LM.blocks(mi, mt)
    pc, mc = LM.colours(pb), LM.colours(mb)
    pool = collections.Counter(pc)
    matched = 0
    for c in mc:
        if pool[c] > 0: pool[c] -= 1; matched += 1
    cp, cm = collections.Counter(pi), collections.Counter(mi)
    extra, missing = sum((cm - cp).values()), sum((cp - cm).values())
    print("%s: program %d instructions, ours %d" % (fn, len(pi), len(mi)))
    print("  blocks matched by colour: %d of %d ours (%d in the program)"
          % (matched, len(mb), len(pb)))
    print("  instruction multiset: %d ours-only, %d program-only (total %d)"
          % (extra, missing, extra + missing))
    return extra + missing

if __name__ == '__main__':
    report(sys.argv[1], sys.argv[2])
