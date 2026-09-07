# cc2sim — an exact simulator of MWC 1.0.4's cc2 optimiser round

`cc2sim.py` reproduces cc2's per-round fixpoint — `delabel`, `jumps()`
(jump-to-jump, conditional-jump-over-jump, jump-to-next, loop-rotation 4a,
forward-splice 4b), and the merge passes (`crossjump`, `commonseq`) — over a
cc3 record dump.  Its spec is the reconstruction repo's `CC2/peephole.md` and
`CC2/relocating-arms.md`; this is the second implementation that warrants those
semantics by reproducing the object.

**Validated (2026-09-07):** against cc2's own merge-off and merge-on output for
all 95 functions of `combat.c`, the simulator reproduces the output order
exactly and matches every one of cc2's printed counters to the digit
(jump-to-jump, conditional-over-jump, jump-to-next, extra-jumps, dead-code,
cross-jumps 104, common-sequences 43).

## Getting cc2's input, without a full build
A ~1-minute Hatari run of `cpp | cc0 | cc1 | cc3 -dump` on one module writes the
three dumps this reads (see tools/stage_mwc.py for the staging):

    CPP.PRG -o t1.i MOD.C ; CC0.PRG <v> t1.i t2.i ; CC1.PRG <v> t2.i t3.i
    CC3.PRG D23400000000 t3.i > dump1.txt              # cc2's INPUT
    CC2.PRG D23402040000 t3.i t4.i ; CC3 ... > dump2off.txt   # merge-off output
    CC2.PRG D23402000000 t3.i t5.i ; CC3 ... > dump2on.txt    # merge-on output

## Files
- `cc2sim.py`   — the simulator (self-contained). `MERGE=True` enables the merge passes.
- `compare.py`  — `key()`/`structural()` helpers for order comparison.
- `streamlab.py`— edit cc2's INPUT stream in memory, simulate, diff vs the program
                  (uses recreated/tools/verify_c for normalisation + the program cache).
- `validate.py <dumpdir>` — replays every function in a module, checks order + counters.

## Why it exists
It turns "guess a source shape, spend a Hatari build" into "compute the exact
post-cc2 layout in milliseconds", which is how the Bard's Tale byte-match reads
the block arrangement a function needs before writing any C.  Over its
construction it corrected the peephole reading three times, the object as
arbiter each time.
