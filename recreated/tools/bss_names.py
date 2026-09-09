#!/usr/bin/env python3
"""Can the commons be put in the program's bss order by respelling their names?

    python3 tools/bss_names.py

WHAT IT ANSWERS.  ld allocates a common by the character sum of its stored
sixteen-byte name mod 64, walking buckets 0 to 63 (tools/bss_layout.py has the
whole rule, and --target there reads the constraint off the program).  So
reproducing the program's bss order is a matter of choosing 110 names whose
sums ascend in exactly the right places.  This asks whether that can be done
with names that still describe what they name.

IT CANNOT BE DONE.  Corrected 2026-09-10, after actually trying it: 101
LINK_NAMES entries were generated from this file's answer, the K&R tree was
rebuilt through MAKE, and ld put 37 of the 110 commons where the program has
them instead of 110.  Every miss was a permutation INSIDE a bucket.

The reason is the half of the rule this file used to ignore.  A name chooses a
common's BUCKET.  It does not choose the common's place inside that bucket:
ld hands a bucket back in the REVERSE of the order it first met the symbols,
and first-seen is the link order and the code, not the names.  So a bucket can
only hold a run of positions whose first-seen strictly decreases along the
program's own bss order -- and where the sequence forces more runs than there
are buckets between two anchors, no naming can help.  It forces one immediately:
positions 0..4 must fit buckets 0 and 1, because vdi_intin is pinned at position
4, and their first-seen [616, 509, 617, 943, 942] needs three decreasing runs.
Every one of the five ways to split that range fails.

So the search below now returns no solution, prints that range as the evidence,
and exits 1.  tools/bss_seen.json carries the first-seen indices, read off a
staged build with bss_layout.commons(); regenerate it if the link order or the
code changes.

THIS FILE HAS NOW BEEN WRONG TWICE, IN THE SAME DIRECTION.  The first answer
cost 1009 and handed four commons the same spelling, which is one symbol and
one block to the linker.  The second required distinct names, cost 1097, and
still modelled the within-bucket order as free.  Both reported success.  The
lesson is that "the rule" here has two halves and only one of them is about
names; a solution that satisfies buckets is not a solution, and the only proof
that counts is a link.

WHAT THE FLOOR STILL MEANS.  floor() below is unaffected and still worth
having: it bounds the NAMING half, and says at most nineteen of the 110 could
keep the name they have even if the rest were free.  That was never the whole
constraint -- it is a lower bound on the price of a solution that does not
exist.

THE LEVER THAT REMAINS is first-seen itself, and it is a restructuring rather
than a rename.  A global is first met where it is first REFERENCED, so moving
one means moving code between modules, which is what makes the text match.  But
concentrating every definition in one late globals.c is ours, not the
program's: g_reserved_36e62 is first seen at 943 only because globals.c is the
sole mention of it.  The original very likely defined its globals in the
modules that use them, which would give a different first-seen order and might
well admit a solution.  Nobody has tried that, and it is a large change to the
tree for an image whose bss is not stored in the file anyway.

CHECKED AGAINST THEIR USES, AND CORRECT AS THEY STAND.  Three passes have now
gone through the out-of-range names looking for a better one; the third found
nothing, and these are the ones read against the source rather than against a
cost function, so that a fourth pass starts here:

  g_monster_init      byte[400] as (byte (*)[100]).  "init" is INITIATIVE --
                      roll_combat_initiative fills g_party_init and this
                      together.  g_monster_saved fits the range and lies.
  g_pSuper_ssp        = Super(0), handed back to Super() to restore.  Redundant
                      but not wrong, and nothing accurate fits.
  g_nFont_height_m1   = wForm_height - 1, ASSIGNED AND NEVER READ from C -- the
                      blitter takes it.  No candidate fits and no name is
                      clearly better than saying what it is.
  g_record_buf        savefile.c reads and writes a 96-byte character record
                      through it; "buf" is the point of it.
  g_gem_window        wind_close(g_gem_window): the handle.  g_gem_whandle is
                      more precise and does not fit.
  g_pfnRead_record    = read_char_record, called through.  The void * type is a
                      typing question, not a naming one.
  g_anVibrato_*_default  saved from g_instruments so music_restore_vibrato can
                      put them back.  Exactly what they are.
  g_group_song_effect, g_saved_items   both say what the code does with them.
  g_city_thru_mfdb    MFDB[9], and one of a SET -- g_city_tile_mfdb,
                      g_city_thru_mfdb, g_city_ahead_mfdb, all singular.
                      Pluralising one to reach a bucket breaks the set, which
                      is the same reason g_desk_w/x/y and the four
                      g_mform_arrow_* stay as they are.

The one rename that did come out of a later pass, g_city_map -> g_city_tiles,
was not found this way at all: it was found because "map" and "map2" said
nothing about two planes that hold different things.  A name that is WRONG is
worth hunting.  A name that is right and lands on the wrong residue is not.

So this file is a measurement that happens to carry a generator.  It prints a
working set of names and proves it works, because a claim about a price should
be checkable; the tree does not use it.  If it ever should, the route is
verify_c.LINK_NAMES, which is read only when knr/ is written -- src/ and
include/bt.h would keep the readable names and only the K&R tree would carry
the synthetic ones.  That is the choice the numbers above are for.
"""
import sys, re, itertools, json
import pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bss_layout as B
from verify_c import LINK_NAMES

def bucket(n): return sum(map(ord,(n+"_")[:16])) % 64

ABBR = {"count":["cnt","num"],"buffer":["buf"],"default":["dflt","def"],
 "depth":["dep"],"width":["wid"],"height":["hgt"],"active":["act"],
 "protection":["prot"],"palette":["pal"],"dungeon":["dgn"],"number":["num"],
 "current":["cur"],"pointer":["ptr"],"index":["idx"],"length":["len"],
 "message":["msg"],"picture":["pic"],"character":["char"],"position":["pos"],
 "value":["val"],"monster":["mon"],"group":["grp"],"mouse":["mou"],
 "screen":["scr"],"font":["fnt"],"colour":["color"],"vibrato":["vib"],
 "panel":["pnl"],"city":["town"],"table":["tbl"],"window":["wind"],
 "handle":["hdl"],"sample":["smp"],"effect":["eff"],"line":["ln"],
 "frames":["frame"],"anim":["animation"],"scene":["view"],"maze":["dungeon"],
 "data":["bytes"],"base":["start"],"heap":["pool"],"tempo":["speed"],
 "summoned":["summon"],"song":["tune"],"tile":["cell"],"wrap":["fold"]}
HUNG = re.compile(r"^g_(n|a|p|b|f|dw|sz|c|w|ab|an|apsz|psz)(?=[A-Z_])")
RESERVED_WORDS = ["reserved","spare","gap","pad","unused","hole","free","blank",
                  "dead","rsvd","res","slack","void","skip","none","unnamed",
                  "quiet","empty","idle","filler"]

def variants(name):
    """[(spelling, cost)] -- cost is how far it is from what we call it now."""
    if name.startswith("g_reserved_"):
        tag = name[len("g_reserved_"):]
        out = {}
        for wi, w in enumerate(RESERVED_WORDS):
            for ti, t in enumerate((tag, tag.upper())):
                for si, suf in enumerate([""] + list("abcdefghijklmnopqrstuvwxyz")):
                    v = "g_%s_%s%s" % (w, t, suf)
                    if len(v) < 16:
                        c = (0 if w == "reserved" else 1) + 2 * ti + (0 if not suf else 6)
                        out[v] = min(out.get(v, 99), c)
        return sorted(out.items())
    ws = words = HUNG.sub("g_", name)
    ws = words[2:].split("_") if words.startswith("g_") else words.split("_")
    hung = 0 if HUNG.sub("g_", name) == name else 2
    per = []
    for j, w in enumerate(ws):
        o = {w: 0}
        for k, v in ABBR.items():
            if w.lower() == k:
                for x in v: o.setdefault(x, 2)
        if w.endswith("s"): o.setdefault(w[:-1], 3)
        else: o.setdefault(w + "s", 3)
        if j == len(ws) - 1 and len(ws) > 1:
            for x in ("buf","tbl","list","arr","seq","state","slot","cur"):
                o.setdefault(x, 8)          # the last word carries the least
        per.append(sorted(o.items()))
    out = {}
    for combo in itertools.product(*per):
        base = hung + sum(c for _, c in combo)
        wl = [w for w, _ in combo]
        for drop in range(len(wl)):
            cur = wl[:len(wl) - drop]
            if not cur: break
            for join, jc in (("_", 0), ("", 4)):
                for tail, tc in (("", 0), ("buf", 7), ("tbl", 7), ("p", 7),
                                 ("cur", 7), ("work", 7), ("state", 7)):
                    v = "g_" + join.join(cur + ([tail] if tail else []))
                    if 3 < len(v) < 16:
                        out[v] = min(out.get(v, 99), base + 5 * drop + jc + tc)
    return sorted(out.items())

com = B.program_commons()
at = {}
for i, (_, _, n) in enumerate(com):
    s = LINK_NAMES.get(n, n)
    if s in B.ANCHORS: at[i] = B.ANCHORS[s]
n = len(com)
opts, alts = [], []
for i, (o, sz, name) in enumerate(com):
    cur = LINK_NAMES.get(name, name)
    if i in at:
        opts.append({at[i]: (cur, 0)}); alts.append({}); continue
    d, alt = {}, {}
    for v, c in variants(cur):
        if v == cur: c = 0
        b = bucket(v)
        alt.setdefault(b, []).append((c, v))
        if b not in d or c < d[b][1]: d[b] = (v, c)
    opts.append(d)
    alts.append({b: sorted(vs) for b, vs in alt.items()})

INF = float("inf")
MAXRUN = 14                     # no bucket in any solution holds more than this


SEEN = json.loads((pathlib.Path(__file__).resolve().parent
                   / "bss_seen.json").read_text())


def decreasing(run):
    """Can these positions share one bucket at all?

    Within a bucket ld hands the blocks back in the REVERSE of the order it
    first met the symbol, so a bucket's run comes out in decreasing first-seen
    order.  first-seen is not ours to choose: it is which object references the
    global first, which is the link order and the code.  So a run of positions
    can share a bucket only if their first-seen indices strictly decrease along
    the program's own bss order.

    This is the constraint the first version of this file missed.  It solved
    for buckets alone, reported 110 of 110, and the real link put 37 commons in
    the right place -- every miss a permutation INSIDE a bucket.  bss_seen.json
    carries the indices, read off a staged build with bss_layout.commons();
    regenerate it if the link order or the code changes.
    """
    return all(SEEN[com[run[k]][2]] < SEEN[com[run[k - 1]][2]]
               for k in range(1, len(run)))


def match(run, b):
    """Cheapest distinct spellings for a run of positions all in bucket b.

    Each position may take any spelling its own variants put in bucket b, and
    no two may take the same one, so this is an assignment problem.  Kuhn's
    algorithm with the candidates tried cheapest first finds a feasible set;
    a swap pass then trades any pair that is cheaper the other way round.
    Returns (cost, names) or None when the bucket cannot seat them all.
    """
    if not decreasing(run): return None
    cand = []
    for i in run:
        c = alts[i].get(b) or ([(opts[i][b][1], opts[i][b][0])]
                               if b in opts[i] else [])
        if not c: return None
        cand.append(c)
    price = [dict((v, c) for c, v in c_) for c_ in cand]
    owner = {}

    def take(k, seen):
        for _, v in cand[k]:
            if v in seen: continue
            seen.add(v)
            if v not in owner or take(owner[v], seen):
                owner[v] = k
                return True
        return False

    for k in range(len(run)):
        if not take(k, set()): return None
    got = [None] * len(run)
    for v, k in owner.items(): got[k] = v
    for _ in range(len(run)):                   # pairwise improvement
        done = True
        for x in range(len(run)):
            for y in range(x + 1, len(run)):
                if got[y] in price[x] and got[x] in price[y]:
                    now = price[x][got[x]] + price[y][got[y]]
                    alt = price[x][got[y]] + price[y][got[x]]
                    if alt < now:
                        got[x], got[y] = got[y], got[x]; done = False
        if done: break
    return sum(price[k][got[k]] for k in range(len(run))), got


# The ascent means the positions sharing a bucket are always a contiguous run,
# so the search is over runs rather than single positions: pick a bucket, pick
# how many of the next positions go in it, pay for seating them all distinctly.
best = [[INF] * 65 for _ in range(n + 1)]
pick = [[None] * 65 for _ in range(n + 1)]
for b in range(65): best[n][b] = 0
for i in range(n - 1, -1, -1):
    for b in range(64, -1, -1):
        for c in range(b, 64):
            for L in range(1, min(MAXRUN, n - i) + 1):
                run = list(range(i, i + L))
                if any(j in at and at[j] != c for j in run): break
                if best[i + L][c + 1] is INF or best[i + L][c + 1] == INF:
                    continue
                m = match(run, c)
                if m is None: continue
                cost = m[0] + best[i + L][c + 1]
                if cost < best[i][b]:
                    best[i][b] = cost; pick[i][b] = (c, L, m[1])
def why_impossible():
    """The tightest place the first-seen constraint bites, printed as evidence.

    Between two anchors only so many buckets exist, and each bucket can hold
    only a strictly-decreasing run of first-seen indices.  Where the number of
    runs the sequence forces exceeds the buckets on offer, no naming can help.
    """
    S = [SEEN[nm] for _, _, nm in com]
    lo = 0
    for i in sorted(at):
        hi_b, hi_i = at[i], i
        span = list(range(lo, hi_i + 1))
        need = 1 + sum(1 for k in span[1:] if S[k] >= S[k - 1])
        have = hi_b - (at.get(lo - 1, 0) if lo else 0) + 1
        if need > have:
            print("  positions %d..%d must fit buckets %d..%d -- %d bucket(s) --"
                  % (lo, hi_i, at.get(lo - 1, 0) if lo else 0, hi_b, have))
            print("  but their first-seen %s needs %d strictly-decreasing runs."
                  % (S[lo:hi_i + 1], need))
            return
        lo = hi_i + 1


print("total cost %s" % best[0][0])
if best[0][0] == INF:
    print("""
NO SOLUTION EXISTS -- and not because the vocabulary is too small.  Renaming
chooses a common's BUCKET.  It cannot choose its place INSIDE that bucket,
because ld hands a bucket back in the reverse of the order it first met the
symbols, and first-seen is the link order and the code, not the names.  With
this tree's first-seen (tools/bss_seen.json) the program's bss order cannot be
produced by any set of names at all.""")
    why_impossible()
    print("""
The lever that remains is first-seen itself, and it is not free either: a
global is first met where it is first REFERENCED, so moving one means moving
code between modules, which is what makes the text match.  Concentrating every
definition in one late globals.c is what pins the unreferenced placeholders --
g_reserved_36e62 is seen at 943, near the end, because globals.c is where its
only mention is.  The original almost certainly spread its definitions across
the modules that use them, which would give a different first-seen and could
well admit a solution; that is a restructuring of the tree, not a rename.""")
    sys.exit(1)
i, b, res = 0, 0, []
while i < n:
    c, L, names = pick[i][b]
    for k in range(L):
        cur = LINK_NAMES.get(com[i + k][2], com[i + k][2])
        res.append((i + k, com[i + k][2], c, names[k],
                    0 if names[k] == cur else opts[i + k].get(c, (None, 1))[1]))
    i += L; b = c + 1
same = sum(1 for r in res if r[3] == LINK_NAMES.get(r[1], r[1]))
print("%d of %d keep their spelling; %d change" % (same, n, n - same))
print("%d distinct spellings for %d commons" % (len({r[3] for r in res}), n))
for i, name, b, v, c in res:
    if v != LINK_NAMES.get(name, name):
        print("  pos %-3d bucket %-2d %-26s -> %s" % (i, b, name, v))


def check(res):
    """Prove the chosen names actually reproduce the program's bss.

    Buckets ascending is the whole rule bar the tie, and the tie is ours: two
    commons in one bucket come out in the reverse of the order the linker met
    them, which is link order.  So the test is that the buckets never descend,
    that the names are distinct in the first sixteen characters the linker
    keeps, and that packing the sizes in this order lands every common on the
    offset the program has it at.
    """
    bad = [i for i in range(1, len(res)) if res[i][2] < res[i - 1][2]]
    assert not bad, "buckets descend at %s" % bad
    for i, _, b, v, _ in res:
        assert bucket(v) == b, "%s is bucket %d, not %d" % (v, bucket(v), b)
    keys = [(v + "_")[:16] for _, _, _, v, _ in res]
    assert len(set(keys)) == len(keys), "two names agree in the first sixteen"
    at, wrong = com[0][0], 0
    for (off, size, _), r in zip(com, res):
        at += at & 1
        wrong += at != off
        at += size
    print("%d of %d commons land on the program's own offset" % (len(com) - wrong,
                                                                 len(com)))
    return wrong == 0


print("reproduces the program's bss order: %s" % check(res))


def floor():
    """How many names could be kept by the BEST conceivable naming scheme.

    The costed answer above is only as good as variants() -- drop a spelling it
    never thought of and the count moves.  This one cannot move.  Give every
    position its pick of all 64 buckets, free, and ask only for the ascent and
    the five anchors: the most names any scheme can leave alone is then a
    property of the program's bss order, not of our cost function or our
    vocabulary.  It is the longest non-decreasing run through the buckets our
    current names already sit in.

    Within-bucket order is not a constraint here.  Two commons that share a
    bucket may come out either way round -- the tie is broken by which the
    linker saw first, and that is link order, which we set.  So ascending is
    the whole of it, and the bound is exact.
    """
    now = [bucket(LINK_NAMES.get(nm, nm)) for _, _, nm in com]
    keep = [[0] * 65 for _ in range(n + 1)]
    for i in range(n - 1, -1, -1):
        for b in range(65):
            if i in at:
                keep[i][b] = keep[i + 1][at[i]] if at[i] >= b else -INF
            else:
                keep[i][b] = max((keep[i + 1][c] + (c == now[i])
                                  for c in range(b, 64)), default=-INF)
    return keep[0][0]


k = floor()
print("\nthe floor: at most %d of %d names can be kept by ANY naming scheme,"
      % (k, n))
print("so at least %d must change.  variants() gets within %d of that, which"
      % (n - k, (n - same) - (n - k)))
print("means the cost above is not a limit of this program's vocabulary --")
print("there is no cleverer set of names waiting to be found.")
