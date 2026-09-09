#!/usr/bin/env python3
"""Can the commons be put in the program's bss order by respelling their names?

    python3 tools/bss_names.py

WHAT IT ANSWERS.  ld allocates a common by the character sum of its stored
sixteen-byte name mod 64, walking buckets 0 to 63 (tools/bss_layout.py has the
whole rule, and --target there reads the constraint off the program).  So
reproducing the program's bss order is a matter of choosing 115 names whose
sums ascend in exactly the right places.  This asks whether that can be done
with names that still describe what they name.

IT CAN BE DONE, AND THE FILE NOW PROVES IT.  It is a shortest path over
(position, bucket).  The ascent means the positions sharing a bucket are always
a contiguous run, so the search is over runs: pick a bucket, pick how many of
the next commons go in it, and pay for seating them all there under DISTINCT
names -- an assignment problem per run, because a bucket has only so many
spellings and two globals under one name are one block of storage to the
linker.  Each spelling costs how far it is from what we call the thing now: 0
for no change, 2 for a real abbreviation, 3 for a plural, 4 for squashing the
underscores, 5 per word dropped, 7 for a tacked-on tail word, 8 for replacing
the last word with a neutral one.  The cheapest ascent costs 1116, and check()
confirms it: 115 distinct names, buckets never descending, every common landing
on the offset the program has it at.

(An earlier version of this search cost 1009 and was not a solution.  It chose
each position's name alone and never asked whether two positions had been given
the same one -- four came out g_mformarrowp.  Requiring distinctness is what
costs the extra 107, and it also moved the bucket assignment: the cheap buckets
do not have enough spellings in them to go round.)

AND IT SHOULD NOT BE.  Of the 115:

     11   keep the name they have
      7   want one real abbreviation or a squash
     31   want two edits or more
     66   are strained past defending -- g_animswork for g_anim_frames,
          g_view_slot for g_scene_buf, g_pics_arr_p for g_pic_mfdbs

Eighteen of 115 survive as names a reader would accept.  The other ninety-seven
are synthetic spellings under a different heading: the character sum is one
number out of sixty-four and an exact one, and there is no reason a name that
describes an object should land on it.

AND NO BETTER SET EXISTS.  That count is one cost function's answer, so it
invites the obvious objection: a richer vocabulary would do better.  It would
not.  Hand every common a free choice of all 64 buckets and ask only for the
ascent -- no spelling rules, no costs, no distinctness, nothing but the
program's own order -- and at most NINETEEN of the 115 can keep the name they
have.  floor() computes it.  The bound is a property of the bss order, not of
our vocabulary, and the search above already comes within eight of it.
Reproducing the program's bss means renaming at least 96 of 115 globals to
something chosen for its character sum.  That is the whole price, and it is not
negotiable downwards.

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
import sys, re, itertools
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


def match(run, b):
    """Cheapest distinct spellings for a run of positions all in bucket b.

    Each position may take any spelling its own variants put in bucket b, and
    no two may take the same one, so this is an assignment problem.  Kuhn's
    algorithm with the candidates tried cheapest first finds a feasible set;
    a swap pass then trades any pair that is cheaper the other way round.
    Returns (cost, names) or None when the bucket cannot seat them all.
    """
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
print("total cost %s" % best[0][0])
assert best[0][0] < INF, "no distinct solution exists at all"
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
