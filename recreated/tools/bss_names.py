#!/usr/bin/env python3
"""Can the commons be put in the program's bss order by respelling their names?

    python3 tools/bss_names.py

WHAT IT ANSWERS.  ld allocates a common by the character sum of its stored
sixteen-byte name mod 64, walking buckets 0 to 63 (tools/bss_layout.py has the
whole rule, and --target there reads the constraint off the program).  So
reproducing the program's bss order is a matter of choosing 115 names whose
sums ascend in exactly the right places.  This asks whether that can be done
with names that still describe what they name.

IT CAN BE DONE.  It is a shortest path over (position, bucket): each common
offers a set of spellings, each spelling costs how far it is from what we call
the thing now -- 0 for no change, 2 for a real abbreviation, 3 for a plural, 4
for squashing the underscores, 5 per word dropped, 7 for a tacked-on tail word,
8 for replacing the last word with a neutral one -- and the answer is the
cheapest ascent.  It exists, at a total cost of 1009.

AND IT SHOULD NOT BE.  Of the 115:

      9   keep the name they have
     14   want one real abbreviation or a squash -- g_gap_39666, g_pnl_act
     44   want two edits or more
     48   are strained past defending -- g_animswork for g_anim_frames,
          g_slot_slot for g_slot_protection, g_gemswindowsp for g_gem_window

Twenty-three of 115 survive as names a reader would accept.  The other
ninety-two are the synthetic spellings under a different heading: the character
sum is one number out of sixty-four and an exact one, and there is no reason a
name that describes an object should land on it.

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

So this file is a measurement, not a generator.  It is here because the
question "could we just rename them?" is the obvious one, it costs a day to
answer from scratch, and the answer is yes-but-look-what-it-costs.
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
opts = []
for i, (o, sz, name) in enumerate(com):
    cur = LINK_NAMES.get(name, name)
    if i in at:
        opts.append({at[i]: (cur, 0)}); continue
    d = {}
    for v, c in variants(cur):
        if v == cur: c = 0
        b = bucket(v)
        if b not in d or c < d[b][1]: d[b] = (v, c)
    opts.append(d)

INF = float("inf")
best = [[INF] * 65 for _ in range(n + 1)]
pick = [[None] * 65 for _ in range(n + 1)]
for b in range(65): best[n][b] = 0
for i in range(n - 1, -1, -1):
    for b in range(65):
        for c, (v, cost) in opts[i].items():
            if c >= b and best[i + 1][c] + cost < best[i][b]:
                best[i][b] = best[i + 1][c] + cost; pick[i][b] = c
print("total cost %s" % best[0][0])
cur = 0; res = []
for i in range(n):
    c = pick[i][cur]; v, cost = opts[i][c]
    res.append((i, com[i][2], c, v, cost)); cur = c
same = sum(1 for r in res if r[4] == 0)
print("%d of %d keep their spelling; %d change" % (same, n, n - same))
for i, name, b, v, c in res:
    if c: print("  pos %-3d bucket %-2d cost %-2d %-26s -> %s" % (i, b, c, name, v))
