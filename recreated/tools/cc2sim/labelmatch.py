#!/usr/bin/env python3
"""Match basic blocks between the program and our build, independently of layout.

The naive matcher -- "the three instructions after the label" -- fails whenever
the two sides order blocks differently, which is exactly the case we use it in:
on combat_choose_actions it called 12 of 15 labels surplus when only 2 are.

This matches on STRUCTURE instead.  Each block gets a colour refined
Weisfeiler-Lehman style: colour_0 is the block's own normalised instruction
text (branch targets stripped, so a jump is just its opcode); each round
recolours a block as (its colour, the sorted colours of its successors, the
sorted colours of its predecessors).  Two blocks that compute the same thing in
the same control-flow position converge to the same colour no matter where they
sit in the file.  Blocks are then matched by colour with multiplicity, and what
is left over on our side is genuinely surplus.

    python3 labelmatch.py <function> [our.s | --sim <cc2-input-dump>]
    python3 labelmatch.py --edges    <our .s files>   branch targets
    python3 labelmatch.py --operands <our .s files>   data references

The two sweeps exist because measure_mwc.py normalises both a branch
target and an absolute operand to a placeholder, so a function can score
instruction-for-instruction exact while branching somewhere else or
reading a different global.  Neither is byte-identical.
"""
import sys, re, hashlib, collections, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
import verify_c as V

BR   = re.compile(r'^(bra|jmp|b(?:eq|ne|cc|cs|hi|ls|ge|lt|gt|le|hs|lo|pl|mi|vc|vs))(\.\w)?\b')
UNC  = re.compile(r'^(bra|jmp|rts|rte)\b')
STRIP= lambda s: re.sub(r'\s+', ' ', re.sub(r'\bL\d+\b|0x[0-9a-f]+', '', s)).strip() if BR.match(s) else s

def blocks(ins, tgt_of):
    """tgt_of: {branch instruction index -> target instruction index}
       -> list of (start_index, [instructions], [successor_start_indices])"""
    targets = set(tgt_of.values())
    starts = sorted({0} | targets | {i+1 for i,s in enumerate(ins) if BR.match(s) and i+1 < len(ins)})
    starts = [s for s in starts if s < len(ins)]
    idx_of = {s: k for k, s in enumerate(starts)}
    out = []
    for k, s in enumerate(starts):
        e = starts[k+1] if k+1 < len(starts) else len(ins)
        body = ins[s:e]
        succ = []
        if body:
            last = body[-1]
            if BR.match(last):
                t = tgt_of.get(s+len(body)-1)
                if t is not None and t in idx_of: succ.append(idx_of[t])
                if not UNC.match(last) and e in idx_of: succ.append(idx_of[e])
            elif e in idx_of: succ.append(idx_of[e])
        out.append((s, body, succ))
    return out

def colours(bs, rounds=0):
    """rounds=0 is CONTENT-ONLY and is the right default for a function that
    still differs: Weisfeiler-Lehman refinement propagates any local difference
    to every neighbour, so on a function with 43 wrong instructions four rounds
    poison every colour and nothing matches (37 of 37 'surplus').  Refinement
    only helps when the two sides are already near-identical."""
    col = [hashlib.md5(("|".join(STRIP(x) for x in b)).encode()).hexdigest()[:10] for _, b, _ in bs]
    pred = collections.defaultdict(list)
    for i, (_, _, ss) in enumerate(bs):
        for s in ss: pred[s].append(i)
    for _ in range(rounds):
        new = []
        for i, (_, _, ss) in enumerate(bs):
            sig = col[i] + "|S" + ",".join(sorted(col[s] for s in ss)) + "|P" + ",".join(sorted(col[p] for p in pred[i]))
            new.append(hashlib.md5(sig.encode()).hexdigest()[:10])
        col = new
    return col

def load_program(fn):
    rows = [l for l in (V.ACACHE/("%08x.s" % V.addresses()[fn])).read_text().splitlines() if ':' in l and l.strip()]
    ad  = [int(l.split(':',1)[0], 16) for l in rows]
    ins = [V.norm_program(l.split(':',1)[1]) for l in rows]
    raw = [l.split(':',1)[1].strip() for l in rows]
    pos = {a: i for i, a in enumerate(ad)}
    tg, indeg = {}, collections.Counter()
    for i, s in enumerate(raw):
        if BR.match(V.norm_program(s)):
            m = re.search(r'0x([0-9a-f]+)', s)
            if m and int(m.group(1),16) in pos:
                tg[i] = pos[int(m.group(1),16)]; indeg[pos[int(m.group(1),16)]] += 1
        if i+1 < len(raw) and not UNC.match(V.norm_program(s)): indeg[i+1] += 1
    return ins, tg, indeg

def load_ours(fn, path=None, dump=None):
    """-> (normalised instructions, {branch index -> target index}, in-degree counter)
       Targets come from the RAW text: norm_mwc rewrites branch labels to a bare
       'L', so the normalised form cannot be used to recover an edge."""
    if dump:
        import cc2sim as C
        C.MERGE = True
        lst = C.simulate(C.parse(dump, fn))[0]
        ins, raw, lab = [], [], {}
        for n in lst.walk():
            if n.type == C.LABEL: lab.setdefault(n.attr, len(ins)); continue
            if n.type in (C.JUMP, C.INSN, C.RET):
                if n.type == C.JUMP: ins.append(n.op + ' L'); raw.append(n.op + ' ' + (n.attr or ''))
                else: ins.append(V.norm_mwc(n.text.replace('\t', ' '))); raw.append(n.text.replace('\t', ' '))
    else:
        lines = pathlib.Path(path).read_text().replace('\r', '').splitlines()
        ins, raw, lab, inside = [], [], {}, False
        for l in lines:
            if re.match(r'^%s_:\s*$' % fn, l): inside = True; continue
            if inside and re.match(r'^\w+_:\s*$', l): break
            if not inside: continue
            m = re.match(r'^(L\d+):', l)
            if m: lab.setdefault(m.group(1), len(ins)); continue
            if l.startswith('\t') and not l.lstrip().startswith(('.', '/')):
                ins.append(V.norm_mwc(l)); raw.append(l.strip())
    tg, indeg = {}, collections.Counter()
    for i, s in enumerate(raw):
        m = re.match(r'^\S+\s+(L\d+)\s*$', s)
        if BR.match(ins[i]) and m and m.group(1) in lab:
            tg[i] = lab[m.group(1)]; indeg[lab[m.group(1)]] += 1
        if i+1 < len(ins) and not UNC.match(ins[i]): indeg[i+1] += 1
    return ins, tg, indeg

def report(fn, ours_path=None, dump=None):
    pi, pt, pin = load_program(fn)
    mi, mt, min_ = load_ours(fn, ours_path, dump)
    pb = blocks(pi, pt); mb = blocks(mi, mt)
    pc = colours(pb); mc = colours(mb)
    pool = collections.Counter(pc)
    print("%s: program %d blocks, ours %d blocks" % (fn, len(pb), len(mb)))
    unmatched = []
    for i, (s, body, _) in enumerate(mb):
        joined = min_[s] >= 2
        if pool[mc[i]] > 0: pool[mc[i]] -= 1
        elif joined: unmatched.append((min_[s], s, body))
    print("multiply-entered blocks: program %d, ours %d"
          % (sum(1 for i,(s,_,_) in enumerate(pb) if pin[s] >= 2),
             sum(1 for i,(s,_,_) in enumerate(mb) if min_[s] >= 2)))
    print("\nSURPLUS convergence points on our side (%d):" % len(unmatched))
    for deg, s, body in sorted(unmatched, key=lambda r: -r[0]):
        print("   in-degree %-2d at instruction %-4d : %s" % (deg, s, " ; ".join(body[:4])))
    return unmatched

def edge_check(paths):
    """Compare branch TARGETS, which measure_mwc cannot see.

    norm_mwc rewrites every branch target to a bare 'L', so `bne L121` and
    `bne L127` compare equal: a function can score instruction-for-instruction
    exact while branching somewhere else entirely.  That is not byte-identical
    and not the same program.  This walks every function whose instruction
    stream already matches and compares the control-flow edges."""
    bad, tot = [], 0
    for path in paths:
        p = pathlib.Path(path)
        if not p.exists(): continue
        for fn in V.mwc_functions(p):
            if fn not in V.addresses(): continue
            try:
                pi, pt, _ = load_program(fn); mi, mt, _ = load_ours(fn, path)
            except Exception: continue
            if pi != mi: continue
            tot += 1
            d  = [(k, pt[k], mt.get(k)) for k in pt if mt.get(k) != pt[k]]
            d += [(k, None, mt[k]) for k in mt if k not in pt]
            if d: bad.append((path, fn, d))
    return tot, bad


# --- operands -------------------------------------------------------------
# measure_mwc.py normalises an absolute operand to a placeholder, so
# `adda.l $g_ctrl_cnts_+464` and `adda.l #0x3399a` compare EQUAL.  A function
# can therefore read 100% exact while pointing at the wrong bytes -- which is
# what input_string did for as long as the database mis-named LIBC's _ctype as
# part of the ctrl_cnts in front of it.  This is --edges for data references:
# resolve each side's absolute operand to (symbol, addend) and compare.

def load_program_raw(fn):
    """load_program, plus the untouched listing text each instruction came from."""
    rows = [l for l in (V.ACACHE/("%08x.s" % V.addresses()[fn])).read_text().splitlines()
            if ':' in l and l.strip()]
    ins = [V.norm_program(l.split(':',1)[1]) for l in rows]
    raw = [l.split(':',1)[1].strip() for l in rows]
    return ins, None, None, raw

def load_ours_raw(fn, path):
    """load_ours for a .s on disk, plus the source line each instruction came from."""
    ins, raw, inside = [], [], False
    for l in pathlib.Path(path).read_text().replace('\r', '').splitlines():
        if re.match(r'^%s_:\s*$' % fn, l): inside = True; continue
        if inside and re.match(r'^\w+_:\s*$', l): break
        if not inside: continue
        if re.match(r'^(L\d+):', l): continue
        if l.startswith('\t') and not l.lstrip().startswith(('.', '/')):
            ins.append(V.norm_mwc(l)); raw.append(l.split('|')[0].strip())
    return ins, None, None, raw

def _symtab():
    """(address, name) for every function and global, ascending."""
    import gen_c
    t = {a: n for n, a in V.addresses().items()}
    for a, n, _, _, _ in gen_c.load_globals():
        t.setdefault(a, n)
    return sorted(t.items())

_LOCAL = re.compile(r'^L\d+$')

def _addr_of():
    """OUR name for a thing -> the address the program keeps it at.

    Built the way verify_globals.py builds it, which is the only mapping that
    already knows every rename: the database, plus RENAME's new spellings, plus
    RENAME_ALL, plus the function table (which answers to both spellings), plus
    the shortened forms LINK_NAMES gives the linker.  A symbol this cannot place
    is SKIPPED, never reported -- the check is only allowed to speak when it
    knows what the right answer is."""
    import gen_c
    # A name the database uses TWICE is ambiguous -- there are two g_anim_frame
    # entries, at 0002F17E and 00035AF8 -- so it is dropped rather than guessed.
    seen = collections.Counter(n for _, n, _, _, _ in gen_c.load_globals())
    m = {n: a for a, n, _, _, _ in gen_c.load_globals() if seen[n] == 1}
    for a, (was, now) in getattr(gen_c, 'RENAME', {}).items():
        m.setdefault(now, a)
    for was, now in getattr(gen_c, 'RENAME_ALL', {}).items():
        if was in m: m.setdefault(now, m[was])
    m.update(V.addresses())
    for long_, short in V.LINK_NAMES.items():
        if long_ in m: m.setdefault(short, m[long_])
    return m

def _ours_operands(text):
    """The symbols an instruction of ours names, with their addends."""
    out = []
    for name, addend in re.findall(r'\$?\b([A-Za-z_.][\w.]*_)\b(?:\s*\+\s*(\d+))?', text):
        if _LOCAL.match(name[:-1]): continue
        out.append((name[:-1], int(addend or 0)))
    return out

def _prog_addrs(text):
    return [int(m.group(1), 16) for m in re.finditer(r'0x([0-9a-f]{4,8})\b', text)]

def operand_check(paths):
    """--edges for data references.

    measure_mwc.py normalises an absolute operand to a placeholder, so
    `adda.l $g_ctrl_cnts_+464` and `adda.l #0x3399a` compare EQUAL: a function
    can read 100%% exact while pointing at the wrong bytes.  input_string did,
    for as long as the database mis-named LIBC's _ctype as part of the
    ctrl_cnts in front of it.  For every function whose instruction stream
    already matches, this resolves each symbol WE name to the address the
    program keeps it at and checks the program's instruction actually holds
    that address."""
    where = _addr_of()
    bad, tot, seen = [], 0, 0
    for path in paths:
        p = pathlib.Path(path)
        if not p.exists(): continue
        for fn in V.mwc_functions(p):
            if fn not in V.addresses(): continue
            try:
                pi, _, _, pr = load_program_raw(fn)
                mi, _, _, mr = load_ours_raw(fn, path)
            except Exception: continue
            if pi != mi: continue
            tot += 1
            wrong = []
            for n, (a, b) in enumerate(zip(pr, mr)):
                if BR.match(pi[n]): continue          # --edges owns those
                have = _prog_addrs(a)
                if not have: continue
                for name, addend in _ours_operands(b):
                    if name not in where: continue
                    seen += 1
                    want = where[name] + addend
                    if want not in have:
                        wrong.append((n, name, addend, have))
            if wrong: bad.append((fn, wrong))
    return tot, seen, bad

if __name__ == '__main__':
    if sys.argv[1] == '--operands':
        tot, seen, bad = operand_check(sys.argv[2:])
        print("%d functions with a matching instruction stream, %d resolved data "
              "references; %d have WRONG OPERANDS" % (tot, seen, len(bad)))
        for fn, w in bad:
            print("  %-28s %d wrong: %s" % (fn, len(w),
                  ", ".join("instr %d we mean %s+%d, program reads %s"
                            % (i, n, d, " ".join("%08X" % h for h in have))
                            for i, n, d, have in w[:3])))
        sys.exit(1 if bad else 0)
    if sys.argv[1] == '--edges':
        tot, bad = edge_check(sys.argv[2:])
        print("%d functions with a matching instruction stream; %d have WRONG BRANCH TARGETS" % (tot, len(bad)))
        for path, fn, d in bad:
            print("  %-28s %d wrong edge(s): %s" % (fn, len(d),
                  ", ".join("instr %s program->%s ours->%s" % e for e in d[:3])))
        sys.exit(0)
    fn = sys.argv[1]
    if len(sys.argv) > 2 and sys.argv[2] == '--sim': report(fn, dump=sys.argv[3])
    else: report(fn, ours_path=sys.argv[2])
