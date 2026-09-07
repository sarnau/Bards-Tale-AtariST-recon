import sys,re,difflib; sys.path.insert(0,'.'); from cc2sim import *
FORM={'andi':'and','addi':'add','subi':'sub','cmpi':'cmp','adda':'add','suba':'sub','movea':'move','addq':'add','subq':'sub','cmpa':'cmp','eori':'eor','ori':'or'}
def key(n):
    if n.type==LABEL: return n.attr+':'
    if n.type==JUMP: return n.op+' '+n.attr
    t=n.text
    if t=='prolog': return 'link'
    t=re.sub(r'\s+',' ',t.strip())
    m=re.match(r'^([a-z]+)(\.[bwls])?(\s.*)?$',t)
    if m:
        op=FORM.get(m.group(1),m.group(1)); sz=m.group(2) or ''; rest=m.group(3) or ''
        if op.startswith('b') and len(op)<=3 and rest.strip().startswith('L'): sz=''
        t=op+sz+rest
    if t.startswith('link'): return 'link'
    return t
KEEP=(LABEL,JUMP,INSN,RET)
SKIP=re.compile(r'^(enter (pure|string|code)|align \d+|autos\b.*|epilog|prolog|link|unlk a6|rts|movem\.l .*|L1\d{4}:)$')
_key=key
def key(n):
    if n.type==LABEL and getattr(n,'next',None) is not None and n.next.type==BAR and n.next.text.startswith('.'): return None
    k=_key(n); return None if SKIP.match(k) else k
def structural(seq):
    """label names -> position markers; branch targets -> index of the label reached (name-insensitive)"""
    labs=[k[:-1] for k in seq if k.endswith(':')]; idx={l:i for i,l in enumerate(labs)}
    out=[]
    for k in seq:
        if k.endswith(':'): out.append('LBL'); continue
        m=re.match(r'^(b[a-z]{2,3}) (L\d+)$',k)
        out.append('%s @%s'%(m.group(1),idx.get(m.group(2),'?')) if m else k)
    return out
if __name__=='__main__':
    fn,inp,ref=sys.argv[1:4]
    lst,cnt,rounds=simulate(parse(inp,fn))
    sim=[k for k in (key(n) for n in lst.walk() if n.type in KEEP) if k]
    refn=[k for k in (key(n) for n in parse(ref,fn) if n.type in KEEP) if k]
    sm=difflib.SequenceMatcher(a=refn,b=sim,autojunk=False); same=sum(b.size for b in sm.get_matching_blocks())
    print("rounds %d  counts %s"%(rounds,cnt))
    print("merge-off object %d code nodes | simulated %d | matching %d | wrong %d"%(len(refn),len(sim),same,max(len(refn),len(sim))-same))
    rl={x for x in refn if x.endswith(':')}; sl={x for x in sim if x.endswith(':')}
    print("labels only in object:",sorted(rl-sl,key=lambda x:int(re.sub(r'\D','',x) or 0))," only in sim:",sorted(sl-rl,key=lambda x:int(re.sub(r'\D','',x) or 0)))
    k=0
    for tag,i1,i2,j1,j2 in sm.get_opcodes():
        if tag=='equal': continue
        k+=1
        if k<=14: print("  %-7s obj[%d:%d]=%s\n          sim[%d:%d]=%s"%(tag,i1,i2,refn[i1:i2][:7],j1,j2,sim[j1:j2][:7]))
    print("  (%d differing hunks)"%k)
