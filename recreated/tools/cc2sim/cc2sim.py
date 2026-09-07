"""Merge-off simulator of cc2's jumps()/delabel/deadcode fixpoint over a cc3 dump.
Spec: CC2/peephole.md §3 and CC2/relocating-arms.md (arms 4a/4b, addendum 7)."""
import re, sys
LABEL, JUMP, LPTR, INSN, RET, SEG, BAR = 'LABEL','JUMP','LPTR','INSN','RET','SEG','BAR'
COND = re.compile(r'^b(eq|ne|cc|cs|hi|ls|ge|lt|gt|le|hs|lo|pl|mi|vc|vs)\s+(L\d+)')
class N:
    __slots__=('type','op','target','attr','text','refc','prev','next','linked')
    def __init__(s,type,text='',op=None,attr=None): s.type=type;s.text=text;s.op=op;s.attr=attr;s.target=None;s.refc=0;s.prev=s.next=None;s.linked=True
    def __repr__(s): return (s.attr+':') if s.type==LABEL else s.text
def parse(path, fn):
    L=open(path,errors='replace').read().replace('\r','').splitlines()
    s=next(i for i,l in enumerate(L) if 'global label' in l and fn+'_' in l)
    e=next((i for i in range(s+1,len(L)) if 'global label' in L[i]),len(L))
    nodes=[]
    for l in L[s:e]:
        m=re.match(r'^\d+:\s*(L\d+):\s*$',l)
        if m: nodes.append(N(LABEL,attr=m.group(1))); continue
        m=re.match(r'^\d+:\s+(\S.*?)\s*$',l)
        if not m: continue
        t=m.group(1)
        if re.match(r'^\w+_:$',t): nodes.append(N(LABEL,attr=t[:-1])); continue
        mb=re.match(r'^bra\s+(L\d+)',t)
        if mb: n=N(JUMP,t,op='bra'); n.attr=mb.group(1); nodes.append(n); continue
        mc=COND.match(t)
        if mc: n=N(JUMP,t,op='b'+mc.group(1)); n.attr=mc.group(2); nodes.append(n); continue
        ml=re.match(r'^\.long\s+(L\d+)',t)
        if ml: n=N(LPTR,t); n.attr=ml.group(1); nodes.append(n); continue
        if t=='enter code': nodes.append(N(SEG,t)); continue
        if re.match(r'^(enter (string|pure|data)|align \d+|autos\b.*|prolog)$',t): nodes.append(N(BAR,t)); continue
        if t.startswith(('global label','.shri','.strn','.even','.byte','.long','.word')) or t.startswith('.'): nodes.append(N(BAR,t)); continue
        if t.startswith(('rts','return','epilog')): nodes.append(N(RET,t)); continue
        nodes.append(N(INSN,t))
    return nodes
class List:
    def __init__(s,nodes):
        s.head=N(BAR,'<head>'); s.tail=N(BAR,'<tail>'); p=s.head
        for n in nodes: p.next=n; n.prev=p; p=n
        p.next=s.tail; s.tail.prev=p
    def unlink(s,n): n.prev.next=n.next; n.next.prev=n.prev; n.linked=False
    def insert_before(s,ref,n): n.prev=ref.prev; n.next=ref; ref.prev.next=n; ref.prev=n; n.linked=True
    def cut(s,a,b):            # remove [a..b] inclusive, return list
        out=[]; n=a
        while True:
            out.append(n); nx=n.next; s.unlink(n)
            if n is b: break
            n=nx
        return out
    def paste_before(s,ref,seq):
        for n in seq: s.insert_before(ref,n)
    def walk(s):
        n=s.head.next
        while n is not s.tail: yield n; n=n.next
    def seq(s): return list(s.walk())
def resolve(lst):
    labs={}
    for n in lst.walk():
        if n.type==LABEL: labs.setdefault(n.attr,n)
    for n in lst.walk():
        if n.type in (JUMP,LPTR): n.target=labs.get(n.attr)
def isafter(a,b,tail):
    n=a.next
    while n is not tail:
        if n is b: return True
        n=n.next
    return False
def revcc(op): return {'beq':'bne','bne':'beq','bcc':'bcs','bcs':'bcc','bhi':'bls','bls':'bhi','bge':'blt','blt':'bge','bgt':'ble','ble':'bgt','bpl':'bmi','bmi':'bpl','bvc':'bvs','bvs':'bvc','bhs':'blo','blo':'bhs'}[op]
def decref(lst,lab,cnt):
    if lab is None or lab.type!=LABEL: return
    lab.refc-=1
    if lab.refc<=0 and lab.linked: lst.unlink(lab); cnt['labels deleted']+=1   # decrefc unlinks at zero, in-walk
def kill(lst,n,cnt):
    if n.type in (JUMP,LPTR): decref(lst,n.target,cnt)
    lst.unlink(n)
def delabel(lst,cnt):
    for n in lst.walk():
        if n.type==LABEL: n.refc=0
    seg0=True                                  # segment state: 'enter code' -> segment 0
    for n in lst.walk():
        if n.type==SEG: seg0=True
        elif n.type==BAR and re.match(r'^(enter (pure|string|strn|shri|data)|\.(strn|shri|data|pure))',n.text): seg0=False
        if n.type==LABEL and (not seg0 or n.next.type==LPTR or not n.attr.startswith('L')): n.refc+=1
    for n in lst.walk():
        if n.type in (JUMP,LPTR) and n.target is not None:
            lab=n.target
            while lab.next.type==LABEL: lab=lab.next          # last label of the run
            n.target=lab; n.attr=lab.attr; lab.refc+=1
    for n in list(lst.walk()):
        if n.type==LABEL and n.refc==0: lst.unlink(n); cnt['labels deleted']+=1
def jumps(lst,cnt):
    changed=0; n=lst.head.next; guard=0
    while n is not lst.tail:
        guard+=1
        if guard>2000000: raise RuntimeError('jumps() did not converge (guard)')
        t=n.type; restart=False
        if t in (JUMP,LPTR) and n.target is not None:                       # T1
            q=n.target; p=q
            while True:
                if p.type==LABEL: p=p.next; continue
                if p.type==JUMP and p.op=='bra' and p.target is not None and p.target is not q and p.target is not p.prev: p=p.target; continue
                break
            p=p.prev
            if p is not q:
                p.refc+=1; n.attr=p.attr; n.target=p; decref(lst,q,cnt); changed+=1; cnt['jumps to a jump']+=1
        if t==JUMP and n.op!='bra':                                          # T2
            q=n.next
            if q.type==JUMP and q.op=='bra' and q.next.type==LABEL and n.target is q.next:
                q.op=revcc(n.op); q.text=q.op+q.text[len(n.op)- (len(n.op)-len(q.op)):] if False else q.op+'\t'+q.attr
                kill(lst,n,cnt); changed+=1; cnt['conditional jumps over a jump']+=1; restart=True
        if not restart and t==JUMP and n.target is n.next:                  # T3
            kill(lst,n,cnt); changed+=1; cnt['jumps to next']+=1; restart=True
        if not restart and t==JUMP and n.op=='bra':
            lab=n.next                                                        # 4a
            if lab.type==LABEL:
                p=lab.next; q=None; fp=None
                while p is not lst.tail:
                    if q is None:
                        if p.type==LABEL and p is n.target: q=p
                    elif p.type==JUMP and p.op=='bra' and p.target is lab: fp=p; break
                    p=p.next
                if q is not None and fp is not None:
                    # block [q .. p->prev] (trailing labels included) moves before lab;
                    # n takes p's slot -- after the body, so the body falls into `bra test`
                    blk=lst.cut(q,fp.prev); succ=fp.next
                    lst.unlink(n); lst.insert_before(succ,n); lst.paste_before(lab,blk)
                    kill(lst,fp,cnt)                      # decref(lab) last: may unlink lab now
                    changed+=1; cnt['extra jumps (4a)']+=1; restart=True
            if not restart and n.target is not None and isafter(n,n.target,lst.tail):   # 4b
                q=n.target; p=q.prev
                if p.type==JUMP and p.op=='bra' and p.target is not None and isafter(q,p.target,lst.tail):
                    lab=p.target
                    B=lst.cut(n.next,p.prev) if n.next is not p else []
                    lst.unlink(p)
                    Cc=lst.cut(q,lab.prev)
                    lst.paste_before(n,Cc); lst.unlink(n); lst.insert_before(lab,n); lst.paste_before(lab,B)
                    n.target=lab; n.attr=lab.attr; lab.refc+=1; decref(lst,q,cnt); decref(lst,p.target,cnt)
                    changed+=1; cnt['extra jumps (4b)']+=1; restart=True
        n=lst.head.next if restart else n.next
    return changed

_NEWLAB=[20001]
def sameinsn(a,b):
    if a.type!=b.type: return False
    if a.type==INSN:  return a.text.replace('\t',' ').strip()==b.text.replace('\t',' ').strip()
    if a.type==JUMP:  return a.op==b.op and a.attr==b.attr
    if a.type==LPTR:  return a.attr==b.attr
    return False                              # RET/SEG/BAR never merge
def getlabel(lst,node):
    if node.type==LABEL: node.refc+=1; return node
    lab=N(LABEL,attr='L%d'%_NEWLAB[0]); _NEWLAB[0]+=1; lab.refc=1
    lst.insert_before(node,lab); return lab
def merge(lst,keep,victim,cnt,counter):
    while True:
        keep=keep.prev
        if keep is lst.head or keep.type in (LABEL,LPTR): return
        victim=victim.prev
        if victim is lst.head or victim.type in (LABEL,LPTR): return
        if not sameinsn(keep,victim): return
        keep=getlabel(lst,keep)
        if victim.type in (JUMP,LPTR): decref(lst,victim.target,cnt)
        victim.type=JUMP; victim.op='bra'; victim.attr=keep.attr; victim.target=keep; victim.text='bra\t'+keep.attr
        cnt[counter]+=1; cnt['_changed']+=1
def crossjump(lst,cnt):
    cnt['_changed']=0; n=lst.head.next
    while n is not lst.tail:
        if n.type==JUMP and n.op=='bra' and n.target is not None:
            merge(lst,n.target,n,cnt,'cross jumps')
        n=n.next
    return cnt.pop('_changed')
def commonseq(lst,cnt):
    cnt['_changed']=0; first=lst.head.next
    while first is not lst.tail:
        if first.type==JUMP and first.op=='bra' and first.target is not None and first.target.type==LABEL:
            later=first.next
            while later is not lst.tail:
                if later.type==JUMP and later.op=='bra' and later.target is first.target and later is not first:
                    merge(lst,first,later,cnt,'common sequences')
                later=later.next
        first=first.next
    return cnt.pop('_changed')

def deadcode(lst,cnt):
    changed=0; n=lst.head.next
    while n is not lst.tail:                       # walk the LIVE list; never follow a killed node
        if (n.type==JUMP and n.op=='bra') or n.type==RET:
            p=n.next
            while p.type==LPTR: p=p.next
            while p is not lst.tail and p.type not in (LABEL,BAR,SEG):
                nx=p.next; kill(lst,p,cnt); cnt['dead instructions']+=1; changed+=1; p=nx
        n=n.next
    return changed
MERGE=False
def simulate(nodes,maxrounds=80):
    lst=List(nodes); resolve(lst); cnt={k:0 for k in ('labels deleted','dead instructions','jumps to a jump','conditional jumps over a jump','jumps to next','extra jumps (4a)','extra jumps (4b)','cross jumps','common sequences')}
    for r in range(maxrounds):
        delabel(lst,cnt); ch=jumps(lst,cnt)
        if MERGE: ch+=crossjump(lst,cnt); ch+=commonseq(lst,cnt)
        ch+=deadcode(lst,cnt)
        if not ch: break
    delabel(lst,cnt)
    return lst,cnt,r+1
def norm(n): return (n.attr+':') if n.type==LABEL else (n.op+' '+n.attr if n.type==JUMP else n.text)
if __name__=='__main__':
    fn=sys.argv[1]; inp=sys.argv[2]; ref=sys.argv[3]
    nodes=parse(inp,fn)
    from collections import Counter; print("input census:",dict(Counter(n.type for n in nodes)))
    lst,cnt,rounds=simulate(nodes)
    print("rounds:",rounds," counts:",cnt)
    sim=[norm(n) for n in lst.walk() if n.type in (LABEL,JUMP,INSN,RET,LPTR,SEG)]
    refn=[norm(n) for n in parse(ref,fn) if n.type in (LABEL,JUMP,INSN,RET,LPTR,SEG)]
    import difflib
    sm=difflib.SequenceMatcher(a=refn,b=sim,autojunk=False); same=sum(b.size for b in sm.get_matching_blocks())
    print("merge-off object: %d nodes; simulated: %d; matching %d"%(len(refn),len(sim),same))
    k=0
    for tag,i1,i2,j1,j2 in sm.get_opcodes():
        if tag=='equal': continue
        k+=1
        if k<=8: print("  %-7s ref[%d:%d]=%s  sim[%d:%d]=%s"%(tag,i1,i2,refn[i1:i2][:6],j1,j2,sim[j1:j2][:6]))
    print("  (%d differing hunks)"%k)
