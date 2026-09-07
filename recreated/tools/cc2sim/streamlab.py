"""Edit cc2's INPUT stream in memory, simulate merge-off, compare against the program."""
import sys,re,difflib
import pathlib
_here=pathlib.Path(__file__).resolve().parent
sys.path.insert(0,str(_here)); sys.path.insert(0,str(_here.parent))
import cc2sim as C, verify_c as V
FORM={'andi':'and','ori':'or','eori':'eor','addi':'add','subi':'sub','cmpi':'cmp','adda':'add','suba':'sub','cmpa':'cmp','movea':'move','addq':'add','subq':'sub'}
def base(tok):
    m=re.match(r'^([a-z]+)(\.[bwls])?(\s.*)?$',tok); 
    return tok if not m else FORM.get(m.group(1),m.group(1))+(m.group(2) or '')+(m.group(3) or '')
def clean(seq): return [base(t) for t in seq if not re.match(r'^(link|unlk|rts)\b',t)]
def code(x):
    walk=x.walk() if hasattr(x,'walk') else iter(x); out=[]
    for n in walk:
        if n.type==C.JUMP: out.append(V.norm_mwc(n.op+' '+n.attr))
        elif n.type==C.INSN: out.append(V.norm_mwc(n.text.replace('\t',' ')))
    return clean(out)
def program(fn):
    a=V.addresses()[fn]; return clean([V.norm_program(l.split(':',1)[1]) for l in (V.ACACHE/("%08x.s"%a)).read_text().splitlines() if ':' in l and l.strip()])
def J(op,lab):   n=C.N(C.JUMP,op+'\t'+lab,op=op); n.attr=lab; return n
def I(text):     return C.N(C.INSN,text)
def L(name):     return C.N(C.LABEL,attr=name)
def find(nodes,pred,start=0):
    for i in range(start,len(nodes)):
        if pred(nodes[i]): return i
    raise KeyError
def report(tag,nodes,fn,limit=10):
    sim=code(C.simulate(list(nodes))[0]); P=program(fn)
    sm=difflib.SequenceMatcher(a=P,b=sim,autojunk=False); same=sum(b.size for b in sm.get_matching_blocks())
    print("== %s: program %d vs sim merge-off %d, matching %d, wrong %d"%(tag,len(P),len(sim),same,max(len(P),len(sim))-same)); k=0
    for t,i1,i2,j1,j2 in sm.get_opcodes():
        if t=='equal': continue
        k+=1
        if k<=limit: print("   %-7s P[%d:%d]=%s\n           S[%d:%d]=%s"%(t,i1,i2,P[i1:i2][:8],j1,j2,sim[j1:j2][:8]))
    print("   (%d hunks)"%k); return max(len(P),len(sim))-same
