import sys
DUMPS=sys.argv[1] if len(sys.argv)>1 else '/tmp/mwcomb'   # dir with cc3 dumps: dump1(input) dump2off(merge-off) dump2on(merge-on)
import re,difflib,collections,sys,time,signal; import pathlib; sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent)); import cc2sim as C
from compare import key,KEEP,structural
def keyed(nodes):
    lst=C.List(nodes); return [k for k in (key(n) for n in lst.walk() if n.type in KEEP) if k]
L=open(DUMPS+'/dump1.txt',errors='replace').read().replace('\r','').splitlines()
fns=[re.search(r'global label\s+(\w+)_',l).group(1) for l in L if 'global label' in l]
tot=collections.Counter(); rows=[]
for fn in fns:
    def _alarm(s,f): raise RuntimeError('timeout 20s')
    signal.signal(signal.SIGALRM,_alarm); signal.alarm(20)
    try: lst,cnt,rounds=C.simulate(C.parse(DUMPS+'/dump1.txt',fn)); signal.alarm(0)
    except Exception as ex: signal.alarm(0); rows.append((fn,999,0,0)); print("ERR %-28s %s"%(fn,str(ex)[:60]),flush=True); continue
    tot.update(cnt)
    sim=structural([k for k in (key(n) for n in lst.walk() if n.type in KEEP) if k]); ref=structural(keyed(C.parse(DUMPS+'/dump2off.txt',fn)))
    sm=difflib.SequenceMatcher(a=ref,b=sim,autojunk=False); same=sum(b.size for b in sm.get_matching_blocks())
    rows.append((fn,max(len(ref),len(sim))-same,len(ref),rounds))
want={'jumps to a jump':73,'conditional jumps over a jump':80,'jumps to next':47,'extra jumps':69,'dead instructions':27,'labels deleted':157}
mine={'jumps to a jump':tot['jumps to a jump'],'conditional jumps over a jump':tot['conditional jumps over a jump'],'jumps to next':tot['jumps to next'],'extra jumps':tot['extra jumps (4a)']+tot['extra jumps (4b)'],'dead instructions':tot['dead instructions'],'labels deleted':tot['labels deleted']}
print("MODULE-WIDE counts vs cc2:")
for k in want: print("  %-30s cc2=%4d  sim=%4d  %s"%(k,want[k],mine[k],'OK' if want[k]==mine[k] else 'DIFF %+d'%(mine[k]-want[k])))
bad=[r for r in rows if r[1]!=0]
print("\nSTRUCTURAL ORDER: %d of %d exact. Non-exact:"%(len(rows)-len(bad),len(rows)))
for r in sorted(bad,key=lambda r:-r[1]): print("  %-32s wrong=%d nodes=%d rounds=%d"%r)
