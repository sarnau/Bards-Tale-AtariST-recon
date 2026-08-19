from m68k import Halt
from tos import TOS, TEXTB
from disk import load_stx
from capstone import *
md=Cs(CS_ARCH_M68K, CS_MODE_BIG_ENDIAN|CS_MODE_M68K_000)
D="/Users/sarnau/Downloads/Bards Tale/disks/"
prg=open('fsA/BARD.PRG','rb').read()
c=TOS(prg)
c.secs=load_stx(D+"bard_s_tale_electronic_arts_usa_a.stx"); c.secs_b=load_stx(D+"bard_s_tale_electronic_arts_usa_b.stx")
DEND=TEXTB+c.tlen+c.dlen; STUB=DEND-0x216
seen={}
def tr(cpu,op):
    if cpu.pc_cur==TEXTB and cpu.icount>1000: raise Halt("entry")
    p=cpu.pc_cur
    if STUB-0x30<=p<DEND and p not in seen: seen[p]=bytes(cpu.mem[p:p+10])
c.trace=tr
try: c.run(maxi=40_000_000)
except Halt: pass
for p in sorted(seen):
    if p < 0x3b5d8: continue
    i=next(md.disasm(seen[p],p),None)
    mk='   <<<< writes output' if p==0x3b678 else ''
    print(f"  {p:06x}: {i.bytes.hex():<18} {i.mnemonic:<8} {i.op_str}{mk}" if i else f"  {p:06x}: ???")
