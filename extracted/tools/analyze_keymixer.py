from m68k import Halt
from tos import TOS, TEXTB, BASEP
from disk import load_stx
D="/Users/sarnau/Downloads/Bards Tale/disks/"
prg=open('fsA/BARD.PRG','rb').read()
c=TOS(prg)
c.secs=load_stx(D+"bard_s_tale_electronic_arts_usa_a.stx"); c.secs_b=load_stx(D+"bard_s_tale_electronic_arts_usa_b.stx")
log={'l1':[], 'l2':[], 'poly':[], 'ea':set()}
state={}
def tr(cpu,op):
    p=cpu.pc_cur
    if p==0x3b5f0: state['a1_before']=True
    if p==0x3b5fc:
        state['a1']=cpu.a[1]; state['ea_seed']=(cpu.a[1]+0x1478)&0xFFFFFF
        state['seed']=cpu.rw((cpu.a[1]+0x1478)&0xFFFFFF)
        state['poly0']=cpu.rw((cpu.a[1]+0x147a)&0xFFFFFF)
        state['a0_start']=cpu.a[0]; state['d5']=cpu.d[5]&0xFFFF
    if p==0x3b602: log['l1'].append(cpu.a[0])
    if p==0x3b620:
        state['a0_end']=cpu.a[0]; state['crc1']=cpu.d[0]&0xFFFF; state['d3_l1']=cpu.d[3]&0xFFFF
    if p==0x3b624: state['d5_2']=cpu.rw(0x3b724)
    if p==0x3b630: log['l2'].append(cpu.a[0])
    if p==0x3b64e:
        state['crc2']=cpu.d[0]&0xFFFF; state['a0_end2']=cpu.a[0]
    if p==0x3b660: state['key_d3']=cpu.d[3]&0xFFFF; raise Halt("after mixer")
c.trace=tr
try: c.run(maxi=40_000_000)
except Halt as e: pass
s=state
print(f"a1 base                = ${s['a1']:08X}   (24-bit ${s['a1']&0xFFFFFF:06X})")
print(f"  $1478(a1) seed  addr = ${s['ea_seed']:06X}  = basepage+${s['ea_seed']-BASEP:02X}   value=${s['seed']:04X}")
print(f"  $147A(a1) poly  addr = ${s['ea_seed']+2:06X}  = basepage+${s['ea_seed']+2-BASEP:02X}   value=${s['poly0']:04X}")
print()
print(f"loop 1: a0 ${s['a0_start']:06X}..${s['a0_end']:06X}  = buffer+0..{s['a0_end']-s['a0_start']}  "
      f"({len(log['l1'])} words, d5 init=${s['d5']:04X})")
print(f"        result CRC1 = ${s['crc1']:04X}, d3 last-loaded poly = ${s['d3_l1']:04X}")
print(f"loop 2: a0 ${log['l2'][0]:06X}..${s['a0_end2']:06X}  = stub key table, {len(log['l2'])} words "
      f"(count from $3B724 = ${s['d5_2']:04X})")
print(f"        result CRC2 = ${s['crc2']:04X}")
print(f"\nFINAL KEY d3 handed to the big XOR loop = ${s['key_d3']:04X}")
# what regions of the sector buffer does loop 1 cover?
a5=s['a0_start']; n=s['a0_end']-a5
print(f"\nloop-1 coverage of the 4608-byte track-79 buffer: bytes 0..{n-1} (0x{n:X})")
for lo,hi,what in [(0x000,0x200,'sector $F7 (overlapping, CRC-err)'),
                   (0x200,0x400,'copy of sector 9 ("HLS DUPLICATION")'),
                   (0x400,0x600,'sector $F5'),
                   (0x600,0x800,'sector $F6 (index-crossing, CRC-err)')]:
    cov=max(0,min(hi,n)-lo)
    print(f"   0x{lo:03X}-0x{hi-1:03X}  {what:<38} covered {cov}/{hi-lo} bytes")
