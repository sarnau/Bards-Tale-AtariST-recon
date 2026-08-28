"""A small Z80 disassembler: enough to read a loader."""
R=['b','c','d','e','h','l','(hl)','a']
RP=['bc','de','hl','sp']; RP2=['bc','de','hl','af']
CC=['nz','z','nc','c','po','pe','p','m']
ALU=['add a,','adc a,','sub ','sbc a,','and ','xor ','or ','cp ']
ROT=['rlc','rrc','rl','rr','sla','sra','sll','srl']
def _n(b,i): return b[i]
def _nn(b,i): return b[i]|(b[i+1]<<8)
def dis1(b,i,base=0):
    """-> (length, text)"""
    s=i; op=b[i]; i+=1
    ix=None
    if op in (0xDD,0xFD):
        ix='ix' if op==0xDD else 'iy'; op=b[i]; i+=1
        if op==0xCB:
            d=b[i]; i+=1; op2=b[i]; i+=1
            d=d-256 if d>127 else d
            y=(op2>>3)&7; z=op2&7
            if op2<0x40: return i-s,"%s (%s%+d)"%(ROT[y],ix,d)
            nm=['bit','res','set'][(op2>>6)-1]
            return i-s,"%s %d,(%s%+d)"%(nm,y,ix,d)
    def reg(r):
        if ix is None or r not in (4,5,6): return R[r]
        return {4:ix+'h',5:ix+'l'}[r] if r!=6 else None
    def mem():
        nonlocal i
        d=b[i]; i+=1; d=d-256 if d>127 else d
        return "(%s%+d)"%(ix,d)
    def rr(r):
        if ix is None: return R[r]
        if r==6: return mem()
        return {4:ix+'h',5:ix+'l'}.get(r,R[r])
    def rp(p):
        n=RP[p]
        return ix if (ix and n=='hl') else n
    if op==0xCB:
        op2=b[i]; i+=1; y=(op2>>3)&7; z=op2&7
        if op2<0x40: return i-s,"%s %s"%(ROT[y],R[z])
        nm=['bit','res','set'][(op2>>6)-1]
        return i-s,"%s %d,%s"%(nm,y,R[z])
    if op==0xED:
        op2=b[i]; i+=1; y=(op2>>3)&7; z=op2&7
        ED={0x44:'neg',0x45:'retn',0x4d:'reti',0x46:'im 0',0x56:'im 1',0x5e:'im 2',
            0x57:'ld a,i',0x5f:'ld a,r',0x47:'ld i,a',0x4f:'ld r,a',
            0x67:'rrd',0x6f:'rld',0xa0:'ldi',0xa8:'ldd',0xb0:'ldir',0xb8:'lddr',
            0xa1:'cpi',0xa9:'cpd',0xb1:'cpir',0xb9:'cpdr',
            0xa2:'ini',0xaa:'ind',0xb2:'inir',0xba:'indr',
            0xa3:'outi',0xab:'outd',0xb3:'otir',0xbb:'otdr'}
        if op2 in ED: return i-s,ED[op2]
        if z==2: return i-s,"%s hl,%s"%('sbc' if not (y&1) else 'adc',RP[y>>1])
        if z==3:
            nn=_nn(b,i); i+=2
            return i-s,("ld (%04x),%s"%(nn,RP[y>>1])) if not(y&1) else ("ld %s,(%04x)"%(RP[y>>1],nn))
        if z==0: return i-s,"in %s,(c)"%R[y]
        if z==1: return i-s,"out (c),%s"%R[y]
        return i-s,"ed %02x"%op2
    x,y,z=op>>6,(op>>3)&7,op&7
    if op==0x00: return i-s,"nop"
    if op==0x76: return i-s,"halt"
    if x==1:
        a=rr(y); bq=rr(z)
        return i-s,"ld %s,%s"%(a,bq)
    if x==2:
        return i-s,"%s%s"%(ALU[y],rr(z))
    if x==0:
        if z==0:
            if y==0: return i-s,"nop"
            if y==1: return i-s,"ex af,af'"
            d=b[i]; i+=1; d=d-256 if d>127 else d
            t=base+(i-s)+ (s) + d if False else base+i+d
            if y==2: return i-s,"djnz %04x"%t
            if y==3: return i-s,"jr %04x"%t
            return i-s,"jr %s,%04x"%(CC[y-4],t)
        if z==1:
            if y&1: return i-s,"add %s,%s"%(rp(2) if ix else 'hl',rp(y>>1))
            nn=_nn(b,i); i+=2; return i-s,"ld %s,%04x"%(rp(y>>1),nn)
        if z==2:
            m={0:"ld (bc),a",1:"ld a,(bc)",2:"ld (de),a",3:"ld a,(de)"}
            if y<4: return i-s,m[y]
            nn=_nn(b,i); i+=2
            h=rp(2)
            return i-s,{4:"ld (%04x),%s"%(nn,h),5:"ld %s,(%04x)"%(h,nn),
                        6:"ld (%04x),a"%nn,7:"ld a,(%04x)"%nn}[y]
        if z==3: return i-s,"%s %s"%('inc' if not(y&1) else 'dec',rp(y>>1))
        if z in (4,5):
            t=rr(y); return i-s,"%s %s"%('inc' if z==4 else 'dec',t)
        if z==6:
            t=rr(y); n=b[i]; i+=1; return i-s,"ld %s,%02x"%(t,n)
        return i-s,["rlca","rrca","rla","rra","daa","cpl","scf","ccf"][y]
    # x==3
    if z==0: return i-s,"ret %s"%CC[y]
    if z==1:
        if not (y&1): return i-s,"pop %s"%(ix if RP2[y>>1]=='hl' and ix else RP2[y>>1])
        return i-s,["ret","exx","jp (%s)"%(ix or 'hl'),"ld sp,%s"%(ix or 'hl')][y>>1]
    if z==2:
        nn=_nn(b,i); i+=2; return i-s,"jp %s,%04x"%(CC[y],nn)
    if z==3:
        if y==0: nn=_nn(b,i); i+=2; return i-s,"jp %04x"%nn
        if y==2: n=b[i]; i+=1; return i-s,"out (%02x),a"%n
        if y==3: n=b[i]; i+=1; return i-s,"in a,(%02x)"%n
        return i-s,["","","","","ex (sp),%s"%(ix or 'hl'),"ex de,hl","di","ei"][y]
    if z==4:
        nn=_nn(b,i); i+=2; return i-s,"call %s,%04x"%(CC[y],nn)
    if z==5:
        if not (y&1): return i-s,"push %s"%(ix if RP2[y>>1]=='hl' and ix else RP2[y>>1])
        nn=_nn(b,i); i+=2; return i-s,"call %04x"%nn
    if z==6:
        n=b[i]; i+=1; return i-s,"%s%02x"%(ALU[y],n)
    return i-s,"rst %02x"%(y*8)
def dis(b,org=0,start=0,end=None):
    out=[];i=start; end=len(b) if end is None else end
    while i<end:
        try: ln,t=dis1(b,i,org)
        except IndexError: break
        out.append((org+i,b[i:i+ln],t)); i+=ln
    return out
