import struct
from collections import deque

MEMSZ = 0x400000
class Halt(Exception): pass

def s8(v):  return v-0x100 if v & 0x80 else v
def s16(v): return v-0x10000 if v & 0x8000 else v
def s32(v): return v-0x100000000 if v & 0x80000000 else v

class CPU:
    def __init__(self):
        self.mem = bytearray(MEMSZ)
        self.hw  = {}
        self.hwlog = []
        self.d = [0]*8
        self.a = [0]*8
        self.x=self.n=self.z=self.v=self.c=0
        self.s = 1; self.imask = 3
        self.fp = 0; self.q = deque()
        self.icount = 0
        self.trace = None
        self.traplog = []

    # ---------- memory ----------
    def rb(self, ad):
        ad &= 0xFFFFFF
        if ad >= 0xFF0000:
            self.hwlog.append(('r8', ad, self.pc_cur)); return self.hw.get(ad, 0)
        return self.mem[ad]
    def rw(self, ad):
        ad &= 0xFFFFFF
        if ad >= 0xFF0000:
            self.hwlog.append(('r16', ad, self.pc_cur))
            return (self.hw.get(ad,0)<<8)|self.hw.get(ad+1,0)
        return (self.mem[ad]<<8)|self.mem[ad+1]
    def rl(self, ad): return (self.rw(ad)<<16)|self.rw(ad+2)
    def wb(self, ad, v):
        ad &= 0xFFFFFF; v &= 0xFF
        if ad >= 0xFF0000:
            self.hwlog.append(('w8', ad, self.pc_cur, v)); self.hw[ad]=v; return
        self.mem[ad]=v
    def ww(self, ad, v):
        ad &= 0xFFFFFF; v &= 0xFFFF
        if ad >= 0xFF0000:
            self.hwlog.append(('w16', ad, self.pc_cur, v)); self.hw[ad]=v>>8; self.hw[ad+1]=v&0xFF; return
        self.mem[ad]=v>>8; self.mem[ad+1]=v&0xFF
    def wl(self, ad, v): self.ww(ad, (v>>16)&0xFFFF); self.ww(ad+2, v&0xFFFF)

    # ---------- prefetch ----------
    def peek_addr(self): return (self.fp - 2*len(self.q)) & 0xFFFFFF
    def fill(self):
        while len(self.q) < 2:
            self.q.append(self.rw(self.fp)); self.fp = (self.fp+2) & 0xFFFFFF
    def next_word(self):
        if not self.q: self.fill()
        return self.q.popleft()
    def jump(self, ad):
        self.fp = ad & 0xFFFFFF; self.q.clear(); self.fill()

    # ---------- flags ----------
    def setnz(self, v, sz):
        m = {1:0x80,2:0x8000,4:0x80000000}[sz]
        self.n = 1 if v & m else 0
        self.z = 1 if (v & (m*2-1)) == 0 else 0

    def do_add(self, s_, d_, sz, x=0):
        m = {1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]; sb = (m>>1)+1
        r = (s_ + d_ + x) & m
        sm = s_ & sb; dm = d_ & sb; rm = r & sb
        self.c = self.x = 1 if (s_ + d_ + x) > m else 0
        self.v = 1 if (sm==dm and rm!=sm) else 0
        self.n = 1 if rm else 0
        self.z = (1 if r==0 else 0) if not x else (self.z and r==0)
        return r
    def do_sub(self, s_, d_, sz, x=0, cmp_=False):
        m = {1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]; sb=(m>>1)+1
        r = (d_ - s_ - x) & m
        sm=s_&sb; dm=d_&sb; rm=r&sb
        borrow = 1 if (d_ - s_ - x) < 0 else 0
        self.c = borrow
        if not cmp_: self.x = borrow
        self.v = 1 if (sm!=dm and rm==sm) else 0
        self.n = 1 if rm else 0
        self.z = (1 if r==0 else 0) if not x else (self.z and r==0)
        return r
    def logic_flags(self, r, sz):
        self.setnz(r, sz); self.v=0; self.c=0

    def ccr(self):
        return (self.x<<4)|(self.n<<3)|(self.z<<2)|(self.v<<1)|self.c
    def set_ccr(self, v):
        self.x=(v>>4)&1; self.n=(v>>3)&1; self.z=(v>>2)&1; self.v=(v>>1)&1; self.c=v&1
    def sr(self):
        return (self.s<<13)|(self.imask<<8)|self.ccr()
    def set_sr(self, v):
        self.s=(v>>13)&1; self.imask=(v>>8)&7; self.set_ccr(v&0xFF)

    def cond(self, cc):
        n,z,v,c = self.n,self.z,self.v,self.c
        return [1,0,(not c) and (not z),c or z,not c,c,not z,z,not v,v,not n,n,
                (n and v) or ((not n) and (not v)),
                (n and not v) or ((not n) and v),
                ((n and v) or ((not n) and (not v))) and not z,
                z or (n and not v) or ((not n) and v)][cc] and 1 or 0

    # ---------- effective address ----------
    def ext_index(self, base):
        e = self.next_word()
        ri = (e>>12)&7; ra = (e>>15)&1
        val = self.a[ri] if ra else self.d[ri]
        if not (e & 0x800): val = s16(val & 0xFFFF)
        else: val = s32(val)
        return (base + val + s8(e & 0xFF)) & 0xFFFFFF

    def ea_addr(self, mode, reg, sz):
        if mode == 2: return self.a[reg]
        if mode == 3:
            ad = self.a[reg]
            inc = sz if not (reg==7 and sz==1) else 2
            self.a[reg] = (ad+inc) & 0xFFFFFFFF
            return ad
        if mode == 4:
            dec = sz if not (reg==7 and sz==1) else 2
            self.a[reg] = (self.a[reg]-dec) & 0xFFFFFFFF
            return self.a[reg]
        if mode == 5: return (self.a[reg] + s16(self.next_word())) & 0xFFFFFF
        if mode == 6: return self.ext_index(self.a[reg])
        if mode == 7:
            if reg == 0: return s16(self.next_word()) & 0xFFFFFF
            if reg == 1: return ((self.next_word()<<16)|self.next_word()) & 0xFFFFFF
            if reg == 2:
                base = self.peek_addr(); return (base + s16(self.next_word())) & 0xFFFFFF
            if reg == 3:
                base = self.peek_addr(); return self.ext_index(base)
        raise Halt(f"bad EA mode {mode}/{reg}")

    def ea_read(self, mode, reg, sz):
        if mode == 0:
            v = self.d[reg]
        elif mode == 1:
            v = self.a[reg]
        elif mode == 7 and reg == 4:
            if sz == 1: return self.next_word() & 0xFF
            if sz == 2: return self.next_word()
            return (self.next_word()<<16)|self.next_word()
        else:
            ad = self.ea_addr(mode, reg, sz)
            return self.rb(ad) if sz==1 else (self.rw(ad) if sz==2 else self.rl(ad))
        return v & {1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]

    def ea_write(self, mode, reg, sz, val):
        if mode == 0:
            m = {1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
            self.d[reg] = (self.d[reg] & ~m | (val & m)) & 0xFFFFFFFF
        elif mode == 1:
            self.a[reg] = (s16(val) if sz==2 else val) & 0xFFFFFFFF
        else:
            ad = self.ea_addr(mode, reg, sz)
            (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(ad, val)

    # ---------- run ----------
    def step(self):
        self.pc_cur = self.peek_addr()
        op = self.next_word()
        self.fill()
        if self.trace: self.trace(self, op)
        self.icount += 1
        h = (op >> 12)
        getattr(self, f'op{h:x}')(op)

    def run(self, maxi=50_000_000, stop=None):
        while self.icount < maxi:
            if stop and stop(self): return 'stop'
            self.step()
        return 'maxi'

SZ = {0:1, 1:2, 2:4}

def _install():
    def op0(self, op):
        mode=(op>>3)&7; reg=op&7; dyn=(op>>9)&7
        if (op & 0x0F00) == 0x0800 or (op & 0xF100) == 0x0100:
            # BTST/BCHG/BCLR/BSET
            if (op & 0x0F00) == 0x0800:
                bit = self.next_word() & 0xFF; kind = (op>>6)&3
            else:
                bit = self.d[dyn] & 0xFF; kind = (op>>6)&3
            if mode == 0:
                bit &= 31; v = self.d[reg]; self.z = 0 if (v>>bit)&1 else 1
                if kind==1: self.d[reg] = v ^ (1<<bit)
                elif kind==2: self.d[reg] = v & ~(1<<bit) & 0xFFFFFFFF
                elif kind==3: self.d[reg] = v | (1<<bit)
            else:
                bit &= 7; ad = self.ea_addr(mode, reg, 1) if mode!=7 or reg<4 else None
                if ad is None: raise Halt("btst imm")
                v = self.rb(ad); self.z = 0 if (v>>bit)&1 else 1
                if kind==1: self.wb(ad, v ^ (1<<bit))
                elif kind==2: self.wb(ad, v & ~(1<<bit))
                elif kind==3: self.wb(ad, v | (1<<bit))
            return
        sz = SZ[(op>>6)&3]
        # immediate group
        imm = self.ea_read(7,4,sz)
        typ = (op>>9)&7
        if mode==7 and reg==4:   # to CCR / SR
            if typ==0: (self.set_sr(self.sr()|imm) if sz==2 else self.set_ccr(self.ccr()|imm))
            elif typ==1: (self.set_sr(self.sr()&imm) if sz==2 else self.set_ccr(self.ccr()&imm))
            elif typ==5: (self.set_sr(self.sr()^imm) if sz==2 else self.set_ccr(self.ccr()^imm))
            else: raise Halt("imm to sr")
            return
        if typ == 6:  # CMPI
            d_ = self.ea_read(mode,reg,sz); self.do_sub(imm,d_,sz,cmp_=True); return
        ad = None
        if mode not in (0,1):
            ad = self.ea_addr(mode,reg,sz)
            d_ = self.rb(ad) if sz==1 else (self.rw(ad) if sz==2 else self.rl(ad))
        else:
            d_ = self.d[reg] & {1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
        if typ==0:   r = d_|imm;  self.logic_flags(r,sz)
        elif typ==1: r = d_&imm;  self.logic_flags(r,sz)
        elif typ==2: r = self.do_sub(imm,d_,sz)
        elif typ==3: r = self.do_add(imm,d_,sz)
        elif typ==5: r = d_^imm;  self.logic_flags(r,sz)
        else: raise Halt(f"imm typ {typ}")
        if ad is None:
            m={1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]; self.d[reg]=(self.d[reg]&~m|(r&m))&0xFFFFFFFF
        else:
            (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(ad, r)

    def move(self, op, sz):
        sm=(op>>3)&7; sr_=op&7; dm=(op>>6)&7; dr=(op>>9)&7
        v = self.ea_read(sm, sr_, sz)
        if dm == 1:
            self.a[dr] = (s16(v) if sz==2 else v) & 0xFFFFFFFF; return
        self.setnz(v, sz); self.v=0; self.c=0
        self.ea_write(dm, dr, sz, v)
    def op1(self,op): move(self,op,1)
    def op2(self,op): move(self,op,4)
    def op3(self,op): move(self,op,2)

    def op4(self, op):
        mode=(op>>3)&7; reg=op&7
        if (op & 0x01C0) == 0x01C0:   # LEA
            self.a[(op>>9)&7] = self.ea_addr(mode,reg,4); return
        if (op & 0xFFF0) == 0x4E40:   # TRAP
            self.trap(op & 0xF); return
        if (op & 0xFFF8) == 0x4E50:   # LINK
            d = s16(self.next_word()); self.a[7]=(self.a[7]-4)&0xFFFFFFFF
            self.wl(self.a[7], self.a[reg]); self.a[reg]=self.a[7]
            self.a[7]=(self.a[7]+d)&0xFFFFFFFF; return
        if (op & 0xFFF8) == 0x4E58:   # UNLK
            self.a[7]=self.a[reg]; self.a[reg]=self.rl(self.a[7]); self.a[7]=(self.a[7]+4)&0xFFFFFFFF; return
        if op == 0x4E75:              # RTS
            t=self.rl(self.a[7]); self.a[7]=(self.a[7]+4)&0xFFFFFFFF; self.jump(t); return
        if op == 0x4E71: return       # NOP
        if op == 0x4E73:              # RTE
            sr_=self.rw(self.a[7]); t=self.rl(self.a[7]+2); self.a[7]=(self.a[7]+6)&0xFFFFFFFF
            self.set_sr(sr_); self.jump(t); return
        if op == 0x4E77:              # RTR
            self.set_ccr(self.rw(self.a[7])&0xFF); t=self.rl(self.a[7]+2)
            self.a[7]=(self.a[7]+6)&0xFFFFFFFF; self.jump(t); return
        if op == 0x4E70: return       # RESET
        if (op & 0xFFC0) == 0x4E80:   # JSR
            t=self.ea_addr(mode,reg,4); ret=self.peek_addr()
            self.a[7]=(self.a[7]-4)&0xFFFFFFFF; self.wl(self.a[7], ret); self.jump(t); return
        if (op & 0xFFC0) == 0x4EC0:   # JMP
            self.jump(self.ea_addr(mode,reg,4)); return
        if (op & 0xFFC0) == 0x4840:   # SWAP / PEA
            if mode == 0:
                v=self.d[reg]; v=((v>>16)|(v<<16))&0xFFFFFFFF; self.d[reg]=v
                self.setnz(v,4); self.v=0; self.c=0; return
            ad=self.ea_addr(mode,reg,4); self.a[7]=(self.a[7]-4)&0xFFFFFFFF
            self.wl(self.a[7], ad); return
        if (op & 0xFB80) == 0x4880 and ((op>>3)&7) is not None and (op & 0x0B80)==0x0880:
            pass
        if (op & 0xFB80) == 0x4880:   # MOVEM
            sz = 4 if (op & 0x40) else 2
            mask = self.next_word()
            to_mem = not (op & 0x0400)
            if to_mem and mode == 4:
                ad = self.a[reg]
                for i in range(16):
                    if mask & (1<<i):
                        r = 15-i
                        v = self.a[r-8] if r>=8 else self.d[r]
                        ad -= sz
                        (self.ww if sz==2 else self.wl)(ad, v & (0xFFFF if sz==2 else 0xFFFFFFFF))
                self.a[reg]=ad & 0xFFFFFFFF; return
            ad = self.ea_addr(mode, reg, sz) if mode!=3 else self.a[reg]
            if mode==3: pass
            for i in range(16):
                if mask & (1<<i):
                    if to_mem:
                        v = self.a[i-8] if i>=8 else self.d[i]
                        (self.ww if sz==2 else self.wl)(ad, v & (0xFFFF if sz==2 else 0xFFFFFFFF))
                    else:
                        v = self.rw(ad) if sz==2 else self.rl(ad)
                        if sz==2: v = s32(s16(v)) & 0xFFFFFFFF
                        if i>=8: self.a[i-8]=v
                        else: self.d[i]=v
                    ad += sz
            if mode==3: self.a[reg]=ad & 0xFFFFFFFF
            return
        sub = (op>>8)&0xF
        sz3 = (op>>6)&3
        if sub == 0 and sz3 != 3:      # NEGX
            sz=SZ[sz3]; v=self.ea_read(mode,reg,sz); r=self.do_sub(v,0,sz,self.x)
            self.ea_write(mode,reg,sz,r) if mode!=0 else self.ea_write(0,reg,sz,r); return
        if sub == 2 and sz3 != 3:      # CLR
            sz=SZ[sz3]
            if mode!=0: self.ea_read(mode,reg,sz) if False else None
            self.ea_write(mode,reg,sz,0); self.n=0;self.z=1;self.v=0;self.c=0; return
        if sub == 4 and sz3 != 3:      # NEG
            sz=SZ[sz3]
            if mode==0: v=self.d[reg]&{1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]; r=self.do_sub(v,0,sz); self.ea_write(0,reg,sz,r)
            else:
                ad=self.ea_addr(mode,reg,sz); v=self.rb(ad) if sz==1 else (self.rw(ad) if sz==2 else self.rl(ad))
                r=self.do_sub(v,0,sz); (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(ad,r)
            return
        if sub == 6 and sz3 != 3:      # NOT
            sz=SZ[sz3]; m={1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
            if mode==0: r=(~self.d[reg])&m; self.ea_write(0,reg,sz,r)
            else:
                ad=self.ea_addr(mode,reg,sz); v=self.rb(ad) if sz==1 else (self.rw(ad) if sz==2 else self.rl(ad))
                r=(~v)&m; (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(ad,r)
            self.logic_flags(r,sz); return
        if (op & 0xFFB8) == 0x4880:    # EXT
            if op & 0x40: v=s32(s16(self.d[reg]&0xFFFF))&0xFFFFFFFF; self.d[reg]=v; self.setnz(v,4)
            else:
                v=(self.d[reg]&0xFFFF0000)|(s8(self.d[reg]&0xFF)&0xFFFF); self.d[reg]=v; self.setnz(v,2)
            self.v=0;self.c=0; return
        if sub == 10:                  # TST / TAS
            if sz3 == 3:
                ad=self.ea_addr(mode,reg,1); v=self.rb(ad); self.setnz(v,1); self.v=0;self.c=0
                self.wb(ad, v|0x80); return
            sz=SZ[sz3]; v=self.ea_read(mode,reg,sz); self.setnz(v,sz); self.v=0;self.c=0; return
        if (op & 0xFFC0) == 0x40C0:    # MOVE SR,ea
            self.ea_write(mode,reg,2,self.sr()); return
        if (op & 0xFFC0) == 0x44C0:    # MOVE ea,CCR
            self.set_ccr(self.ea_read(mode,reg,2)&0xFF); return
        if (op & 0xFFC0) == 0x46C0:    # MOVE ea,SR
            self.set_sr(self.ea_read(mode,reg,2)); return
        if (op & 0x01C0) == 0x0180:    # CHK
            return
        raise Halt(f"unimpl 4xxx op={op:04x} @{self.pc_cur:06x}")

    def op5(self, op):
        mode=(op>>3)&7; reg=op&7; sz3=(op>>6)&3
        if sz3 == 3:
            cc=(op>>8)&0xF
            if mode == 1:              # DBcc
                base=self.peek_addr(); disp=s16(self.next_word())
                if not self.cond(cc):
                    v=(self.d[reg]-1)&0xFFFF
                    self.d[reg]=(self.d[reg]&0xFFFF0000)|v
                    if v != 0xFFFF: self.jump((base+disp)&0xFFFFFF)
                return
            val = 0xFF if self.cond(cc) else 0    # Scc
            self.ea_write(mode,reg,1,val); return
        sz=SZ[sz3]; data=(op>>9)&7; data = 8 if data==0 else data
        if mode == 1:
            if op & 0x0100: self.a[reg]=(self.a[reg]-data)&0xFFFFFFFF
            else: self.a[reg]=(self.a[reg]+data)&0xFFFFFFFF
            return
        if mode == 0:
            d_=self.d[reg]&{1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
            r=self.do_sub(data,d_,sz) if (op&0x0100) else self.do_add(data,d_,sz)
            self.ea_write(0,reg,sz,r); return
        ad=self.ea_addr(mode,reg,sz)
        d_=self.rb(ad) if sz==1 else (self.rw(ad) if sz==2 else self.rl(ad))
        r=self.do_sub(data,d_,sz) if (op&0x0100) else self.do_add(data,d_,sz)
        (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(ad,r)

    def op6(self, op):
        cc=(op>>8)&0xF; disp=op&0xFF
        base=self.peek_addr()
        if disp==0: d=s16(self.next_word())
        elif disp==0xFF: d=s32((self.next_word()<<16)|self.next_word())
        else: d=s8(disp); base=self.pc_cur+2
        tgt=(base+d)&0xFFFFFF
        if cc==0: self.jump(tgt); return                 # BRA
        if cc==1:                                        # BSR
            ret=self.peek_addr(); self.a[7]=(self.a[7]-4)&0xFFFFFFFF
            self.wl(self.a[7],ret); self.jump(tgt); return
        if self.cond(cc): self.jump(tgt)

    def op7(self, op):
        v=s32(s8(op&0xFF))&0xFFFFFFFF
        self.d[(op>>9)&7]=v; self.setnz(v,4); self.v=0;self.c=0

    def op8(self, op):
        mode=(op>>3)&7; reg=op&7; dn=(op>>9)&7; sz3=(op>>6)&3
        if sz3==3:                                       # DIVU/DIVS
            src=self.ea_read(mode,reg,2)
            if src==0: raise Halt("div0")
            d_=self.d[dn]
            if op & 0x0100:
                q,r = abs(s32(d_))//src, abs(s32(d_))%src
                if s32(d_)<0: q=-q; r=-r
                q&=0xFFFF; r&=0xFFFF
            else:
                q,r = d_//src, d_%src
                if q>0xFFFF: self.v=1; return
                self.v=0
            self.d[dn]=((r&0xFFFF)<<16)|(q&0xFFFF); self.setnz(q,2); self.c=0; return
        if (op & 0x01F0) == 0x0100: raise Halt("SBCD")
        sz=SZ[sz3]
        if op & 0x0100:
            s_=self.d[dn]; ad=self.ea_addr(mode,reg,sz)
            d_=self.rb(ad) if sz==1 else (self.rw(ad) if sz==2 else self.rl(ad))
            r=d_|s_; (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(ad,r)
        else:
            s_=self.ea_read(mode,reg,sz); m={1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
            r=(self.d[dn]&m)|s_; self.ea_write(0,dn,sz,r)
        self.logic_flags(r,sz)

    def addsub(self, op, is_sub):
        mode=(op>>3)&7; reg=op&7; dn=(op>>9)&7; sz3=(op>>6)&3
        if sz3==3:                                       # ADDA/SUBA
            sz = 2 if not (op & 0x0100) else 4
            v = self.ea_read(mode,reg,sz)
            if sz==2: v = s32(s16(v)) & 0xFFFFFFFF
            self.a[dn] = ((self.a[dn]-v) if is_sub else (self.a[dn]+v)) & 0xFFFFFFFF
            return
        sz=SZ[sz3]
        if (op & 0x0130) == 0x0100 and mode in (0,1):    # ADDX/SUBX
            if mode==0:
                m={1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
                s_=self.d[reg]&m; d_=self.d[dn]&m
                r=self.do_sub(s_,d_,sz,self.x) if is_sub else self.do_add(s_,d_,sz,self.x)
                self.ea_write(0,dn,sz,r); return
            sa=self.ea_addr(4,reg,sz); da=self.ea_addr(4,dn,sz)
            rdf = self.rb if sz==1 else (self.rw if sz==2 else self.rl)
            s_=rdf(sa); d_=rdf(da)
            r=self.do_sub(s_,d_,sz,self.x) if is_sub else self.do_add(s_,d_,sz,self.x)
            (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(da,r); return
        if op & 0x0100:
            s_=self.d[dn]&{1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
            ad=self.ea_addr(mode,reg,sz)
            d_=self.rb(ad) if sz==1 else (self.rw(ad) if sz==2 else self.rl(ad))
            r=self.do_sub(s_,d_,sz) if is_sub else self.do_add(s_,d_,sz)
            (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(ad,r)
        else:
            s_=self.ea_read(mode,reg,sz); d_=self.d[dn]&{1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
            r=self.do_sub(s_,d_,sz) if is_sub else self.do_add(s_,d_,sz)
            self.ea_write(0,dn,sz,r)
    def op9(self,op): addsub(self,op,True)
    def opd(self,op): addsub(self,op,False)

    def opb(self, op):
        mode=(op>>3)&7; reg=op&7; dn=(op>>9)&7; sz3=(op>>6)&3
        if sz3==3:                                       # CMPA
            sz = 2 if not (op & 0x0100) else 4
            v=self.ea_read(mode,reg,sz)
            if sz==2: v=s32(s16(v))&0xFFFFFFFF
            self.do_sub(v,self.a[dn],4,cmp_=True); return
        sz=SZ[sz3]
        if (op & 0x0100) and mode==1:                    # CMPM
            sa=self.ea_addr(3,reg,sz); da=self.ea_addr(3,dn,sz)
            rdf=self.rb if sz==1 else (self.rw if sz==2 else self.rl)
            self.do_sub(rdf(sa),rdf(da),sz,cmp_=True); return
        if op & 0x0100:                                  # EOR
            s_=self.d[dn]&{1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
            if mode==0:
                r=self.d[reg]&{1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]; r^=s_; self.ea_write(0,reg,sz,r)
            else:
                ad=self.ea_addr(mode,reg,sz)
                d_=self.rb(ad) if sz==1 else (self.rw(ad) if sz==2 else self.rl(ad))
                r=d_^s_; (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(ad,r)
            self.logic_flags(r,sz); return
        s_=self.ea_read(mode,reg,sz)                     # CMP
        self.do_sub(s_, self.d[dn]&{1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz], sz, cmp_=True)

    def opc(self, op):
        mode=(op>>3)&7; reg=op&7; dn=(op>>9)&7; sz3=(op>>6)&3
        if sz3==3:                                       # MULU/MULS
            src=self.ea_read(mode,reg,2)
            if op & 0x0100: r=(s16(src)*s16(self.d[dn]&0xFFFF))&0xFFFFFFFF
            else: r=(src*(self.d[dn]&0xFFFF))&0xFFFFFFFF
            self.d[dn]=r; self.setnz(r,4); self.v=0;self.c=0; return
        if (op & 0x01F8) == 0x0140:                      # EXG Dx,Dy
            self.d[dn],self.d[reg]=self.d[reg],self.d[dn]; return
        if (op & 0x01F8) == 0x0148:                      # EXG Ax,Ay
            self.a[dn],self.a[reg]=self.a[reg],self.a[dn]; return
        if (op & 0x01F8) == 0x0188:                      # EXG Dx,Ay
            self.d[dn],self.a[reg]=self.a[reg],self.d[dn]; return
        if (op & 0x01F0) == 0x0100: raise Halt("ABCD")
        sz=SZ[sz3]
        if op & 0x0100:
            s_=self.d[dn]; ad=self.ea_addr(mode,reg,sz)
            d_=self.rb(ad) if sz==1 else (self.rw(ad) if sz==2 else self.rl(ad))
            r=d_&s_; (self.wb if sz==1 else (self.ww if sz==2 else self.wl))(ad,r)
        else:
            s_=self.ea_read(mode,reg,sz); m={1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
            r=(self.d[dn]&m)&s_; self.ea_write(0,dn,sz,r)
        self.logic_flags(r,sz)

    def ope(self, op):
        sz3=(op>>6)&3
        if sz3==3:                                       # memory shift, 1 bit
            mode=(op>>3)&7; reg=op&7; typ=(op>>9)&3; left=(op>>8)&1
            ad=self.ea_addr(mode,reg,2); v=self.rw(ad)
            v,_=shift(self, typ, left, v, 1, 2); self.ww(ad,v); return
        sz=SZ[sz3]; reg=op&7; typ=(op>>3)&3; left=(op>>8)&1
        cnt = ((op>>9)&7) or 8
        if op & 0x20: cnt = self.d[(op>>9)&7] & 63
        m={1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]
        v = self.d[reg]&m
        v,_ = shift(self, typ, left, v, cnt, sz)
        self.d[reg]=(self.d[reg]&~m|(v&m))&0xFFFFFFFF

    def shift(self, typ, left, v, cnt, sz):
        m={1:0xFF,2:0xFFFF,4:0xFFFFFFFF}[sz]; bits=sz*8; sb=(m>>1)+1
        self.v=0
        if cnt==0:
            self.c=0; self.setnz(v,sz); return v,0
        for _ in range(cnt):
            if typ==0:      # ASL/ASR
                if left:
                    self.c=self.x=1 if v & sb else 0
                    nv=(v<<1)&m
                    if (nv & sb) != (v & sb): self.v=1
                    v=nv
                else:
                    self.c=self.x=v&1; v=((v>>1)|(v&sb))&m
            elif typ==1:    # LSL/LSR
                if left: self.c=self.x=1 if v&sb else 0; v=(v<<1)&m
                else: self.c=self.x=v&1; v=(v>>1)&m
            elif typ==2:    # ROXL/ROXR
                if left:
                    nc=1 if v&sb else 0; v=((v<<1)|self.x)&m; self.c=self.x=nc
                else:
                    nc=v&1; v=((v>>1)|(self.x*sb))&m; self.c=self.x=nc
            else:           # ROL/ROR
                if left:
                    self.c=1 if v&sb else 0; v=((v<<1)|self.c)&m
                else:
                    self.c=v&1; v=((v>>1)|(self.c*sb))&m
        self.setnz(v,sz)
        return v,0

    def opa(self,op): raise Halt(f"LINE-A {op:04x} @{self.pc_cur:06x}")
    def opf(self,op): raise Halt(f"LINE-F {op:04x} @{self.pc_cur:06x}")

    g=locals()
    for nm in ('op0','op1','op2','op3','op4','op5','op6','op7','op8','op9','opa','opb','opc','opd','ope','opf'):
        setattr(CPU, nm, g[nm])
    CPU.shift = shift
    CPU.move = move
_install()
