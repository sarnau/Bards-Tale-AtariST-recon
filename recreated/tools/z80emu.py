"""A Z80 interpreter covering what the Amstrad loaders use.

The R register is the point of it: these loaders key their decryption on the
memory refresh counter, so R has to advance exactly one per opcode fetch,
prefix bytes included.
"""
class Mem:
    """RAM with the CPC's ROMs over it.  Reads see a ROM where one is paged
    in; writes always land in RAM, which is what makes the OS's own
    ld a,(hl) / ld (hl),a at &0047 copy ROM into RAM."""

    def __init__(self, ram, lo=None, roms=None):
        self.ram, self.lo = ram, lo
        self.roms = roms or {}          # upper ROM number -> 16K image
        self.sel = 0                    # what port &DFxx last selected
        self.lo_on = self.hi_on = False

    @property
    def hi(self):
        return self.roms.get(self.sel) or self.roms.get(0)

    def __getitem__(self, a):
        if type(a) is slice:
            return self.ram[a]
        if self.lo_on and a < 0x4000:
            return self.lo[a]
        if a >= 0xC000 and self.hi_on:
            r = self.hi
            if r is not None:
                return r[a - 0xC000]
        return self.ram[a]

    def __setitem__(self, a, v):
        self.ram[a] = v

    def __len__(self):
        return len(self.ram)


class Z80:
    def __init__(self, mem):
        self.m = bytearray(mem) if len(mem) == 0x10000 else bytearray(0x10000)
        if len(mem) != 0x10000:
            self.m[:len(mem)] = mem
        self.a=self.b=self.c=self.d=self.e=self.h=self.l=0
        self.f=0; self.ix=self.iy=0; self.sp=0xBFFE; self.pc=0
        self.r=0; self.i=0; self.iff=0
        self.a_=self.f_=0; self.bc_=self.de_=self.hl_=0
        self.ports={}          # for out (n),a / in a,(n) -- rarely used here
        self.io=None           # io(port16, value=None) -> byte on read
        self.steps=0
    def _in(self,port):
        if self.io: return self.io(port)
        return self.ports.get(port,0xFF)
    def _out(self,port,v):
        if self.io: self.io(port,v)
        else: self.ports[port]=v
    # --- helpers
    def fetch(self):
        v=self.m[self.pc]; self.pc=(self.pc+1)&0xFFFF
        self.r=(self.r&0x80)|((self.r+1)&0x7F)
        return v
    def imm(self):
        v=self.m[self.pc]; self.pc=(self.pc+1)&0xFFFF; return v
    def imm16(self):
        v=self.m[self.pc]|(self.m[(self.pc+1)&0xFFFF]<<8); self.pc=(self.pc+2)&0xFFFF; return v
    def gethl(self): return (self.h<<8)|self.l
    def sethl(self,v): self.h=(v>>8)&0xFF; self.l=v&0xFF
    def getbc(self): return (self.b<<8)|self.c
    def setbc(self,v): self.b=(v>>8)&0xFF; self.c=v&0xFF
    def getde(self): return (self.d<<8)|self.e
    def setde(self,v): self.d=(v>>8)&0xFF; self.e=v&0xFF
    SZ=lambda s,v:(0x40 if v==0 else 0)|(v&0x80)
    def push(self,v):
        self.sp=(self.sp-2)&0xFFFF
        self.m[self.sp]=v&0xFF; self.m[(self.sp+1)&0xFFFF]=(v>>8)&0xFF
    def pop(self):
        v=self.m[self.sp]|(self.m[(self.sp+1)&0xFFFF]<<8); self.sp=(self.sp+2)&0xFFFF; return v
    def cc(self,y):
        Z=self.f&0x40; C=self.f&1; P=self.f&4; S=self.f&0x80
        return [not Z,Z,not C,C,not P,P,not S,S][y]
    # --- 8-bit register file
    def rd(self,i,pre=None,d=0):
        if i==6:
            if pre is None: return self.m[self.gethl()]
            return self.m[((pre+d)&0xFFFF)]
        return [self.b,self.c,self.d,self.e,self.h,self.l,0,self.a][i]
    def wr(self,i,v,pre=None,d=0):
        v&=0xFF
        if i==6:
            self.m[self.gethl() if pre is None else ((pre+d)&0xFFFF)]=v; return
        setattr(self,['b','c','d','e','h','l',None,'a'][i],v)
    def alu(self,y,v):
        a=self.a
        if y==0: r=a+v; self.f=self.SZ(r&0xFF)|(1 if r>0xFF else 0)
        elif y==1: r=a+v+(self.f&1); self.f=self.SZ(r&0xFF)|(1 if r>0xFF else 0)
        elif y==2: r=a-v; self.f=self.SZ(r&0xFF)|(1 if r<0 else 0)|2
        elif y==3: r=a-v-(self.f&1); self.f=self.SZ(r&0xFF)|(1 if r<0 else 0)|2
        elif y==4: r=a&v; self.f=self.SZ(r&0xFF)|0x10
        elif y==5: r=a^v; self.f=self.SZ(r&0xFF)
        elif y==6: r=a|v; self.f=self.SZ(r&0xFF)
        else:
            r=a-v; self.f=self.SZ(r&0xFF)|(1 if r<0 else 0)|2; return
        self.a=r&0xFF
    def irq(self):
        """The Gate Array's 300 Hz interrupt, IM 1: push and vector to &0038."""
        if not self.iff:
            return False
        self.iff=0
        self.push(self.pc); self.pc=0x0038
        return True
    def step(self):
        self.steps+=1
        op=self.fetch()
        if op in (0xDD,0xFD): return self._idx(op)
        if op==0xED: return self._ed()
        if op==0xCB: return self._cb()
        return self._main(op)
    def _main(self,op):
        x,y,z=op>>6,(op>>3)&7,op&7
        if op==0x00: return
        if op==0x76: raise StopIteration("halt")
        if x==1: self.wr(y,self.rd(z)); return
        if x==2: self.alu(y,self.rd(z)); return
        if x==0:
            if z==0:
                if y==0: return
                if y==1:
                    self.a,self.a_=self.a_,self.a; self.f,self.f_=self.f_,self.f; return
                d=self.imm(); d=d-256 if d>127 else d
                if y==2:
                    self.b=(self.b-1)&0xFF
                    if self.b: self.pc=(self.pc+d)&0xFFFF
                    return
                if y==3: self.pc=(self.pc+d)&0xFFFF; return
                if self.cc(y-4): self.pc=(self.pc+d)&0xFFFF
                return
            if z==1:
                if y&1:
                    hl=self.gethl(); v=[self.getbc(),self.getde(),hl,self.sp][y>>1]
                    r=hl+v; self.f=(self.f&0xC4)|(1 if r>0xFFFF else 0); self.sethl(r&0xFFFF); return
                v=self.imm16()
                [self.setbc,self.setde,self.sethl,lambda x:setattr(self,'sp',x)][y>>1](v); return
            if z==2:
                if y==0: self.m[self.getbc()]=self.a; return
                if y==1: self.a=self.m[self.getbc()]; return
                if y==2: self.m[self.getde()]=self.a; return
                if y==3: self.a=self.m[self.getde()]; return
                nn=self.imm16()
                if y==4: self.m[nn]=self.l; self.m[(nn+1)&0xFFFF]=self.h
                elif y==5: self.l=self.m[nn]; self.h=self.m[(nn+1)&0xFFFF]
                elif y==6: self.m[nn]=self.a
                else: self.a=self.m[nn]
                return
            if z==3:
                g=[self.getbc,self.getde,self.gethl,lambda:self.sp][y>>1]
                s=[self.setbc,self.setde,self.sethl,lambda x:setattr(self,'sp',x)][y>>1]
                s((g()+(1 if not(y&1) else -1))&0xFFFF); return
            if z==4:
                v=(self.rd(y)+1)&0xFF; self.wr(y,v); self.f=(self.f&1)|self.SZ(v); return
            if z==5:
                v=(self.rd(y)-1)&0xFF; self.wr(y,v); self.f=(self.f&1)|self.SZ(v)|2; return
            if z==6: self.wr(y,self.imm()); return
            if y==7: self.f^=1; return             # ccf
            if y==6: self.f|=1; return             # scf
            if y==5: self.a^=0xFF; return          # cpl
            if y==0:                                # rlca
                self.a=((self.a<<1)|(self.a>>7))&0xFF; self.f=(self.f&0xC4)|(self.a&1); return
            if y==1:
                self.f=(self.f&0xC4)|(self.a&1); self.a=((self.a>>1)|(self.a<<7))&0xFF; return
            if y==2:
                c=self.f&1; self.f=(self.f&0xC4)|(self.a>>7); self.a=((self.a<<1)|c)&0xFF; return
            if y==3:
                c=self.f&1; self.f=(self.f&0xC4)|(self.a&1); self.a=((self.a>>1)|(c<<7))&0xFF; return
            return
        # x==3
        if z==0:
            if self.cc(y): self.pc=self.pop()
            return
        if z==1:
            if not(y&1):
                v=self.pop()
                [self.setbc,self.setde,self.sethl,
                 lambda x:(setattr(self,'a',(x>>8)&0xFF),setattr(self,'f',x&0xFF))][y>>1](v); return
            k=y>>1
            if k==0: self.pc=self.pop(); return
            if k==1:                                  # exx: swap, do not just save
                bc,de,hl=self.getbc(),self.getde(),self.gethl()
                self.setbc(self.bc_); self.setde(self.de_); self.sethl(self.hl_)
                self.bc_,self.de_,self.hl_=bc,de,hl
                return
            if k==2: self.pc=self.gethl(); return
            self.sp=self.gethl(); return
        if z==2:
            nn=self.imm16()
            if self.cc(y): self.pc=nn
            return
        if z==3:
            if y==0: self.pc=self.imm16(); return
            if y==2: self._out((self.a<<8)|self.imm(),self.a); return
            if y==3: self.a=self._in((self.a<<8)|self.imm()); return
            if y==4:
                v=self.m[self.sp]|(self.m[(self.sp+1)&0xFFFF]<<8)
                self.m[self.sp]=self.l; self.m[(self.sp+1)&0xFFFF]=self.h; self.sethl(v); return
            if y==5:
                d,e,h,l=self.d,self.e,self.h,self.l
                self.d,self.e,self.h,self.l=h,l,d,e; return
            self.iff = (y==7); return
        if z==4:
            nn=self.imm16()
            if self.cc(y): self.push(self.pc); self.pc=nn
            return
        if z==5:
            if not(y&1):
                v=[self.getbc(),self.getde(),self.gethl(),(self.a<<8)|self.f][y>>1]
                self.push(v); return
            nn=self.imm16(); self.push(self.pc); self.pc=nn; return
        if z==6: self.alu(y,self.imm()); return
        self.push(self.pc); self.pc=y*8; return
    def _ed(self):
        op=self.fetch(); y,z=(op>>3)&7,op&7
        if op in (0xB0,0xB8,0xA0,0xA8):
            back = op in (0xA8,0xB8); rep = op in (0xB0,0xB8)
            while True:
                self.m[self.getde()]=self.m[self.gethl()]
                self.sethl((self.gethl()+(-1 if back else 1))&0xFFFF)
                self.setde((self.getde()+(-1 if back else 1))&0xFFFF)
                self.setbc((self.getbc()-1)&0xFFFF)
                if not rep or self.getbc()==0: break
                self.r=(self.r&0x80)|((self.r+2)&0x7F)   # the opcode is refetched
            return
        if op==0x5F: self.a=self.r; return
        if op==0x57: self.a=self.i; return
        if op==0x4F: self.r=self.a; return
        if op==0x47: self.i=self.a; return
        if op in (0x46,0x56,0x5E): return
        if z==2:
            hl=self.gethl(); v=[self.getbc(),self.getde(),hl,self.sp][y>>1]
            if y&1: r=hl+v+(self.f&1)
            else: r=hl-v-(self.f&1)
            self.f=self.SZ((r>>8)&0xFF)|(1 if (r>0xFFFF or r<0) else 0); self.sethl(r&0xFFFF); return
        if z==3:
            nn=self.imm16()
            g=[self.getbc,self.getde,self.gethl,lambda:self.sp][y>>1]
            s=[self.setbc,self.setde,self.sethl,lambda x:setattr(self,'sp',x)][y>>1]
            if y&1: s(self.m[nn]|(self.m[(nn+1)&0xFFFF]<<8))
            else:
                v=g(); self.m[nn]=v&0xFF; self.m[(nn+1)&0xFFFF]=(v>>8)&0xFF
            return
        if z==0:                                   # in r,(c) sets S, Z and P
            v=self._in((self.b<<8)|self.c); self.wr(y,v)
            self.f=(self.f&1)|self.SZ(v)|(0 if bin(v).count('1')&1 else 4)
            return
        if z==1: self._out((self.b<<8)|self.c,self.rd(y)); return
        if op==0x44: self.a=(-self.a)&0xFF; return
        if op in (0x45,0x4D): self.pc=self.pop(); return
        raise NotImplementedError("ED %02X at %04X"%(op,self.pc-2))
    def _cb(self):
        op=self.fetch(); x,y,z=op>>6,(op>>3)&7,op&7
        v=self.rd(z)
        if x==0:
            if y==0: r=((v<<1)|(v>>7))&0xFF; c=v>>7
            elif y==1: r=((v>>1)|(v<<7))&0xFF; c=v&1
            elif y==2: r=((v<<1)|(self.f&1))&0xFF; c=v>>7
            elif y==3: r=((v>>1)|((self.f&1)<<7))&0xFF; c=v&1
            elif y==4: r=(v<<1)&0xFF; c=v>>7
            elif y==5: r=((v>>1)|(v&0x80))&0xFF; c=v&1
            elif y==6: r=((v<<1)|1)&0xFF; c=v>>7
            else: r=(v>>1)&0xFF; c=v&1
            self.wr(z,r); self.f=self.SZ(r)|c; return
        if x==1:
            self.f=(self.f&1)|0x10|(0x40 if not(v&(1<<y)) else 0); return
        if x==2: self.wr(z,v&~(1<<y)); return
        self.wr(z,v|(1<<y)); return
    def _idx(self,pre):
        ix = pre==0xDD
        op=self.fetch()
        cur = self.ix if ix else self.iy
        def setcur(v):
            if ix: self.ix=v&0xFF or v&0xFFFF
            if ix: self.ix=v&0xFFFF
            else: self.iy=v&0xFFFF
        if op==0xE1: setcur(self.pop()); return
        if op==0xE5: self.push(cur); return
        if op==0xE9: self.pc=cur; return
        if op==0x21: setcur(self.imm16()); return
        if op==0x23: setcur((cur+1)&0xFFFF); return
        if op==0x2B: setcur((cur-1)&0xFFFF); return
        if op==0x19: setcur((cur+self.getde())&0xFFFF); return
        if op==0x09: setcur((cur+self.getbc())&0xFFFF); return
        if op==0x29: setcur((cur+cur)&0xFFFF); return
        if op==0x39: setcur((cur+self.sp)&0xFFFF); return
        if op==0x22:
            nn=self.imm16(); self.m[nn]=cur&0xFF; self.m[(nn+1)&0xFFFF]=cur>>8; return
        if op==0x2A:
            nn=self.imm16(); setcur(self.m[nn]|(self.m[(nn+1)&0xFFFF]<<8)); return
        H,L=(cur>>8)&0xFF, cur&0xFF
        if op==0x24: H=(H+1)&0xFF; setcur((H<<8)|L); return
        if op==0x25: H=(H-1)&0xFF; setcur((H<<8)|L); return
        if op==0x2C: L=(L+1)&0xFF; setcur((H<<8)|L); return
        if op==0x2D: L=(L-1)&0xFF; setcur((H<<8)|L); return
        if op==0x26: setcur((self.imm()<<8)|L); return
        if op==0x2E: setcur((H<<8)|self.imm()); return
        x,y,z=op>>6,(op>>3)&7,op&7
        if x==2 and z in (4,5):                     # alu with ixh/ixl
            self.alu(y, H if z==4 else L); return
        if x==1 and (y in (4,5) or z in (4,5)) and 6 not in (y,z):
            src = H if z==4 else (L if z==5 else self.rd(z))
            if y==4: setcur((src<<8)|L)
            elif y==5: setcur((H<<8)|src)
            else: self.wr(y,src)
            return
        if z==6 or y==6:                            # (ix+d)
            d=self.imm(); d=d-256 if d>127 else d
            addr=(cur+d)&0xFFFF
            if x==1:
                if y==6: self.m[addr]=self.rd(z)
                else: self.wr(y,self.m[addr])
                return
            if x==2: self.alu(y,self.m[addr]); return
            if x==0:
                if z==6: self.m[addr]=self.imm(); return
                if z==4: self.m[addr]=(self.m[addr]+1)&0xFF; return
                if z==5: self.m[addr]=(self.m[addr]-1)&0xFF; return
        raise NotImplementedError("%02X %02X at %04X"%(pre,op,self.pc-2))
