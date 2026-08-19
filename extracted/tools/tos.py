import struct, sys
from m68k import CPU, Halt, s16, s32

TPA   = 0x010000
BASEP = TPA
TEXTB = TPA + 0x100
STACK = 0x3F0000
HEAP  = 0x200000

GEMDOS_NAMES={0x00:'Pterm0',0x09:'Cconws',0x1A:'Fsetdta',0x20:'Super',0x2F:'Fgetdta',
  0x30:'Sversion',0x31:'Ptermres',0x36:'Dfree',0x3D:'Fopen',0x3E:'Fclose',0x3F:'Fread',
  0x40:'Fwrite',0x42:'Fseek',0x48:'Malloc',0x49:'Mfree',0x4A:'Mshrink',0x4B:'Pexec',0x4C:'Pterm'}
BIOS_NAMES={0:'Getmpb',1:'Bconstat',2:'Bconin',3:'Bconout',4:'Rwabs',5:'Setexc',6:'Tickcal',
  7:'Getbpb',8:'Bcostat',9:'Mediach',10:'Drvmap',11:'Kbshift'}
XBIOS_NAMES={0:'Initmous',2:'Physbase',3:'Logbase',4:'Getrez',5:'Setscreen',6:'Setpalette',
  7:'Setcolor',8:'Floprd',9:'Flopwr',10:'Flopfmt',14:'Midiws',15:'Mfpint',16:'Iorec',
  17:'Rsconf',18:'Keytbl',17:'Random',20:'Protobt',21:'Flopver',22:'Scrdmp',23:'Cursconf',
  24:'Settime',25:'Gettime',26:'Bioskeys',28:'Jdisint',29:'Jenabint',30:'Giaccess',
  31:'Offgibit',32:'Ongibit',33:'Xbtimer',34:'Dosound',37:'Kbdvbase',38:'Supexec',39:'Puntaes'}

class TOS(CPU):
    def __init__(self, prg):
        super().__init__()
        self.heap = HEAP
        self.halted = None
        self.load(prg)
        self.calls = []
        self.floprd = []
        self.disk = None
        self.secs = None
        self.secs_b = None
        self.spt = 10
    def load(self, prg):
        t,dd,b,syms = struct.unpack('>IIII', prg[2:18])
        absflag = struct.unpack('>H', prg[26:28])[0]
        seg = prg[28:28+t+dd]
        self.mem[TEXTB:TEXTB+len(seg)] = seg
        self.mem[TEXTB+t+dd:TEXTB+t+dd+b] = b'\0'*b
        self.tlen,self.dlen,self.blen = t,dd,b
        # relocation
        rel = prg[28+t+dd+syms:]
        if not absflag and len(rel) >= 4:
            off = struct.unpack('>I', rel[:4])[0]
            nrel = 0
            if off:
                p = TEXTB+off
                self.wl(p, (self.rl(p)+TEXTB) & 0xFFFFFFFF); nrel+=1
                i = 4
                while i < len(rel):
                    bb = rel[i]; i+=1
                    if bb == 0: break
                    if bb == 1: p += 254; continue
                    p += bb
                    self.wl(p, (self.rl(p)+TEXTB) & 0xFFFFFFFF); nrel+=1
            self.nrel = nrel
        # basepage
        bp = BASEP
        self.wl(bp+0x00, TPA); self.wl(bp+0x04, STACK+0x1000)
        self.wl(bp+0x08, TEXTB);        self.wl(bp+0x0C, t)
        self.wl(bp+0x10, TEXTB+t);      self.wl(bp+0x14, dd)
        self.wl(bp+0x18, TEXTB+t+dd);   self.wl(bp+0x1C, b)
        self.a[7] = STACK
        self.wl(STACK, 0)          # return address
        self.wl(STACK+4, bp)       # basepage
        self.jump(TEXTB)
    def malloc(self, n):
        if n == 0xFFFFFFFF: return 0x180000
        a = self.heap; self.heap = (self.heap + n + 15) & ~15
        return a
    def cstr(self, ad):
        out=b''
        while True:
            c=self.rb(ad)
            if not c: break
            out+=bytes([c]); ad+=1
        return out.decode('latin1','replace')
    def trap(self, n):
        sp = self.a[7]
        if n == 1:
            f = self.rw(sp)
            nm = GEMDOS_NAMES.get(f, f'gemdos_{f:02X}')
            self.calls.append((self.pc_cur, 'GEMDOS', nm, f))
            if f == 0x20:
                arg = self.rl(sp+2)
                if arg == 0: self.s = 1; self.d[0] = STACK
                elif arg == 1: self.d[0] = 0xFFFFFFFF if self.s else 0
                else: self.s = 0; self.d[0] = 0
            elif f == 0x48: self.d[0] = self.malloc(self.rl(sp+2))
            elif f == 0x4A: self.d[0] = 0
            elif f == 0x49: self.d[0] = 0
            elif f == 0x30: self.d[0] = 0x1900
            elif f == 0x09:
                sys.stdout.write("[Cconws] "+self.cstr(self.rl(sp+2))+"\n"); self.d[0]=0
            elif f in (0x00, 0x4C): raise Halt("Pterm")
            else: self.d[0] = 0
            return
        if n == 13:
            f = self.rw(sp)
            self.calls.append((self.pc_cur, 'BIOS', BIOS_NAMES.get(f,str(f)), f))
            if f == 11: self.d[0]=0
            elif f == 5:
                vec=self.rw(sp+2); new=self.rl(sp+4)
                self.d[0]=self.rl(vec*4)
                if new != 0xFFFFFFFF: self.wl(vec*4, new)
            elif f == 4:
                self.floprd.append(('Rwabs', [self.rw(sp+2), self.rl(sp+4), self.rw(sp+8),
                                              self.rw(sp+10), self.rw(sp+12)], self.pc_cur))
                self.d[0]=0
            else: self.d[0]=0
            return
        if n == 14:
            f = self.rw(sp)
            nm = XBIOS_NAMES.get(f, f'xbios_{f}')
            self.calls.append((self.pc_cur, 'XBIOS', nm, f))
            if f == 2 or f == 3: self.d[0] = 0x100000
            elif f == 4: self.d[0] = 0
            elif f == 17: self.d[0] = 0x1234
            elif f == 38:
                addr = self.rl(sp+2)
                ret = self.peek_addr()
                self.a[7] = (self.a[7]-4) & 0xFFFFFFFF; self.wl(self.a[7], ret)
                self.jump(addr); return
            elif f in (8,9,10,21):   # Floprd / Flopwr / Flopfmt / Flopver
                buf=self.rl(sp+2); dev=self.rw(sp+10); sec=self.rw(sp+12)
                trk=self.rw(sp+14); side=self.rw(sp+16); cnt=self.rw(sp+18)
                self.floprd.append((nm, dict(buf=buf,dev=dev,sec=sec,trk=trk,side=side,cnt=cnt),
                                    self.pc_cur))
                self.d[0]=0
                if f==8 and self.secs is not None:
                    from disk import floprd
                    src = self.secs if dev==0 else self.secs_b
                    if src is None:
                        self.d[0]=0xFFFFFFFE   # EDRVNR
                    else:
                        data,err = floprd(src, trk, side, sec, cnt)
                        self.mem[buf:buf+len(data)]=data
                        self.d[0]=err & 0xFFFFFFFF
                    self.floprd[-1]=(nm, dict(dev=dev,trk=trk,side=side,sec=sec,cnt=cnt,
                                     err=(self.d[0]-0x100000000 if self.d[0]>0x7fffffff else self.d[0])),
                                     self.pc_cur)
            else: self.d[0]=0
            return
        raise Halt(f"TRAP #{n} @ {self.pc_cur:06x}")
