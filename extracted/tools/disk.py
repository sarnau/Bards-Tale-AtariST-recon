import struct
def load_stx(fn):
    d=open(fn,'rb').read(); assert d[:4]==b'RSY\0'
    ntr=d[10]; off=16; secs={}
    for _ in range(ntr):
        base=off
        blockSize,fuzzySize=struct.unpack('<II',d[off:off+8])
        nsec,flags,tlen=struct.unpack('<HHH',d[off+8:off+14])
        trn,ttype=d[off+14],d[off+15]
        track,side=trn&0x7f,trn>>7
        p=off+16; lst=[]
        if flags&1:
            for _ in range(nsec):
                do,bit,rt=struct.unpack('<IHH',d[p:p+8])
                idt,idh,ids,idz=d[p+8:p+12]; fdc=d[p+14]
                lst.append((do,ids,idz,fdc)); p+=16
        region=d[p+fuzzySize : base+blockSize]
        for do,ids,idz,fdc in lst:
            secs[(track,side,ids)] = (region[do:do+(128<<idz)], fdc)
        off=base+blockSize
    return secs
# TOS/BIOS error codes
E_OK, E_CRC, E_SECNF, E_DRVNR = 0, -4, -8, -2
def floprd(secs, track, side, sector, count):
    """returns (data, errcode) mimicking TOS Floprd"""
    out=bytearray(); err=E_OK
    for i in range(count):
        k=(track, side, sector+i)
        if k not in secs:
            out += b'\0'*512
            return bytes(out), E_SECNF
        data,fdc = secs[k]
        out += data[:512].ljust(512,b'\0')
        if fdc & 0x08: err = E_CRC     # data-field CRC error (buffer still filled)
        elif fdc & 0x10: return bytes(out), E_SECNF
    return bytes(out), err

def load_from_extracted(root, side='a'):
    """Build the same sector map from the committed .st image plus the
    dumped track-79 protection sectors, so no .stx/.scp flux image is needed."""
    import os, glob
    st = open(os.path.join(root, f'bards_tale_disk_{side}.st'), 'rb').read()
    secs = {}
    for lba in range(len(st)//512):
        secs[(lba//10, 0, lba % 10 + 1)] = (st[lba*512:(lba+1)*512], 0)
    if side == 'a':
        del secs[(79, 0, 10)]          # this sector does not exist on the original
        for p in sorted(glob.glob(os.path.join(root, 'protection_track',
                                               'diskA_track79_sector*.bin'))):
            name = os.path.basename(p)
            sid  = int(name.split('sector')[1].split('_')[0])
            fdc  = 0x08 if 'CRCERR' in name else 0
            secs[(79, 0, sid)] = (open(p, 'rb').read(), fdc)
    return secs
