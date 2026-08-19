import struct, sys, collections

def parse(fn):
    d = open(fn,'rb').read()
    assert d[:4]==b'RSY\0'
    ver, tool, res1 = struct.unpack('<HHH', d[4:10])
    ntr, rev = d[10], d[11]
    print(f"=== {fn}")
    print(f"version={ver} tool=0x{tool:x} reserved={res1} trackCount={ntr} revision={rev}")
    off = 16
    tracks=[]
    for i in range(ntr):
        base=off
        blockSize, fuzzySize = struct.unpack('<II', d[off:off+8])
        secCount, flags, trackLen = struct.unpack('<HHH', d[off+8:off+14])
        trNum, trType = d[off+14], d[off+15]
        t = dict(base=base, blockSize=blockSize, fuzzy=fuzzySize, nsec=secCount,
                 flags=flags, tlen=trackLen, track=trNum&0x7f, side=trNum>>7, ttype=trType)
        p = off+16
        sectors=[]
        if flags & 0x01:
            for s in range(secCount):
                dataOff, bitpos, readtime = struct.unpack('<IHH', d[p:p+8])
                idtr,idhd,idsec,idsz = d[p+8:p+12]
                idcrc = struct.unpack('>H', d[p+12:p+14])[0]
                fdc, rsv = d[p+14], d[p+15]
                sectors.append(dict(off=dataOff,bit=bitpos,rt=readtime,tr=idtr,hd=idhd,
                                    sec=idsec,sz=idsz,crc=idcrc,fdc=fdc,rsv=rsv))
                p+=16
        t['sechdr_end']=p
        t['sectors']=sectors
        # fuzzy mask
        t['fuzzy_off']=p
        p += fuzzySize
        t['img_off']=p
        if flags & 0x40:
            if flags & 0x80:
                first,imgsize = struct.unpack('<HH', d[p:p+4]); p+=4
            else:
                imgsize = struct.unpack('<H', d[p:p+2])[0]; first=0; p+=2
            t['first']=first; t['imgsize']=imgsize
        t['data_start']=t['img_off']
        tracks.append(t)
        off = base + blockSize
    return d, tracks

for fn in sys.argv[1:]:
    d, tracks = parse(fn)
    print(f"{'tr':>3} {'sd':>2} {'nsec':>4} {'flags':>6} {'tlen':>6} {'fuzzy':>6} {'type':>4}")
    for t in tracks:
        mark=''
        if t['fuzzy']: mark+=' FUZZY'
        if not (t['flags']&0x01): mark+=' NOSECT'
        print(f"{t['track']:>3} {t['side']:>2} {t['nsec']:>4} 0x{t['flags']:04x} {t['tlen']:>6} {t['fuzzy']:>6} {t['ttype']:>4}{mark}")
