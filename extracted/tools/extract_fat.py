import struct,sys,os
img,outdir=sys.argv[1],sys.argv[2]
d=open(img,'rb').read()
bps=512; spc=d[0x0d]; res=struct.unpack('<H',d[0x0e:0x10])[0]
nfat=d[0x10]; ndir=struct.unpack('<H',d[0x11:0x13])[0]
spf=struct.unpack('<H',d[0x16:0x18])[0]
fat=d[res*bps:(res+spf)*bps]
rootsec=res+nfat*spf; rootlen=(ndir*32+bps-1)//bps
datasec=rootsec+rootlen
def getfat(n):
    o=n*3//2; v=fat[o]|(fat[o+1]<<8)
    return (v>>4) if n&1 else (v&0xFFF)
def readchain(c,size):
    out=bytearray()
    while 2<=c<0xFF0:
        s=(datasec+(c-2)*spc)*bps
        out+=d[s:s+spc*bps]; c=getfat(c)
    return bytes(out[:size]) if size else bytes(out)
os.makedirs(outdir,exist_ok=True)
def walk(data,path):
    for i in range(0,len(data),32):
        e=data[i:i+32]
        if e[0]==0: return
        if e[0]==0xE5 or e[11]&0x08: continue
        nm=e[0:8].decode('latin1').rstrip()
        ex=e[8:11].decode('latin1').rstrip()
        if nm in ('.','..'): continue
        fn=nm+('.'+ex if ex else '')
        c=struct.unpack('<H',e[26:28])[0]; size=struct.unpack('<I',e[28:32])[0]
        if e[11]&0x10:
            os.makedirs(os.path.join(path,fn),exist_ok=True)
            walk(readchain(c,0),os.path.join(path,fn))
        else:
            open(os.path.join(path,fn),'wb').write(readchain(c,size))
            print(f"  {os.path.join(path,fn)}  {size}")
walk(d[rootsec*bps:(rootsec+rootlen)*bps], outdir)
