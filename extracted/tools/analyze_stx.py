import struct, sys
exec(open('stx.py').read().split('for fn in sys.argv')[0])
for fn in sys.argv[1:]:
    d, tracks = parse(fn)
    print("---- anomalies ----")
    for t in tracks:
        ids = [s['sec'] for s in t['sectors']]
        rts = [s['rt'] for s in t['sectors']]
        note=[]
        if t['nsec']!=10: note.append(f"nsec={t['nsec']}")
        if len(set(ids))!=len(ids): note.append(f"DUP IDs")
        for s in t['sectors']:
            if s['sz']!=2: note.append(f"sec{s['sec']} size={128<<s['sz']}")
            if s['fdc']!=0: note.append(f"sec{s['sec']} fdc=0x{s['fdc']:02x}")
            if s['tr']!=t['track']: note.append(f"sec{s['sec']} idtrack={s['tr']}")
            if s['hd']!=0: note.append(f"sec{s['sec']} idhead={s['hd']}")
            if s['rsv']!=0: note.append(f"sec{s['sec']} rsv={s['rsv']}")
            if not (16000 < s['rt'] < 16800): note.append(f"sec{s['sec']} rt={s['rt']}")
        if note:
            print(f"track {t['track']:>3}: sectors={ids}")
            print(f"            {'; '.join(sorted(set(note)))}")
    # global stats
    print("readtime min/max:", min(s['rt'] for t in tracks for s in t['sectors']),
          max(s['rt'] for t in tracks for s in t['sectors']))
