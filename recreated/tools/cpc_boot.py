#!/usr/bin/env python3
"""Boot the Amstrad CPC loader in an emulator and dump what it decrypts.

    cpc_boot.py <disk2.dsk> [<out.bin>] [<os.rom>]

This starts where the machine does, at sector &41 loaded to &0100, with the
uPD765 and Gate Array in cpc_fdc.py behind the ports.  The loader asks the
controller for READ ID, SEEK 0, SENSE INTERRUPT STATUS, READ ID and then
READ DATA &42 to &47, and gets its six sectors the way it would from a disk.

The loader is not in the filesystem.  Disk 2's track 0 -- a reserved track no
directory entry covers -- holds it in sectors &41 to &43, and cpc_dsk.py does
not list it because it is not a file.  BOOT.BAS runs DISC.BIN, twelve bytes of
protected BASIC, and that starts the sector.

Sector &41 is a uPD765 driver: it drives the controller itself at ports &FA7E
and &FB7E, so no AMSDOS and no firmware.  Its command blocks are lengths
followed by command bytes, and they decode as

    01c9  03 0f 00 00              seek, drive 0, cylinder 0
    01cd  01 08                    sense interrupt status
    01cf  02 4a 00                 read id, MFM
    01d2  09 46 00 00 00 42 02 47 2a ff
                                   read data, MFM, C=0 H=0 R=&42 N=2
                                   EOT=&47 GPL=&2a DTL=&ff

so it reads six sectors, &42 through &47, to &1d83, and jumps there.  Getting
that count right matters: with only &42 and &43 loaded the chain decrypts a
length field out of data that is not there, and runs off into a relocation
whose count is zero -- an LDDR of 65536 bytes, which looks exactly like an
anti-tamper wipe and is not one.

From &1d83 it is a self-decrypting chain keyed on R, the Z80 refresh counter,
which advances one per opcode fetch and so is a key that appears nowhere on
the disk.  Six R-keyed loops run, with two passes between them that decrement
and then increment every byte of a range:

    1d93  hl=1da6 bc=0325   plain = R ^ cipher ^ d, d carrying plain + 1
    1dac  hl=1db9 bc=0312   plain = R ^ cipher
    1dd9  hl=1de7 bc=02e4   plain = R ^ cipher
    1e1c  hl=1e31 bc=029a   plain = ((R ^ ixh) - cipher) ^ ixl, ix = 1e31
    1e4c  hl=1e61 bc=026a   the same, ix = 1e61
    1e80  hl=1e8b bc=0240   plain = R ^ cipher

IX is never written as a constant: each layer calls the next instruction and
pops the return address, so IX is the address being decrypted.  Every layer
relocates itself a byte down with LDDR before handing on.  There is a real
anti-tamper at &1def as well -- read (0000), compare &f3, and on a match LDDR
over all of memory and hang.

The last layer copies 547 bytes to &a200 and jumps there.  That code sets the
stack, writes &7f8d and then &89 to the Gate Array, clears every byte outside
itself, and then does something worth describing.

It scans upward from &0600 for a byte &44, takes the two bytes three further
on as an address, patches that into the call at &a243, and calls &0044 before
it.  With the lower ROM paged in -- and &89 is what pages it in -- the scan is
running over the OS ROM, and it stops at &0655, where the ROM's own boot does
call &0044 then call &08bd.  So it lifts &08bd out of the ROM and replays the
OS's own two initialisation calls.  It never hardcodes either address, which
is how it survives the 464, 664 and 6128 having different ROMs.

The Gate Array bits are the other way round from the obvious reading: bit 2 is
the LOWER ROM disable and bit 3 the UPPER.  The ROM settles it -- its reset at
&0000 is ld bc,&7f89 / out (c),c, executed while running from the lower ROM,
so &89 with bit 2 clear must be leaving that ROM paged in.

Give it a ROM image and the call into &0044 runs and returns, and what the
loader does next settles what the whole track-0 chain is for.  At &a255 it
disables the ROMs, calls KL INIT BACK with ROM 7 to bring AMSDOS up, logs a
"DISC" RSX with KL LOG EXT, then CAS IN OPEN of the twelve characters at
&a2b8 -- "BOOT    .BIN" -- CAS IN DIRECT to &7bd4, and call &7bd4.  So the
whole encrypted chain exists to start the firmware and hand over to an
ordinary AMSDOS file, and BOOT.BIN takes it from there: open "bard1", CAS IN
DIRECT to &0200, then call &096e inside it.

That last call is the open question, because it says BARD1.BIN must be plain
Z80 when it lands at &0200, and the file on the disk is 7.98 bits a byte with
&096e and &0c31 both decoding to nonsense.  The extraction is not the problem;
it has now been checked against everything available:

  * AMSDOS's own XDPB for SYSTEM format, at &ca43 in the disc ROM, gives
    OFF=2 reserved tracks, BSH=3 for 1024-byte blocks, DRM=63, first sector
    id &41, 9 sectors a track and no skew -- every parameter cpc_dsk.py uses
  * every AMSDOS header checksum agrees
  * no track holds a duplicate sector id, so nothing is being dropped
  * BOOT.BIN comes out of the same reader, across the same kind of block
    boundary, as perfect Z80

Ruled out as well: the Huffman codec the other ports share, a repeating XOR,
and AMSDOS type 3 meaning encrypted -- there is no decryption anywhere in the
disc ROM, the flag only marks a file.

What is left is the gap between KL INIT BACK and call &7bd4: KL LOG EXT at
&a267 and the call to &001b at &a26b are exactly where a patched disc handler
would be installed, and BOOT.BIN is read before any such patch could bite
while bard1 is read after it.  Following that needs AMSDOS actually running,
which needs a CRTC and a PSG this does not have.
"""
import sys, collections

sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
import z80emu, cpc_fdc
from cpc_dsk import sectors

BOOT_TRACK, BOOT_SECTOR = 0, 0x41
BOOT_ADDR = 0x0100
LOAD = 0x1D83
RELOC = 0xA200


def boot(image, steps=8_000_000, rom=None):
    sec, _ = sectors(image)
    ram = bytearray(0x10000)
    ram[BOOT_ADDR:BOOT_ADDR + 512] = sec[(BOOT_TRACK, 0, BOOT_SECTOR)]
    mem = z80emu.Mem(ram, bytearray(open(rom, "rb").read()) if rom else None)
    machine = cpc_fdc.Machine(sec, mem)
    mem.lo_on = False               # |CPM has already paged the lower ROM out
    cpu = z80emu.Z80(bytearray(0x10000))
    cpu.m = mem
    cpu.pc = BOOT_ADDR
    cpu.io = machine.io
    cpu.machine = machine
    loops, seen = [], set()
    for _ in range(steps):
        p = cpu.pc
        if cpu.m[p] == 0xED and cpu.m[(p + 1) & 0xFFFF] == 0x5F and p not in seen:
            seen.add(p)
            loops.append((p, cpu.gethl(), cpu.getbc(), cpu.ix))
        if p == RELOC and rom is None:
            break
        cpu.step()
        if cpu.steps % 1200 == 0:
            cpu.irq()
    return cpu, machine, loops


def main(image, out=None, rom=None):
    cpu, machine, loops = boot(image, rom=rom)
    print("  booted sector &%02x at %04x" % (BOOT_SECTOR, BOOT_ADDR))
    print("  FDC commands: %s" % "; ".join(machine.fdc.log))
    print("  Gate Array RMR=%02x, screen mode %d" % (machine.rmr, machine.mode))
    print("  R-keyed decrypt loops, in the order they ran:")
    for p, hl, bc, ix in loops:
        print("     %04x   hl=%04x bc=%04x%s" % (p, hl, bc,
              "  ix=%04x" % ix if ix else ""))
    print("  reached %04x%s" % (cpu.pc, " (in the OS ROM)" if rom and cpu.pc < 0x4000 else ""))
    if out:
        open(out, "wb").write(bytes(cpu.m))
        print("\n  memory image -> %s" % out)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3, 4):
        raise SystemExit("cpc_boot.py <disk2.dsk> [<out.bin>] [<os.rom>]")
    main(*sys.argv[1:])
