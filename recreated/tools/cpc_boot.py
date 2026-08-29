#!/usr/bin/env python3
"""Boot the Amstrad CPC loader in an emulator and dump what it decrypts.

    cpc_boot.py <disk2.dsk> [<out.bin>]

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

The last layer copies 547 bytes to &a200 and jumps there, and this stops at
that hand-over.  What runs there is readable in the dump: it sets the stack,
writes &7f8d and then &89 to the Gate Array -- mode 1, lower ROM off, upper
ROM on -- clears every byte outside itself, then scans up from &0600 for a
byte &44, takes a pointer out of the record it finds, patches it into the call
at &a243, and calls &0044 first.

The scan does terminate: with low memory cleared it matches on the &44 in its
own ld a,&44 at &a22f, and the pointer it lifts is &2303.  The call to &0044
is what this cannot follow.  Low memory has just been cleared, so the call
runs into zeros and slides back up into the loader, which clears and scans
again.  Either the lower ROM is meant to be paged in there and the Gate Array
write means something other than what is assumed above, or sectors this does
not read are meant to be sitting under it.  A ROM image would settle it.
"""
import sys, collections

sys.path.insert(0, __import__("os").path.dirname(__import__("os").path.abspath(__file__)))
import z80emu, cpc_fdc
from cpc_dsk import sectors

BOOT_TRACK, BOOT_SECTOR = 0, 0x41
BOOT_ADDR = 0x0100
LOAD = 0x1D83
RELOC = 0xA200


def boot(image, steps=8_000_000):
    sec, _ = sectors(image)
    mem = bytearray(0x10000)
    mem[BOOT_ADDR:BOOT_ADDR + 512] = sec[(BOOT_TRACK, 0, BOOT_SECTOR)]
    machine = cpc_fdc.Machine(sec)
    cpu = z80emu.Z80(mem)
    cpu.pc = BOOT_ADDR
    cpu.io = machine.io
    cpu.machine = machine
    loops, seen = [], set()
    for _ in range(steps):
        p = cpu.pc
        if cpu.m[p] == 0xED and cpu.m[(p + 1) & 0xFFFF] == 0x5F and p not in seen:
            seen.add(p)
            loops.append((p, cpu.gethl(), cpu.getbc(), cpu.ix))
        if p == RELOC:
            break
        cpu.step()
    return cpu, machine, loops


def main(image, out=None):
    cpu, machine, loops = boot(image)
    print("  booted sector &%02x at %04x" % (BOOT_SECTOR, BOOT_ADDR))
    print("  FDC commands: %s" % "; ".join(machine.fdc.log))
    print("  Gate Array RMR=%02x, screen mode %d" % (machine.rmr, machine.mode))
    print("  R-keyed decrypt loops, in the order they ran:")
    for p, hl, bc, ix in loops:
        print("     %04x   hl=%04x bc=%04x%s" % (p, hl, bc,
              "  ix=%04x" % ix if ix else ""))
    print("  reached %04x" % cpu.pc)
    if out:
        open(out, "wb").write(bytes(cpu.m))
        print("\n  memory image -> %s" % out)


if __name__ == "__main__":
    if len(sys.argv) not in (2, 3):
        raise SystemExit("cpc_boot.py <disk2.dsk> [<out.bin>]")
    main(*sys.argv[1:])
