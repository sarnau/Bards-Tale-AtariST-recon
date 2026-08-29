#!/usr/bin/env python3
"""A uPD765 and Gate Array, enough for the Amstrad CPC loader.

The boot sector drives the controller itself rather than going through AMSDOS,
so booting it needs the chip, not the firmware.  Ports, as the CPC decodes
them on the high byte of BC:

    &FA7E   motor on/off
    &FB7E   main status register, read
    &FB7F   data register, read and write
    &DFxx   upper ROM select -- 0 is BASIC, 7 is AMSDOS
    &7Fxx   Gate Array; a value with the top two bits 10 is the ROM/mode
            register: bits 0-1 the screen mode, bit 2 the LOWER ROM disable
            and bit 3 the UPPER ROM disable.  That way round, not the other:
            the OS ROM's own reset at &0000 is ld bc,&7f89 / out (c),c and it
            is executing from the lower ROM while it does it, so &89 -- bit 2
            clear -- must be leaving the lower ROM paged in.

The main status register is what the loader spins on: bit 7 RQM says a byte
may move, bit 6 DIO gives the direction, bit 5 EXM marks the execution phase.
Its transfer loop reads the status, waits for RQM, and treats EXM as "another
byte to come", which is the ordinary non-DMA read.

Commands implemented are SPECIFY, RECALIBRATE, SEEK, SENSE INTERRUPT STATUS,
READ ID and READ DATA -- the ones sector &41 issues, and the ones AMSDOS needs
to read a file.  READ DATA walks from R to EOT, which is how six sectors
arrive from one command.  Anything else answers the way the chip does, with
ST0 = &80 for an invalid command, rather than being refused: AMSDOS probes
with commands it does not expect to work.
"""
CMD_LEN = {0x03: 3, 0x07: 2, 0x08: 1, 0x0F: 3, 0x0A: 2, 0x06: 9, 0x4A: 2, 0x46: 9,
           0x66: 9, 0x4C: 9, 0x42: 9, 0x45: 9, 0x05: 9, 0x11: 9, 0x0D: 6, 0x4D: 6}


class FDC:
    def __init__(self, sectors, tracks=42):
        self.sec = sectors
        self.cyl = 0
        self.phase = "cmd"
        self.cmd = []
        self.data = b""
        self.at = 0
        self.result = []
        self.motor = 0
        self.seek_done = False
        self.log = []

    # --- main status register
    def msr(self):
        if self.phase == "cmd":
            return 0x80                      # RQM, CPU -> FDC
        if self.phase == "exec":
            return 0xF0                      # RQM | DIO | EXM | CB
        if self.phase == "result":
            return 0xD0                      # RQM | DIO | CB
        return 0x80

    def read_data(self):
        if self.phase == "exec":
            b = self.data[self.at]
            self.at += 1
            if self.at >= len(self.data):
                self.phase = "result"
            return b
        if self.phase == "result":
            b = self.result.pop(0)
            if not self.result:
                self.phase = "cmd"
            return b
        return 0xFF

    def write_data(self, v):
        if self.phase != "cmd":
            return
        self.cmd.append(v)
        base = self.cmd[0] & 0x1F
        want = CMD_LEN.get(self.cmd[0], CMD_LEN.get(base))
        if want is None:                      # a real controller answers
            self.result = [0x80]              # ST0 = invalid command
            self.phase = "result"
            self.cmd = []
            return
        if len(self.cmd) >= want:
            self.execute()
            self.cmd = []

    def st0(self, hd=0):
        return 0x20 if self.seek_done else 0x00

    def execute(self):
        c = self.cmd
        op = c[0] & 0x1F
        self.log.append(" ".join("%02x" % b for b in c))
        if op == 0x03:                        # specify
            self.phase = "cmd"; return
        if op == 0x07:                        # recalibrate
            self.cyl = 0; self.seek_done = True; self.phase = "cmd"; return
        if op == 0x0F:                        # seek
            self.cyl = c[2]; self.seek_done = True; self.phase = "cmd"; return
        if op == 0x08:                        # sense interrupt status
            self.result = [self.st0(), self.cyl]
            self.seek_done = False
            self.phase = "result"; return
        if op == 0x0A:                        # read id
            ids = sorted(r for (t, h, r) in self.sec if t == self.cyl)
            r = ids[0] if ids else 0xC1
            self.result = [0, 0, 0, self.cyl, 0, r, 2]
            self.phase = "result"; return
        if op == 0x06:                        # read data
            _, _, C, H, R, N, EOT, GPL, DTL = c
            out = bytearray()
            r = R
            while True:
                d = self.sec.get((C, H, r))
                if d is None:
                    break
                out += d
                if r >= EOT:
                    break
                r += 1
            self.data = bytes(out); self.at = 0
            self.phase = "exec" if out else "result"
            self.result = [0x40 if not out else 0, 0, 0, C, H, r, N]
            return
        self.result = [0x80]                  # invalid command
        self.phase = "result"


class Machine:
    """The bits of a CPC the loader touches: the FDC and the Gate Array."""

    def __init__(self, sectors, mem=None):
        self.fdc = FDC(sectors)
        self.mem = mem
        self.rmr = 0
        self.mode = 1
        self.bank(0)

    def bank(self, rmr):
        if self.mem is None:
            return
        self.mem.lo_on = not (rmr & 0x04) and self.mem.lo is not None
        self.mem.hi_on = not (rmr & 0x08)

    def io(self, port, value=None):
        hi = port >> 8
        if value is None:                     # a read
            if port == 0xFB7E:
                return self.fdc.msr()
            if port == 0xFB7F:
                return self.fdc.read_data()
            return 0xFF
        if port == 0xFB7F:
            self.fdc.write_data(value); return
        if hi == 0xFA:
            self.fdc.motor = value & 1; return
        if hi == 0xDF:                        # upper ROM select
            self.mem.sel = value
            return
        if hi & 0xC0 == 0x40 or hi == 0x7F:   # Gate Array
            if value & 0xC0 == 0x80:
                self.rmr = value
                self.mode = value & 3
                self.bank(value)
        return
