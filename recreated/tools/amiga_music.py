#!/usr/bin/env python3
"""Decode and play the Amiga port's music.

    amiga_music.py <boot-dir> <decrypted-dir> <outdir>

Run tools/adf.py and tools/amiga_decrypt.py first.  The tunes live in hunk 50
of BardsTale.dat and the player that reads them is hunk 49, both of which came
back with their symbols, so the names below are the ones the authors used.

The player is a four-voice byte-code sequencer ticked once a frame.  Each voice
is a 0x54-byte block, and a stream is a string of commands read until one of
them writes the block's duration word, which ends the voice's turn:

    00              padding, skipped
    even n >= 2     write the next byte's count of words into the block at
                    offset n-2.  Writing offset 0 -- command 02 -- is the
                    duration, and ends the tick.  A four-byte pointer is just
                    two words, so 1c 02 <long> is "set the period envelope".
    01              return; underflowing the call stack stops the voice
    05 00 <long>    call, pushing the return address (the pad byte aligns it)
    09 nn <long>    loop: if block word nn is zero jump always, else count it
                    down and jump until it reaches zero
    0d nn           play instrument nn's raw sample, no envelope
    11 nn           select instrument nn
    8n              note n, or a rest when n is zero
    Cn              set n as the duration index and keep reading

A note is transposed by the block's transpose word, then split by twelve: the
quotient picks one of six 12-byte records in the instrument, the remainder
picks a period.  A record is (attack offset, attack words, loop offset, loop
words); the attack plays once and Paula's audio interrupt swaps the loop in
behind it, which is how a plucked harp decays into two bytes of silence while
a pan flute holds.  Bit 15 of the loop length asks for the lower octave of
periods, so hi_trumpet is trumpet with a transpose in front of it and nothing
else -- it falls straight through into it.

Period and volume both run the same little envelope engine: a table of
(ticks, delta) pairs stepped once a frame, where a negative tick count means
"set the value to the next word instead".  Releasing a note jumps the volume
table to entry four, which is why every envelope here has its decay there.

sfx_itab is fifty entries of four voice pointers.  Entry 0 is silence and 49
is the spell chant -- one sample sung as a four-part round, the voices entering
0, 8, 16 and 24 ticks apart at falling volumes.  The rest are six tunes --
jhon, earle, gal, power, sad and carm -- each in four sections and two
arrangements.  The only difference between the two is one word: jhon_init_t
sets the loop counter to 1 and falls through into jhon_init, and a counter of
zero means loop forever, so s plays endlessly and t plays once.  That is why
half the renders below have to be cut.

Rendering is a straight Paula simulation: rate PAL/period, volume over 64,
channels 0 and 3 to the left and 1 and 2 to the right.  The 50 Hz tick is the
one thing here not recovered from the data -- the player is driven from a
vertical blank interrupt, so this assumes PAL.
"""
import os, struct, sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from bt_huffman import decompress as unhuff

PAL_CLOCK = 3546895                 # Paula's sample clock
TICK_HZ = 50                        # the vertical blank; see the note above
OUT_RATE = 22050
LOOP_SECONDS = 30                   # how much of an endless arrangement to keep

MUSIC_HUNK, PLAYER_HUNK = 50, 49
ITAB_ENTRIES = 50
PERIODS_AT, PERIODS_N = 0x474, 24
DURATIONS_AT, DURATIONS_N = 0x4a4, 32

# hunk 45 names these, in this order; "tough" is a table entry with no file.
INSTRUMENTS = ("harp", "tough", "drums", "trumpet", "panflu", "chant")

# The voice block, for the listing.  Everything else is scratch.
FIELDS = {0x00: "duration", 0x02: "tempo", 0x04: "gate", 0x06: "dur_index",
          0x08: "transpose", 0x0a: "loop_count", 0x10: "note_on",
          0x12: "period", 0x14: "period_delta", 0x16: "period_ticks",
          0x18: "period_index", 0x1a: "period_env", 0x1e: "volume",
          0x20: "volume_delta", 0x22: "volume_ticks", 0x24: "volume_index",
          0x26: "volume_env", 0x2a: "loop_ptr", 0x2e: "loop_len",
          0x30: "instrument", 0x34: "stack_top", 0x36: "stack",
          0x46: "attack_ptr", 0x4a: "attack_len", 0x4c: "attack_state",
          0x50: "dur_table"}

NAMES = {0x3E9: "CODE", 0x3EA: "DATA", 0x3EB: "BSS", 0x3EC: "RELOC32",
         0x3ED: "RELOC16", 0x3EE: "RELOC8", 0x3EF: "EXT", 0x3F0: "SYMBOL",
         0x3F1: "DEBUG", 0x3F2: "END", 0x3F3: "HEADER", 0x3F5: "OVERLAY",
         0x3F6: "BREAK", 0x3F7: "RELOC32SHORT"}


def hunks(d):
    """Just enough of the hunk format to get at the code, data and symbols."""
    at = 4
    while struct.unpack_from(">I", d, at)[0]:
        at += 4
    at += 4
    at += 12 + 4 * (struct.unpack_from(">I", d, at + 8)[0] -
                    struct.unpack_from(">I", d, at + 4)[0] + 1)
    out, cur = [], None
    while at < len(d) - 3:
        name = NAMES.get(struct.unpack_from(">I", d, at)[0] & 0x3FFFFFFF)
        if name is None:
            break
        at += 4
        if name in ("CODE", "DATA", "BSS"):
            n = struct.unpack_from(">I", d, at)[0] & 0x3FFFFFFF
            at += 4
            cur = {"data": d[at:at + n * 4] if name != "BSS" else b"", "sym": {}}
            out.append(cur)
            if name != "BSS":
                at += n * 4
        elif name in ("RELOC32", "RELOC16", "RELOC8"):
            while True:
                c = struct.unpack_from(">I", d, at)[0]; at += 4
                if not c:
                    break
                at += 4 + c * 4
        elif name == "SYMBOL":
            while True:
                c = struct.unpack_from(">I", d, at)[0]; at += 4
                if not c:
                    break
                nm = d[at:at + c * 4].rstrip(b"\0").decode("latin-1"); at += c * 4
                cur["sym"][nm] = struct.unpack_from(">I", d, at)[0]; at += 4
        elif name == "DEBUG":
            at += 4 + struct.unpack_from(">I", d, at)[0] * 4
        elif name == "END":
            pass
        else:
            break
    return out


# ---- the byte code --------------------------------------------------------

CALL, RET, LOOP, RAW, INST = 0x05, 0x01, 0x09, 0x0d, 0x11


def walk(b, at, step):
    """Read one command, hand it to step(), and say where the next one is.

    step(kind, *args) returns True to keep reading this tick and False to stop.
    """
    c = b[at]; at += 1
    if c == 0:
        return at, step("pad")
    if c & 0x80:
        if c & 0x40:
            return at, step("dur_index", c & 0x3F)
        return at, step("note", c & 0x3F)
    if c & 1:
        if c == RET:
            return at, step("ret")
        if c == CALL:
            tgt = struct.unpack_from(">I", b, at + 1)[0]
            return at + 5, step("call", tgt)
        if c == LOOP:
            off = b[at]
            tgt = struct.unpack_from(">I", b, at + 1)[0]
            return at + 5, step("loop", off, tgt)
        if c == RAW:
            return at + 1, step("raw", b[at])
        if c == INST:
            return at + 1, step("inst", b[at])
        return at, step("bad", c)
    off, n = c - 2, b[at]
    at += 1
    words = [struct.unpack_from(">H", b, at + 2 * i)[0] for i in range(n)]
    return at + 2 * n, step("write", off, words)


def listing(b, syms, itab):
    """Disassemble each labelled stream up to the next label.

    Linearly, not by following calls: several streams are meant to run off
    their own end into the next one -- hi_trumpet is a transpose that falls
    into trumpet, and jhon_init_t sets the loop counter and falls into
    jhon_init -- and only a flat listing shows that.
    """
    rev = {v: k for k, v in syms.items()}
    at_of = sorted(rev)
    envs = set()                                        # what period_env/volume_env point at
    for start in at_of:
        at = start
        while at < len(b) - 6:
            try:
                nxt, _ = walk(b, at, lambda k, *a: envs.add(a[1][0] << 16 | a[1][1])
                              if k == "write" and a[0] in (0x1a, 0x26) and len(a[1]) == 2
                              else None)
            except (struct.error, IndexError):
                break
            if nxt <= at:
                break
            at = nxt
    out = []
    for k, start in enumerate(at_of):
        end = at_of[k + 1] if k + 1 < len(at_of) else len(b)
        if start < ITAB_ENTRIES * 16:                   # the pointer table itself
            continue
        out.append("%s:" % rev[start])
        if start in envs:                               # (ticks, delta) pairs
            for o in range(start, end - 3, 4):
                t, d = struct.unpack_from(">hh", b, o)
                out.append("  %04x  %04x%04x       %s"
                           % (o, t & 0xFFFF, d & 0xFFFF,
                              "set %d" % d if t < 0 else
                              "hold" if t == 0 else "%d ticks, %+d" % (t, d)))
            out.append("")
            continue
        at = start
        while at < end:
            here = at
            text = []

            def step(kind, *a):
                if kind == "pad":
                    text.append("pad")
                elif kind == "note":
                    text.append("rest" if a[0] == 0 else "note %d" % a[0])
                elif kind == "dur_index":
                    text.append("dur_index %d" % a[0])
                elif kind == "ret":
                    text.append("ret")
                elif kind in ("call", "loop"):
                    text.append("%s %s%s" % (kind,
                                "block+%02x, " % a[0] if kind == "loop" else "",
                                rev.get(a[-1], "L%04x" % a[-1])))
                elif kind in ("raw", "inst"):
                    text.append("%s %s" % (kind, INSTRUMENTS[a[0]]
                                           if a[0] < len(INSTRUMENTS) else a[0]))
                elif kind == "write":
                    off, words = a
                    if len(words) == 2 and off in (0x1a, 0x26):
                        v = words[0] << 16 | words[1]
                        text.append("%s = %s" % (FIELDS.get(off, "+%02x" % off),
                                                 rev.get(v, "L%04x" % v)))
                    else:
                        text.append("%s = %s" % (FIELDS.get(off, "+%02x" % off),
                                                 ", ".join(str(w) for w in words)))
                else:
                    text.append("?? %02x" % a[0])
                return True

            try:
                at, _ = walk(b, at, step)
            except (struct.error, IndexError):
                at = end + 1
            if at > end:                                 # not code; show the bytes
                out[-1:] = ["%s:" % rev[start],
                            "  %04x  %s" % (start, b[start:end].hex(" "))]
                break
            out.append("  %04x  %-14s %s" % (here, b[here:at].hex(), text[0]))
        out.append("")
    return "\n".join(out)


# ---- playing it -----------------------------------------------------------

class Voice:
    def __init__(self, b, start, durations):
        self.b, self.blk = b, bytearray(0x54)
        self.sample = self.attack = self.inst = None    # kept out of the block
        self.durations = durations
        self.set16(0x00, 1)
        self.stack = [start]
        self.env = {}

    def get16(self, o):
        return struct.unpack_from(">H", self.blk, o)[0]

    def set16(self, o, v):
        struct.pack_into(">H", self.blk, o, v & 0xFFFF)

    def envelope(self, o):
        """The (ticks, delta) walker, at block+o, as used for period and volume."""
        if self.get16(o + 4) == 0:
            return
        self.set16(o, self.get16(o) + self.get16(o + 2))
        self.set16(o + 4, self.get16(o + 4) - 1)
        if self.get16(o + 4):
            return
        tab = self.get16(o + 8) << 16 | self.get16(o + 10)
        while True:
            i = self.get16(o + 6)
            v = struct.unpack_from(">h", self.b, tab + i)[0]
            self.set16(o + 6, i + 4)
            if v >= 0:
                self.set16(o + 4, v)
                self.set16(o + 2, struct.unpack_from(">H", self.b, tab + i + 2)[0])
                return
            self.set16(o, struct.unpack_from(">H", self.b, tab + i + 2)[0])

    def note(self, n, insts):
        self.set16(0x10, 0)
        if n:
            self.set16(0x10, 1)
            n = (n + self.get16(0x08)) & 0xFFFF
            octave, semi = divmod(n, 12)
            data = insts[self.inst]
            rec = octave * 12
            if rec + 12 > len(data):
                return
            lo, ll, st, ln = struct.unpack_from(">IHIH", data, rec)
            if lo:
                self.attack = (self.inst, lo)
                self.set16(0x4a, ll)
                self.set16(0x4c, 1)
            self.sample = (self.inst, st)
            if ln & 0x8000:
                semi += 12
                ln &= 0x7FFF
            self.set16(0x2e, ln)
            self.set16(0x12, PERIODS[semi])
            self.set16(0x18, 0); self.set16(0x24, 0)
            self.set16(0x16, 1); self.set16(0x22, 1)
        idx = self.get16(0x06) & 0x1F
        self.set16(0x00, self.durations[idx] * self.get16(0x02))

    def tick(self, insts):
        if self.get16(0x00) == 0:
            return
        self.set16(0x00, self.get16(0x00) - 1)
        if self.get16(0x00) == 0:
            self.run(insts)
        gate = self.get16(0x04)
        if (gate and gate == self.get16(0x00) and not self.get16(0x06) & 0x20
                and self.get16(0x10) == 1):
            self.set16(0x24, 0x10); self.set16(0x22, 1)     # jump to the release
        self.envelope(0x12)
        self.envelope(0x1e)
        self.set16(0x1e, self.get16(0x1e) & 0x1FF)

    def run(self, insts):
        """Read commands until one writes the duration or the stack runs out."""
        at = self.stack[-1]
        while True:
            done = []

            def step(kind, *a):
                if kind == "pad":
                    return True
                if kind == "dur_index":
                    self.set16(0x06, a[0]); return True
                if kind == "note":
                    done.append(("note", a[0])); return False
                if kind == "ret":
                    done.append(("ret",)); return False
                if kind == "call":
                    done.append(("call", a[0])); return False
                if kind == "loop":
                    done.append(("loop",) + a); return False
                if kind == "inst":
                    self.inst = a[0]; return True
                if kind == "raw":
                    self.sample = (a[0], 0); self.set16(0x4c, 0); return True
                if kind == "write":
                    off, words = a
                    for i, w in enumerate(words):
                        self.set16(off + 2 * i, w)
                    return off != 0
                return False

            at, more = walk(self.b, at, step)
            if more:
                continue
            if not done:                                    # the duration write
                self.stack[-1] = at
                return
            kind = done[0][0]
            if kind == "note":
                self.stack[-1] = at
                self.note(done[0][1], insts)
                return
            if kind == "call":
                self.stack[-1] = at
                self.stack.append(done[0][1])
                at = done[0][1]
            elif kind == "ret":
                self.stack.pop()
                if not self.stack:
                    self.set16(0x00, 0)
                    return
                at = self.stack[-1]
            elif kind == "loop":
                _, off, tgt = done[0]
                if self.get16(off) == 0:
                    at = tgt
                else:
                    self.set16(off, self.get16(off) - 1)
                    if self.get16(off):
                        at = tgt
                self.stack[-1] = at
            else:
                self.set16(0x00, 0)
                return


class Channel:
    """One of Paula's four, playing an attack and then repeating a loop."""

    def __init__(self):
        self.data = b""
        self.pos = 0.0
        self.rep = None
        self.on = False
        self.step = 0.0
        self.vol = 0

    def program(self, voice, insts):
        if voice.get16(0x4c) == 1:                  # a fresh note with an attack
            voice.set16(0x4c, 2)
            i, o = voice.attack
            self.data = insts[i][o:o + voice.get16(0x4a) * 2]
            self.pos = 0.0
            i, o = voice.sample
            self.rep = insts[i][o:o + voice.get16(0x2e) * 2]
        elif voice.get16(0x4c) == 0 and voice.sample:
            i, o = voice.sample
            new = insts[i][o:o + voice.get16(0x2e) * 2]
            if new is not self.data:
                self.data, self.pos = new, 0.0
            self.rep = new
        self.vol = min(voice.get16(0x1e), MASTER) >> 3 & 0x3F
        self.step = PAL_CLOCK / max(voice.get16(0x12), 0x7C) / OUT_RATE
        self.on = voice.get16(0x00) != 0 and voice.get16(0x2e) != 0

    def render(self, n):
        out = [0] * n
        if not self.on or not self.data:
            return out
        for i in range(n):
            if self.pos >= len(self.data):
                if not self.rep:
                    self.on = False
                    break
                self.data, self.pos = self.rep, self.pos - len(self.data)
                if self.pos >= len(self.data):
                    self.pos = 0.0
            s = self.data[int(self.pos)]
            out[i] = (s - 256 if s > 127 else s) * self.vol
            self.pos += self.step
        return out


MASTER = 0x1FF
PERIODS = []


def play(b, entry, insts):
    voices = [Voice(b, p, DURATIONS) for p in entry if p]
    chans = [Channel() for _ in voices]
    per_tick = OUT_RATE // TICK_HZ
    left, right = [], []
    ended = False
    for t in range(LOOP_SECONDS * TICK_HZ):
        for v in voices:
            v.tick(insts)
        for c, v in zip(chans, voices):
            c.program(v, insts)
        block = [c.render(per_tick) for c in chans]
        for i in range(per_tick):
            l = r = 0
            for j, blk in enumerate(block):
                if j in (0, 3):
                    l += blk[i]
                else:
                    r += blk[i]
            left.append(l); right.append(r)
        if all(v.get16(0x00) == 0 for v in voices):
            ended = True
            break
    return left, right, ended


def write_wav(path, left, right):
    pcm = bytearray()
    for l, r in zip(left, right):
        pcm += struct.pack("<hh", max(-32768, min(32767, l * 4)),
                           max(-32768, min(32767, r * 4)))
    hdr = (b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt " +
           struct.pack("<IHHIIHH", 16, 1, 2, OUT_RATE, OUT_RATE * 4, 4, 16) +
           b"data" + struct.pack("<I", len(pcm)))
    open(path, "wb").write(bytes(hdr) + bytes(pcm))


def main(boot, dec, out):
    global PERIODS, DURATIONS
    h = hunks(open(os.path.join(dec, "BardsTale.dat"), "rb").read())
    music, player = h[MUSIC_HUNK], h[PLAYER_HUNK]
    b, syms = music["data"], music["sym"]
    PERIODS = [struct.unpack_from(">H", player["data"], PERIODS_AT + 2 * i)[0]
               for i in range(PERIODS_N)]
    DURATIONS = list(player["data"][DURATIONS_AT:DURATIONS_AT + DURATIONS_N])

    insts = {}
    for i, name in enumerate(INSTRUMENTS):
        p = os.path.join(boot, "bards_data", name)
        if os.path.exists(p):
            insts[i] = unhuff(open(p, "rb").read())

    itab = [[struct.unpack_from(">I", b, i * 16 + j * 4)[0] for j in range(4)]
            for i in range(ITAB_ENTRIES)]
    rev = {v: k for k, v in syms.items()}

    os.makedirs(out, exist_ok=True)
    open(os.path.join(out, "music.txt"), "w").write(
        "%d entries in sfx_itab, four voices each\n\n" % ITAB_ENTRIES +
        "\n".join("%2d  %s" % (i, "  ".join("%-11s" % rev.get(v, "%04x" % v)
                                            for v in e))
                  for i, e in enumerate(itab)) +
        "\n\n" + "=" * 60 + "\n\n" + listing(b, syms, itab))

    wav = os.path.join(out, "wav")
    if os.path.isdir(wav):
        for f in os.listdir(wav):
            os.remove(os.path.join(wav, f))
    os.makedirs(wav, exist_ok=True)
    total, looping = 0, 0
    for i, e in enumerate(itab):
        name = rev.get(e[0], "entry%02d" % i)
        if not any(e) or name == "shhh":
            continue
        stem = name.rstrip("0123456789").rstrip("_")         # drop the voice digit
        left, right, ended = play(b, e, insts)
        if not left:
            continue
        write_wav(os.path.join(wav, "%02d_%s%s.wav"
                               % (i, stem, "" if ended else "_loop")), left, right)
        total += 1
        looping += not ended
        print("  %2d  %-11s %5.1f s%s"
              % (i, stem, len(left) / OUT_RATE, "" if ended else "  (endless, cut)"))
    print("\n  %d wav files, %d of them endless arrangements cut at %d s.\n"
          "  music.txt has the byte code.\n\n-> %s"
          % (total, looping, LOOP_SECONDS, out))


if __name__ == "__main__":
    if len(sys.argv) != 4:
        raise SystemExit("amiga_music.py <boot-dir> <decrypted-dir> <outdir>")
    main(sys.argv[1], sys.argv[2], sys.argv[3])
