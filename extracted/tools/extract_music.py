#!/usr/bin/env python3
"""Extract the music: the four instruments from INSTRUMS and the 48 scores that
live inside the program itself.

Scores
------
g_score_ptrs at 0x213FE is 48 pointers, indexed tune * 8 + variant * 4 + part.
Six tunes, two variants, four parts -- but only three PSG channels, so
g_tune_score0..2 pick which three parts of a tune are actually voiced and one
part per tune is never played at all.

The two variants are two endings rather than two arrangements: variant 0 ends 01
and loops, variant 1 ends 02 and stops.  start_bard_song picks 0, start_tune 1.

A score is a byte stream, read by sound_driver_tick:

    0x01           loop back to the start
    0x02           end; the channel falls silent
    0x80 | pitch   a note, six bits of pitch; 0 is a rest.  The PSG period is
                   g_anNote_periods[pitch % 12] >> (octave_shift + pitch / 12)
    0xC0 | len     set the note length to len * g_nTempo for the notes that follow

Anything else below 0x80 is skipped.

Output is a readable dump per tune and a type 1 MIDI file per tune and variant.
The MIDI is a transcription, not an emulation: it carries pitch and length, not
the envelope or the vibrato that give the ST its actual sound.

Usage:  extract_music.py [outdir]
"""
import sys, math, struct, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bt_res as R

ROOT = pathlib.Path(__file__).resolve().parents[1]

TUNES = ["Falkens Fury", "Seekers Ballad", "Waylands Watch",
         "Badhr Kilnfest", "Traveller tune", "Lucklaran"]
FIELDS = ["noise_enable", "tone_enable", "release_at", "octave_shift",
          "attack_rate", "peak_volume", "decay_rate", "sustain_level",
          "release_rate", "vibrato_rate", "vibrato_depth"]

PSG_CLOCK = 2000000          # the ST's PSG runs at 2 MHz
TICK_HZ   = 50               # the driver is called once per frame


def instruments():
    raw = (ROOT / "disk_a/INSTRUMS").read_bytes()
    return [dict(zip(FIELDS, struct.unpack_from(">11h", raw, i * 22)))
            for i in range(len(raw) // 22)]


def midi_note(pitch, octave_shift, periods):
    """The PSG period the driver would program, turned back into a pitch."""
    per = periods[pitch % 12] >> (octave_shift + pitch // 12)
    if per <= 0:
        return None
    freq = PSG_CLOCK / (16.0 * per)
    return int(round(69 + 12 * math.log(freq / 440.0, 2)))


def parse(score):
    """-> list of ('note', pitch, ticks) / ('rest', ticks), and the terminator."""
    events, length = [], 1
    for b in score:
        if b == 0x01 or b == 0x02:
            return events, b
        if b & 0x80 == 0:
            continue                       # skipped by the driver too
        if b & 0x40:
            length = b & 0x3F
        else:
            pitch = b & 0x3F
            events.append(("rest" if pitch == 0 else "note", pitch, length))
    return events, 0


def var_len(n):
    out = [n & 0x7F]
    n >>= 7
    while n:
        out.insert(0, (n & 0x7F) | 0x80)
        n >>= 7
    return bytes(out)


def midi_track(events, periods, octave_shift, tempo):
    data = bytearray()
    for kind, pitch, length in events:
        ticks = length * tempo
        if kind == "rest":
            data += var_len(ticks) + b"\x90\x00\x00"     # nothing, just time
            continue
        n = midi_note(pitch, octave_shift, periods)
        if n is None or not 0 <= n <= 127:
            data += var_len(ticks) + b"\x90\x00\x00"
            continue
        data += var_len(0) + bytes([0x90, n, 100])
        data += var_len(ticks) + bytes([0x80, n, 0])
    data += var_len(0) + b"\xFF\x2F\x00"
    return b"MTrk" + struct.pack(">I", len(data)) + bytes(data)


def write_midi(path, tracks):
    head = b"MThd" + struct.pack(">IHHH", 6, 1, len(tracks) + 1, 96)
    # a tempo track: 96 ticks per quarter, one score tick = 1/50 s
    t0 = var_len(0) + b"\xFF\x51\x03" + struct.pack(">I", int(96 * 1000000 / TICK_HZ))[1:]
    t0 += var_len(0) + b"\xFF\x2F\x00"
    head += b"MTrk" + struct.pack(">I", len(t0)) + t0
    path.write_bytes(head + b"".join(tracks))


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "assets") / "music"
    out.mkdir(parents=True, exist_ok=True)
    print("writing to", out)

    periods = R.shorts(0x33772, 12)
    tempo   = R.shorts(0x337DE, 6)
    part_of = [R.shorts(0x337EA, 6), R.shorts(0x337F6, 6), R.shorts(0x33802, 6)]
    instr_of = [R.shorts(0x3380E, 6), R.shorts(0x3381A, 6), R.shorts(0x33826, 6)]
    ptrs = R.score_pointers()
    ins = instruments()

    lines = ["INSTRUMS -- %d instruments" % len(ins), ""]
    for i, d in enumerate(ins):
        lines.append("instrument %d" % i)
        for k in FIELDS:
            lines.append("    %-14s %d" % (k, d[k]))
    lines += ["", "g_anNote_periods: " + " ".join(str(p) for p in periods), ""]

    for t in range(6):
        lines.append("=" * 62)
        lines.append("tune %d  %s   tempo %d" % (t, TUNES[t], tempo[t]))
        for v, vname in ((0, "looping"), (1, "one-shot")):
            tracks = []
            lines.append("  variant %d (%s)" % (v, vname))
            for ch in range(3):
                part = part_of[ch][t]
                score = R.score_bytes(ptrs[t * 8 + v * 4 + part])
                ev, term = parse(score)
                oct_shift = ins[instr_of[ch][t] % len(ins)]["octave_shift"]
                lines.append("    channel %d  part %d  instrument %d  %d bytes  "
                             "%d events  ends %02X"
                             % (ch, part, instr_of[ch][t], len(score), len(ev), term))
                lines.append("      " + " ".join(
                    ("r/%d" % l) if k == "rest" else ("%d/%d" % (p, l))
                    for k, p, l in ev[:24]) + (" ..." if len(ev) > 24 else ""))
                tracks.append(midi_track(ev, periods, oct_shift, tempo[t]))
            write_midi(out / ("tune%d_%s_%s.mid"
                              % (t, TUNES[t].split()[0].lower(), vname)), tracks)
        unused = [p for p in range(4) if p not in (part_of[0][t], part_of[1][t], part_of[2][t])]
        lines.append("  part %s is never voiced" % unused)
    (out / "music.txt").write_text("\n".join(lines) + "\n")
    print("  INSTRUMS   %d instruments" % len(ins))
    print("  scores     48, %d MIDI files" % (6 * 2))


if __name__ == "__main__":
    main()
