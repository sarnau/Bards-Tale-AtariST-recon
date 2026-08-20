#!/usr/bin/env python3
"""Extract the two digitised samples, YOU and STCHANT, as WAV.

The ST has no sample hardware -- the YM2149 can only hold three channels at one
of sixteen volumes each.  digi_output_byte gets a sample per pass:

    sample = *g_pDigi_pos++
    PSG[8]  = g_abDigi_vol_a[sample]     channel A volume
    PSG[9]  = g_abDigi_vol_b[sample]     channel B volume
    PSG[10] = g_abDigi_vol_c[sample]     channel C volume

so a byte is an index into three 256-entry tables of 4-bit volumes, and what the
speaker hears is the three channels summed.  The tones are silenced first --
digi_begin sets mixer register 7 to 0x3F -- so only the DC level of each channel
contributes.

The byte is not a sample value.  Sorting the tables by index gives nothing
monotonic, and playing the bytes as PCM is almost as jagged as shuffling them:

    mean |delta| / range    raw bytes       0.249
                            through the DAC 0.043
                            shuffled bytes  0.337

Reconstructing each byte as amp(vol_a) + amp(vol_b) + amp(vol_c), with amp() the
YM2149's logarithmic volume curve, is six times smoother than the raw bytes and
nothing like noise.  That is what this script writes.

Sample rates are estimates.  Neither player uses a timer: both sit in a busy loop
and the rate is whatever the instruction timing gives.  digi_output_byte is about
228 cycles, play_you_sample adds a near-empty inner loop and play_chant_sample a
19-iteration one, which at 8 MHz comes to roughly 30 kHz and 13 kHz.  PSG accesses
carry wait states this does not model, so the true rates are a little lower; pass
--rate to override.

Usage:  extract_sounds.py [outdir] [--rate-you N] [--rate-chant N]
"""
import sys, struct, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import bt_huffman as H, bt_res as R

ROOT = pathlib.Path(__file__).resolve().parents[1]

# YM2149 volume -> relative amplitude, the usual normalised table
YM2149 = [0.0000, 0.0056, 0.0084, 0.0122, 0.0175, 0.0250, 0.0359, 0.0518,
          0.0752, 0.1090, 0.1580, 0.2290, 0.3330, 0.4830, 0.7000, 1.0000]

VOL_A, VOL_B, VOL_C = 0x2AA30, 0x2AB30, 0x2AC30

SAMPLES = [("YOU",     0x3FFF, 29600, "the Dork Ring, played by play_you_sample"),
           ("STCHANT", 27000,  13100, "the chant, played by play_chant_sample")]


def dac_table():
    a = R.bytes_at(VOL_A, 256)
    b = R.bytes_at(VOL_B, 256)
    c = R.bytes_at(VOL_C, 256)
    return [(YM2149[a[i]] + YM2149[b[i]] + YM2149[c[i]]) / 3.0 for i in range(256)]


def write_wav(path, samples, rate):
    """16-bit mono PCM, centred and scaled to fill the range."""
    lo, hi = min(samples), max(samples)
    span = (hi - lo) or 1.0
    pcm = b"".join(struct.pack("<h", int((v - lo) / span * 65534 - 32767))
                   for v in samples)
    hdr = (b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt "
           + struct.pack("<IHHIIHH", 16, 1, 1, rate, rate * 2, 2, 16)
           + b"data" + struct.pack("<I", len(pcm)))
    path.write_bytes(hdr + pcm)


def main():
    args = sys.argv[1:]
    out = ROOT / "assets" / "sounds"
    rates = {}
    i = 0
    while i < len(args):
        if args[i] == "--rate-you":
            rates["YOU"] = int(args[i + 1]); i += 2
        elif args[i] == "--rate-chant":
            rates["STCHANT"] = int(args[i + 1]); i += 2
        else:
            out = pathlib.Path(args[i]) / "sounds"; i += 1
    out.mkdir(parents=True, exist_ok=True)
    print("writing to", out)

    amp = dac_table()
    for name, count, rate, what in SAMPLES:
        rate = rates.get(name, rate)
        raw, _ = H.decompress((ROOT / ("disk_a/" + name)).read_bytes(), count=count)
        write_wav(out / (name.lower() + ".wav"), [amp[b] for b in raw], rate)
        print("  %-8s %6d samples at ~%d Hz = %.2f s -- %s"
              % (name, len(raw), rate, len(raw) / float(rate), what))


if __name__ == "__main__":
    main()
