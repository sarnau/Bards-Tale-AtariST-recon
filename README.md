# The Bard's Tale (Atari ST) — copy-protection analysis

Reverse-engineering notes and tooling for the Electronic Arts / Interplay
Atari ST release of *The Bard's Tale*, worked out from KryoFlux/SuperCard Pro
preservation dumps (`.stx` / `.scp` / `.ctr`).

> Private repo. `extracted/` contains EA's copyrighted game data; it is here as
> a working archive of my own disks, not for redistribution.

## The protection

Two single-sided 80-track/10-sector 400 K GEMDOS disks. **Disk B is completely
standard.** Everything is on **disk A, track 79**, formatted with 12 sector IDs
instead of 10, using a tightened gap (22 × `$4E` + 12 × `$00`) to fit them:

    physical order: 1, 6, 2, 7, 3, 8, 4, [$F7], 9, 5, $F5, $F6      (sector 10 is absent)

| Sector | Trick | FDC result |
|---|---|---|
| `$F5` (245) | legal 512-byte sector, ID outside the 1–10 range | reads clean |
| `$F7` (247) | **overlapping sector** — its ID mark sits 90 bytes before sector 9's, so its data field swallows sector 9's address mark and data | **CRC error**; returned data contains sector 9's raw ID bytes |
| `$F6` (246) | **sector crossing the index** — ID mark at byte 6014 of a 6255-byte track, so the data field reads over the write splice | **CRC error**; tail is unstable noise |

Sector 9's data holds `F0 F1 … FF` followed by `HLS DUPLICATION`, the
duplicator's signature. The one physically missing standard sector
(track 79 / sector 10) lies in a free cluster, so no file data is lost.

No weak/fuzzy bits, no long or short tracks, no timing protection.

Disk A's boot sector still carries the WD1772 format template used to master
the track: `F5 F5 F5 FE 4F 00 01 02 F7`, 22 × `$4E`, 12 × `$00`, `F5 F5 F5 FB`.

## The check

`BARD.PRG` is wrapped in a custom self-modifying packer. The check runs once,
in the stub, before the game exists in memory — the unpacked game contains no
FDC access and no `Floprd` at all.

    Floprd(buf, 0, dev, sector 1,   track 79, side 0, 9)   -> must return exactly 0
    Floprd(buf, 0, dev, sector $F7, track 79, side 0, 1)   -> must return 0 or -4
    Floprd(buf, 0, dev, sector $F5, track 79, side 0, 1)   -> must return 0 or -4
    Floprd(buf, 0, dev, sector $F6, track 79, side 0, 1)   -> must return 0 or -4

`cmp.w #$FFFC,d0` — **error −4 (`E_CRC`) is a passing result.** A copy returns
−8 (sector not found) and fails. Both drives are tried.

Anti-spoofing: before the 9-sector read the stub stamps `"HLS "` into the last
four bytes of every 512-byte slot; if any survives, the read never physically
happened and it fails.

There is no flag to patch — **the disk data is the decryption key.** See
[`extracted/protection_track/check_routine.txt`](extracted/protection_track/check_routine.txt)
for the full annotated listing.

## Anti-analysis layers

1. **68000 prefetch trick.** The `eor.w` loop patches its own `dbra`
   displacement; the CPU has already prefetched the original, so pass 1 branches
   *forward* into a hidden second stage. Emulators without a prefetch queue take
   the wrong branch.
2. **Trashed TRACE vector.** `$6E1B2A9F` is written over exception vector `$24`.
3. **…which is also the key store.** `lea $FFFFEBAC.L,a1` + `$1478(a1)` wraps
   32-bit to `$000024`: the CRC seed (`$6E1B`) and polynomial (`$2A9F`) are read
   back out of the poisoned vector. A debugger must own `$24` to single-step,
   and doing so silently corrupts the key instead of failing visibly.
4. **`move.w sr,d1` folded into the key stream** for all 88,552 words — the
   interrupt mask, supervisor bit and condition codes must all be exact. TOS
   runs at IPL 3; booting an emulator at IPL 7 chain-corrupts every second word.
5. **Self-integrity.** The second CRC pass hashes the stub's own key table
   *after* self-modification, so patching one byte changes the key.

### Key derivation

MSB-first non-reflected CRC-16 with a runtime-variable polynomial:

    fb = (crc >> 15) ^ inbit;  crc = (crc << 1) & 0xFFFF;  if (fb) crc ^= poly;

* **Pass 1** — seed `$6E1B`, poly `$2A9F`, over 1682 bytes of the track-79
  buffer: all of `$F7`, a copy of sector 9, all of `$F5`, and only the first
  **146** bytes of `$F6`. That truncation is deliberate: `$F6`'s scrambled tail
  begins at byte 196. Result `$02CC`.
* **Pass 2** — seed `$2A9F`, poly `$02CC`, over the stub's 289-word key table.
  Result **`$BE80`**, the key for the chained XOR depack.

## Toolchain

The game was built with **Alcyon C** — the Digital Research–derived compiler from
Atari's official ST Developer's Kit — linked against the DRI/Atari `osbind` and
GEM libraries. Addresses below are Ghidra's, with `BARD_unpacked.PRG` loaded at
base `0x10000`.

The clincher is the runtime at the tail of TEXT (`0x2B2C0`–`0x2B3B0`), the stock
DRI long-arithmetic library:

| Address | Routine |
|---|---|
| `0x2B370` | 32-bit unsigned divide core, shift/subtract with `lsl.l`/`roxr.l`/`roxl.l` |
| `0x2B394` | 32×32→32 multiply from three `mulu.w` (low×low plus two swapped cross terms) |
| `0x2B2C6`, `0x2B33A` | signed divide, signed modulo |
| `0x2B304`, `0x2B3B2` | signed and unsigned multiply |

Two details there are specific rather than generic: every helper has **dual entry
points**, one taking its operand by address (`movea.l 8(a7),a1; move.l (a1),d1`)
and one by value (`lea 8(a7),a1`), and they reach the shared core via
`lea <cont>(pc),a0` + `jmp core`, returning with `jmp (a0)`. That is DRI code
generation, not something written by hand.

Supporting evidence:

| Observation | Where | Meaning |
|---|---|---|
| `main(argc.w, argv.l, envp.l)`, `adda.w #$a,a7` | crt0 `0x10000` | `int` is 16 bits |
| 364 `link a6`/`unlk a6`, **6** `movem` prologues in 111 KB | whole TEXT | no callee-saved registers |
| `d0` as move destination 2807× vs 194× for `d3`–`d7` combined | whole TEXT | accumulator-only, no register allocation |
| 132 of 364 frames are `link a6,#0` | whole TEXT | frame emitted even with no locals |
| 17 `dbcc` instructions total | whole TEXT | no loop optimisation |
| `move.l (a7)+,<static>; trap #n; movea.l <static>,a0; jmp (a0)` | `0x2B26A` / `0x2B27A` / `0x2B28A` | non-reentrant GEMDOS / BIOS / XBIOS bindings, three separate static slots |
| `move.w #$73,d0; trap #2` and `move.w #$C8,d0; trap #2` | `0x2B20E`, `0x2B3D6` | stock VDI (115) and AES (200) bindings |

The string formatter at `0x1DF1C` shows the same signature from the other side:
it increments a *pointer parameter in memory* (`addq.l #1,(0x8,A6)`) inside a byte
loop instead of caching it in an address register. No optimising compiler does
that.

This rules out the other ST compilers of the era — Lattice C, Mark Williams C and
Aztec all allocate register variables into `d3`–`d7` and emit `movem` prologues;
Turbo/Pure C postdate the 1987/88 release and also allocate registers.

The game is C essentially all the way down: 364 compiled functions, with hand-written
assembly only in the six register-saving routines (the arithmetic helpers plus two
`movem.l d0-d7/a0-a6` interrupt handlers at `0x20496` and `0x2052C`) and the Line-A
graphics calls (`$A000`, `$A005`, `$A008`, `$A009`, `$A00A`).

## Layout

    extracted/
      bards_tale_disk_a.st, bards_tale_disk_b.st   400 K sector images
      disk_a/, disk_b/                             files from both disks
        disk_a/BARD_unpacked.PRG                   depacked, relocatable, verified
      protection_track/                            track-79 sectors, raw track image,
                                                   annotated check routine
      tools/                                       see below

| Tool | Purpose |
|---|---|
| `m68k.py` | 68000 interpreter with a modelled prefetch queue |
| `tos.py` | GEMDOS / BIOS / XBIOS shim + PRG loader and relocator |
| `disk.py` | STX sector map, `Floprd` with real FDC error semantics |
| `stx.py` | STX track/sector table dumper |
| `analyze_stx.py` | reports non-standard sectors, duplicate IDs, CRC errors |
| `extract_fat.py` | FAT12 extractor for the `.st` images |
| `unpack.py` | emulates the stub against the disk and writes the depacked PRG |
| `trace_stub.py` | trace-based disassembly of the self-modifying stub |
| `analyze_keymixer.py` | instruments the CRC key mixer |

Needs Python 3 and `capstone` (for the disassembly scripts only).

    python3 extracted/tools/unpack.py extracted /tmp/BARD_unpacked.PRG

Runs from a clean clone — the protection sectors are read from
`extracted/protection_track/`, so no flux image is required. Reproduces
`BARD_unpacked.PRG` byte for byte.
