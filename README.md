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

Compiled with a **DRI-lineage C compiler using 16-bit `int` and no register
allocation** — but *not* Alcyon C, despite the family resemblance. Addresses
below are Ghidra's, with `BARD_unpacked.PRG` loaded at base `0x10000`.

### What the code establishes

| Observation | Where | Meaning |
|---|---|---|
| `main(argc.w, argv.l, envp.l)`, `adda.w #$a,a7` | crt0 `0x10000` | `int` is 16 bits |
| 364 `link a6`/`unlk a6`, **6** `movem` prologues in 111 KB | whole TEXT | no callee-saved registers |
| `d0` as move destination 2807× vs 194× for `d3`–`d7` combined | whole TEXT | accumulator-only, no register allocation |
| 132 of 364 frames are `link a6,#0` | whole TEXT | frame emitted even with no locals |
| 17 `dbcc` instructions total | whole TEXT | no loop optimisation |

The string formatter at `0x1DF1C` shows the same from the other side: it
increments a *pointer parameter in memory* (`addq.l #1,(0x8,A6)`) inside a byte
loop instead of caching it in an address register.

That rules out the other ST compilers of the era — Lattice C, Mark Williams C and
Aztec all allocate register variables into `d3`–`d7` and emit `movem` prologues;
Turbo/Pure C postdate the 1987/88 release and also allocate registers.

### Why it is not Alcyon C

Checked against six Alcyon trees (MIDIMaze `Alcyon/`, `Hatari_C/alcyon`,
`alcyon img`, `alcyon2`, `ATARI_DK`, `Atari TOS from Source/alcyon`):

| Routine | Result |
|---|---|
| `_crystal` (AES trap binding) | **exact byte match** with `gemlib/crystal.S` |
| `ldiv` / `lmul` / `lrem` / `uldiv` | **no match** — Alcyon's use `link a6`, `movem.l d2-d7` and return the remainder in a global `_ldivr`; the game's use no frame, save only `d2-d3`, and reach a shared core via `lea (pc),a0` + `jmp` |
| `osbind.S` | **no match** — Alcyon uses one shared `saveret` and `move.l saveret,-(a7); rts`; the game uses three separate slots and `jmp (a0)` |
| `crt0.S`, `gemlib/gemstart.S`, `apstart.S` | **no match** — all sum `tlen+dlen+blen+$100`; the game uses `p_bbase+p_blen` |
| `libsrc/gemstart.S` | closest relative — same `p_bbase+p_blen`, `__break`, `__STKSIZ`, Mshrink idiom — but it has MINSTACK/FUDGE bounds checks and calls `__main` with no arguments |

The one exact match is the wrong kind of evidence: `_crystal` occurs in **96
files** across those trees. Atari shipped it with the AES bindings and every ST
compiler linked it, so it identifies GEM usage, not a compiler.

A byte search for the game's multiply and divide cores found them only in
`alcyon img/STD4.IMG` at offset `0x45600` — past `GEMSTART.O` (ends `0x40B40`),
i.e. unallocated space from a deleted file — plus in two unrelated binaries
(`ATARI_DK/DISK_1/EMACS/ME.TTP` and `DISK_5/XCONTROL/SAMPLE.CP/SAMPLE.CPX`).
That runtime circulated on the ST but is in no library file in these trees.

### What the program does link

The GEM bindings are Atari's stock ones and are fully identified. `crys_if`
decompiles line-for-line against `gemlib/crysif.c`, which also identified the
`ctrl_cnts[]` control-count table at `0x3383E` (360 bytes, opcodes 10–129):

* **AES** — `appl_init`, `appl_exit`, `evnt_multi`, `graf_handle`, `graf_mouse`,
  `wind_create`, `wind_open`, `wind_close`, `wind_delete`, `wind_get`, `wind_set`
* **VDI** — `v_opnvwk`, `v_clsvwk`, `vq_mouse`, `vro_cpyfm`
* **Line-A** — `$A000` init, `$A005` filled rect, `$A008` TextBlt, `$A009`/`$A00A` mouse
* **C runtime** — `gemdos`, `bios`, `xbios`, `crystal`, `vdi`, `strcmp`, `exit`,
  `_exit`, `_cleanup`, and the `_ldiv`/`_lmul`/`_lrem`/`_ulmul` helpers (each with
  a second entry point taking its operand by address)

The AES globals confirm the binding source independently: they sit in `crysif.c`
declaration order with no gaps, at exactly the `gembind.h` sizes (`C_SIZE 4`,
`G_SIZE 15`, `I_SIZE 16`, `O_SIZE 7`, `AI_SIZE 2`, `AO_SIZE 1`) — `aes_pblock`
`0x35A4A`, `aes_control` `0x35A62`, `aes_global` `0x35A6A`, `aes_int_in`
`0x35A88`, `aes_int_out` `0x35AA8`, `aes_addr_in` `0x35AB6`, `aes_addr_out`
`0x35ABE`, `gl_apid` `0x35AC2`, `ad_c` `0x35AC4`.

The game is C essentially all the way down: 364 compiled functions, with
hand-written assembly only in the six register-saving routines — the arithmetic
helpers plus the two interrupt handlers `mfp_timera_isr` (`0x20496`, MFP Timer A
via vector `$120`) and `vbl_isr` (`0x2052C`, vector `$70`) — and the Line-A calls.

## Symbol map

The reverse-engineering results are exported to [`extracted/symbols/`](extracted/symbols):
`bardstale.h` (29 structs and enums as C), `functions.txt` (all 402 functions with
signatures; 381 named), and `globals.txt` (113 labelled globals with types, sizes and
mutability). Regenerate with `extracted/tools/AtariExportSymbols.java`.

Highlights of what the symbols record:

* **`BT_CHARACTER`** — the 100-byte character record, 74 bytes identified: status
  flags, race/class, the five attributes plus their pre-aging backups, AC, HP/SP
  and maxima, an 8-entry inventory (bit 15 = equipped, low byte = item id),
  experience, gold, level and un-drained level, the four per-class spell levels,
  and the bard's remaining songs.
* **`g_spell_handlers`** — a 79-entry dispatch table, the program's only one,
  collapsing to 27 handlers. The groupings are self-validating: all six light
  spells share `start_light`, all four detection spells share `start_detection`.
* **Packed numbers** — large values are stored one byte as
  `(b >> 3) * 10^(b & 7)`. Decoding `g_xp_thresholds` yields the level curves
  (Warrior `0, 2000, 4000 … 200000`; Wizard `0, 20000 … 1300000`).
* **The maze** — two 22×22 planes per level: walls at `+0` (two bits per
  direction), square contents at `+0x200`.
* **String tables** — each is a `char *[N]` pointer table plus N separate
  NUL-terminated strings; 57 spell-name strings serve 79 spells by sharing.
* **Per-spell metadata** — four parallel arrays indexed by spell number: cost,
  flags (low 5 bits a target class), duration, and the handler pointer.
* **Constants** — 11 lookup tables plus 212 strings are marked immutable, each
  verified as never written by scanning every absolute reference in the code.
  Two further tables are immutable but typed as struct arrays, which Ghidra
  cannot flag.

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
