# The Bard's Tale (Atari ST) — reverse engineering notes

Reverse-engineering notes and tooling for the Electronic Arts / Interplay
Atari ST release of *The Bard's Tale*, worked out from KryoFlux/SuperCard Pro
preservation dumps (`.stx` / `.scp` / `.ctr`).

It started as a copy-protection analysis and grew into a full symbol map: the
disk protection and the packer stub are below, then the compiler identification,
then every function and global in the unpacked game.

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
   interrupt mask, supervisor bit and condition codes must all be exact. What
   is mixed in is `$2300 | X<<4 | N<<3 | Z<<2`: the supervisor bit and IPL from
   the stub itself, N and Z left by the `move.w (a1)+,d0` that read the word,
   and X from the previous `roxr.w #1,d3`. TOS runs at IPL 3; booting an
   emulator at IPL 7 chain-corrupts every second word.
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

The mixer is fed the disk data *as the FDC returns it*, which is a trap of its
own. `diskA_track79_trackimage.bin` is a READ TRACK dump: a WD1772 does not
resynchronise on the `$A1` marks when reading a whole track, so the image holds
`$14` where the first `$A1` of every mark belongs and runs to zeros after
sector `$F7`'s marks. It is good for the layout and nothing else. Sector 9 in
particular has to be taken from sector `$F7`'s data — `$F7` starts 90 bytes
earlier and reads straight through it. Use the track image's sector 9 instead
and pass 1 yields `$5E6C`, which depacks to noise.

## A second protection layer, in the game itself

The disk check is not the whole story. The unpacked game carries its own
tamper detection, entirely in C, with no FDC involved — and unlike the stub it
never says a word.

Two checks feed one flag, `g_fTamper_detected` (`0x2CDF0`):

* **`ITEMS`** — a 128-byte roster stored obfuscated: each byte XOR-ed with a
  trailing key byte and with its own index, where the key is the XOR of all 128
  decoded bytes. `adventurers_guild_menu` verifies it on the first visit and
  re-encodes it on later ones.
* **Character records** — each is 100 bytes on disk: 96 of data and a 4-byte
  trailer. `read_char_record` XOR-decodes the 96 with a key mixed from the
  record index and all four trailer bytes, then sums them; the sum must equal
  the trailer read as a long.

Either mismatch sets the flag, and nothing ever clears it or reports it. What it
does instead:

* `wait_for_input` rolls two random encounters per pass. The first is masked
  with `0x7F >> g_fNight`, so encounters are twice as likely after dark — and
  the flag **bypasses the roll entirely**, firing an encounter every tick.
* `write_char_record` checks the flag before its `Fseek`/`Fwrite` and, when set,
  **returns without writing**. Saving appears to work and does nothing.

A cracked or hand-edited save therefore yields a game that still runs, still
looks right, cannot be walked more than a step without a fight, and silently
loses every character. That is a far nastier failure mode than the stub's, which
at least refuses to start.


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
helpers plus the two interrupt handlers `mfp_timerb_isr` (`0x20496`, vector `$120`)
and `vbl_isr` (`0x2052C`, vector `$70`) — and the Line-A calls.

That first handler was `mfp_timera_isr` here until `install_interrupts` was read
properly: it writes vector `$120` and toggles bit 0 of IERA/IMRA, which is MFP
channel 8 — **Timer B, not Timer A**. Timer B on the ST is display-clocked, one
interrupt per scanline, which is what the counter it increments actually
measures. Renamed `g_frame_tick`; it is a raster position, not a frame count.

## Symbol map

The reverse-engineering results are exported to [`extracted/symbols/`](extracted/symbols)
by `extracted/tools/AtariExportSymbols.java`:

| File | Contents |
|---|---|
| `functions.txt` | **404 functions, all named**, with signatures |
| `globals.txt` | **545 labelled globals** with type, size and mutability (77 proven immutable) |
| `bardstale.h` | **24 structs and 42 enums** as C |
| `README.md` | how the map was derived, and what in it is inference rather than proof |

Nothing is left as `FUN_xxxxxxxx`, no global is left as `DAT_`/`PTR_`, and
`BT_CHARACTER` has no unknown fields.

The method that did most of the work was **tiling**: derive a table's length from
where the next known symbol begins, then check the contents make sense at that
length. It is self-checking, and it repeatedly caught sizes that had been
guessed. The dungeon picture layout sums to exactly `0x57C0` with no slack;
`CITYPICS` totals 88,728 of the 90,000 bytes reserved; seven tune tables fill
precisely the gap between `g_snd_channels` and `g_snd_driver_on`. It also found
errors: `g_pic_impersonal` was declared `byte[8]` but runs to `g_damage_msg_ptrs`
and is indexed by values up to 50, so it is 52; `g_scene_buf` was `byte[64]` and
is `SCENE_ROW[88]`; `g_class_spell_cost` was `byte[12]` and overran
`g_spell_effect` at 10.

Highlights of what the symbols record:

* **`BT_CHARACTER`** — the 100-byte character record, fully mapped: status flags,
  race/class, the five attributes plus their pre-aging backups, AC, HP/SP and
  maxima, an 8-entry inventory (bit 15 = equipped, low byte = item id),
  experience, gold, level and un-drained level, the four per-class spell levels,
  the bard's remaining songs, and the four behaviour fields described below.
  Five fields are zeroed by `create_character` and never read again; they are
  named `wUnused_*` rather than left as open questions.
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
  flags (low 5 bits a target class), parameter, and the handler pointer.

## What the code turned out to say

Some of these are mechanics the manual never mentions; some are jokes; a couple
are bugs.

**The doppelganger is a byte-for-byte copy.** `doppleganger_joins_party` finds an
empty slot, picks a party member at random, and copies their whole 100-byte
record *and* their display row into it. Then a coin flip decides which of the two
— original or copy — is the impostor, and sets `wIsDoppleganger` and `wIsHostile`
on that one. Those two flags are the *only* difference between them.
`spell_disbelieve` is the only thing that reads the first, and all it does is
overwrite the impostor's display row with the text `DOPPLEGANGER`. Until it is
cast you genuinely cannot tell which one is real — and `party_can_act` refuses
while `wIsHostile` is set anywhere, which is what removes the **Run** option from
`combat_choose_actions`. You cannot flee until you have found it.

**Disarming a chest means typing back the name the game just showed you.**
`chest_encounter` prints the trap's name once it is identified, then `strcmp`s
the player's reply against that same string in `g_apszTrap_names`. The eight
bytes before `g_trap_damage` are `g_trap_effect`, what each trap does to its
victim as a `BT_MONSTER_ATTACK`: POISON NEEDLE and GAS CLOUD poison, CRAZYCLOUD
drives insane, MINDTRAP possesses; BLADES, DARTS and SHOCKER carry no effect and
only do damage.

**`g_trap_type` is one byte serving two unrelated trap systems.** `chest_encounter`
stores a `BT_CHEST_TRAP` in it and indexes `g_apszTrap_names`, `g_trap_damage`,
`g_trap_effect` and `g_level_trap`; `trap_triggered` stores a `BT_FLOOR_TRAP` —
pit, spiked pit, timed Warstrike, poison gas cloud, poison darts, stone block,
crossbows, Basilisk snare — and indexes `g_trap_name_ptrs`, `g_trap_damage_dice`
and `g_trap_is_area`. The two lists share only the value 0, meaning "no trap",
which is all `award_treasure_and_xp` ever tests. This cost me one wrong rename
before the second string table turned up.

**The Hunter's instant kill is one field and one comparison.** `cast_spell`
rolls `Random() & 0xFF` against `wCriticalChance` for a `CLASS_HUNTER` and sets
`g_monster_special = MATK_DEATH` on success.

**Damage messages come in three banks of seven,** and which one is used depends
on the creature's *portrait*: `g_pic_impersonal`, indexed by `BT_BPIC`, decides
between `" and fries it for "` and `" and fries him for "`. Party members reach
the zero entries through their race and are therefore always "him".

**The mouse and the keyboard are indistinguishable to the dispatch tables.** The
hotspot codes in `g_hotspot_recs` are deliberately equal to the ASCII digits, so
a click on a party slot and a keypress arrive as the same value and the same
`KEY_HANDLER` table serves both.

**`g_frame_tick` is a raster position, not a frame count** — see the Timer B
correction above.

**A checksum that is computed and never used.** `load_font` accumulates
`g_font_checksum` over the font it loads, in three separate places. Nothing
anywhere reads it. Either a check that was removed and left its arithmetic
behind, or one that was never wired up.

**Dead GEM scaffolding.** `gem_selftest` and `gem_shutdown` are complete,
correct, and unreachable — test harness left in the shipped binary.

**The day/night gradient agrees with the clock.** `apply_time_of_day_color`
tunes the sky ramp to exactly the 06:00–18:00 window that `g_fNight` switches on,
so the two were written against each other rather than independently.

**One real bug.** `reset_combat_state` clears `g_actor_effect[1]` only — the
write is unindexed. Entries 0 and 2–6 survive between fights, so a status effect
landed on one combat slot can persist into the next encounter.

**Walking the city is twelve sprite scales.** `redraw_city_view` takes a
`BT_WALK_STEP`: `WALK_SETTLED` for the resting frame and three quarter-steps for
the walk. It shifts every tile through the twelve scales at once, four per depth
row, which is how five rows of map render a moving view.


## Layout

    extracted/
      bards_tale_disk_a.st, bards_tale_disk_b.st   400 K sector images
      disk_a/, disk_b/                             files from both disks
        disk_a/BARD_unpacked.PRG                   depacked, relocatable, verified
      protection_track/                            track-79 sectors, raw track image,
                                                   annotated check routine
      symbols/                                     exported symbol map, see above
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

The Ghidra scripts in the same directory work on the database rather than the
disk, and are kept here so the symbol map can be regenerated rather than trusted:

| Script | Purpose |
|---|---|
| `AtariExportSymbols.java` | writes `extracted/symbols/`; also re-syncs every 1-byte mirror enum from its 2-byte master |
| `AtariSetConst.java`, `AtariGlobalConst.java` | mark tables immutable after proving nothing writes them |
| `AtariFixThunks.java`, `AtariFixMissingFuncs.java`, `AtariFixStringTables.java` | repair what Ghidra's analysis loses or mis-splits |
| `AtariRenameLocals.java`, `AtariRenameField.java`, `AtariCharFields.java` | bulk renaming the HTTP API cannot do |
| `AtariSysVars.java` | names the Atari ST system variables below `$800` |
| `AtariListAuto.java`, `AtariListLowRefs.java`, `AtariDumpPtr.java`, `AtariDumpBytes.java` | find what is still unnamed, and dump tables to identify them |
| `AtariWiden.java`, `AtariAddEnumValues.java`, `AtariSyncBpic.java`, `AtariApplyBpic.java` | type edits that must not leave `.conflict` duplicates behind |

Needs Python 3 and `capstone` (for the disassembly scripts only).

    python3 extracted/tools/unpack.py extracted /tmp/BARD_unpacked.PRG
    python3 extracted/tools/unprotect.py /tmp/BARD_unpacked.PRG

Both run from a clean clone — the protection sectors are read from
`extracted/protection_track/`, so no flux image is required — and both
reproduce `BARD_unpacked.PRG` byte for byte.

`unpack.py` runs the stub for real under the 68000 emulator in `m68k.py`.
`unprotect.py` emulates nothing: the self-decryption, the disk check, the key
mixer and the chained XOR are each written out in Python, so it doubles as the
commentary on the listing in
[`extracted/protection_track/check_routine.txt`](extracted/protection_track/check_routine.txt).
They share no code and agree byte for byte, so the key is genuinely derived
from the disk rather than remembered from a debugger session.
