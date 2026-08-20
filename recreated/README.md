# Reconstructed sources

The whole program, back in source form, and it runs.

    make            compile every C module and assemble every .s, for a 68000
    make link       link it and wrap it in a GEMDOS PRG -> BARD.PRG
    make run        build the PRG and start it in hatari
    make play       drive it from a key script and photograph each step
    make verify     check the assembly against the program, instruction by instruction
    make generate   rebuild src/ and include/ from the Ghidra database

Needs `m68k-elf-gcc` and `m68k-elf-binutils`, and `hatari` to run it.

Nothing in `src/` or `include/` was typed by hand — `tools/gen_c.py` and
`tools/gen_data.py` produce all of it from the Ghidra database and the binary,
and re-running them reproduces exactly what is committed.

## Running it

Two things about the machine matter, and both took a while to find:

**TOS 1.04, not EmuTOS.** EmuTOS's Line-A is not complete enough for this game.
It boots and reaches the guild, but every string comes out as solid blocks and
the pictures as black rectangles, because the game draws all its text and fills
through Line-A rather than the VDI. With a real TOS 1.04 ROM everything renders.

**One floppy drive, not two.** The game sets `g_nMax_drive` from `_nflops`, and
with two drives it prefixes its data filenames with `B:` -- and then the
media-change poke it makes before every open (`Rwabs(0, NULL, 2, 0, dev)`)
invalidates the handle it already has open on that drive, so `load_bpics` opens
BPICS, `load_citytree` reopens the same handle number, and the next read fails
with EIHNDL. The original does this too; it is not a fault in the
reconstruction. With one drive the test is `g_nMax_drive != 0`, the prefix is
skipped, and everything comes off the current drive.

So: `--tos TOS104US.ROM --machine st --tos-res low --harddrive <dir> --drive-b off`,
with both disks' files in one directory. That is what `make run` does.

## It runs

`BARD.PRG` built from these sources boots on an ST, shows the cover, loads the
interface and reaches the Adventurer's Guild. Run side by side with the original
under the same emulator, the two are **pixel-identical**: screenshots taken at
900, 1500, 12000 and 20000 VBLs match byte for byte. The frames in between
differ only while loading, because this build is larger and takes a little
longer to get there.

    text 156144, data 39756, bss 35020, 7940 relocations, 4148 symbols

against the original's 111,606 / 34,346 / 35,018. GCC 16 is not the compiler
this was written for and generates rather more code; nobody should expect the
image to match.

## What is here

| | |
|---|---|
| `include/bt.h` | the recovered types, every global, every prototype |
| `src/*.c` | 362 functions, in the order the binary has them |
| `src/*.s` | the assembly, the toolchain's library, and the data |
| `bt.ld` | text, data and bss, in the order a GEMDOS PRG wants them |
| `tools/gen_c.py` | the generator for the code |
| `tools/gen_data.py` | the generator for the data |
| `tools/gapcode.py` | disassembles the code the database left between functions |
| `tools/extents.py` | where each function ends, and which gaps belong to it |
| `tools/gas.py` | Ghidra's Motorola listing to GNU as syntax |
| `tools/mkprg.py` | ELF to GEMDOS PRG, with the relocation and symbol tables |
| `tools/verify_asm.py` | assembles the `.s` and compares it with the program |
| `tools/play.py` | drives the game from a list of keys and photographs each step |
| `tools/mkdisk.py` | builds an Atari floppy image, if you want a real disk rather than the emulator's hard drive |

## Modules

The module boundaries are address ranges, not a filing decision. A 1987 linker
lays translation units down in the order it is given them, so a contiguous run of
functions is very close to one original source file. The groupings are the
binary's; only the names are mine.

| file | from | functions |
|---|---|---|
| `start.s` | 0x10000 | 1 |
| `character.c` | 0x10054 | 65 |
| `combat.c` | 0x131CA | 95 |
| `guild.c` | 0x1A488 | 13 |
| `gem.c` | 0x1B41A | 15 |
| `savefile.c` | 0x1BDC8 | 12 |
| `screen.c` | 0x1C8E4 | 33 |
| `picture.c` | 0x1E67E | 18 |
| `mainloop.c` | 0x1F438 | 4 |
| `huffman.c` | 0x1FD7A | 7 |
| `isr.s` | 0x2015A | 13 |
| `font.c` | 0x214BE | 3 |
| `city.c` | 0x21742 | 27 |
| `cityview.c` | 0x251B4 | 16 |
| `dungeon.c` | 0x25E3C | 33 |
| `sound.c` | 0x2A348 | 4 |
| `digi.s` | 0x2A958 | 3 |
| `library.s` | 0x2AD30 | 42 |

`library.s` is the toolchain's, not the game's: the AES and VDI bindings, the
GEMDOS, BIOS and XBIOS trap stubs, the Line-A entries, the 32-bit multiply and
divide helpers, `strcmp` and `exit`. It is here because the program cannot run
without it, not because it was reconstructed — those are its own instructions.

`strlen`, `strcpy`, `memcpy`, `memcmp` and `iabs` are *not* in that block. They
sit in the middle of game code, so the game defined its own and they are
reconstructed with everything else.

## The data

`data.s` and `bss.s` are the other half of the program: 34,346 bytes of
initialised data, 5,408 more lying between the functions, and 35,018 bytes of
uninitialised space. The bytes are the program's own and the layout inside each
blob is the original's, so anything that reaches a variable by an offset from
another one still arrives.

The hard part is the pointers. A GEMDOS PRG keeps every absolute address
relative to zero and carries a table of the places the loader fixes up, so the
binary already says exactly which longwords are addresses — and every one of them
has to come back as a reference to a symbol, because this build's code is a
different size and nothing lands where it used to. Of the 8,363 relocations,
6,072 point at a symbol exactly, 2,166 point inside one, and the last 241 are the
fourteen jump tables. Those are the only ones that cannot be written back: they
point at a `case` label in the middle of a function. Nothing reads them any more —
the switch statements were put back together from the tables, so the search they
fed is gone — so their pointer slots are emitted as zero and labelled as such.

## The assembly is assembly

Seventeen routines were written by hand. They take their arguments in registers,
several end in `rte`, and two switch to supervisor mode, so giving them C
prototypes with stack arguments would be a lie about how they are called. They
are emitted as GNU as source instead.

`make verify` assembles each routine at its own address, with every symbol it
mentions defined where the database says, and compares the result with
`BARD_unpacked.PRG` — relocations applied. **All 59 routines match instruction for
instruction.** Twelve instructions land on a different encoding of the same
instruction, because GNU as always picks `ORI` over `OR`, `ADDI` over `ADD`,
`CMPI` over `CMP` and `MOVEQ` over a short `MOVE.L`; the comparison decodes both
byte streams and lines them up by instruction, so a shorter encoding shifting
what follows cannot hide a real difference.

## Five things that had to be got right before it would run

Each of these was a crash, and each says something about the gap between a
decompilation that reads correctly and a program that works.

**A 16-bit `int`.** The original compiler had one, and the trap stubs take a word
for the call number. Built with a 32-bit `int`, `gemdos(Malloc, 186000)` pushes
four bytes where the stub reads two, and the first thing the program does is call
GEMDOS function 0 — Pterm0 — and exit. So `-mshort`, and the decompiler's 32-bit
`int` and `uint` become `long` and `unsigned long` throughout.

**The widths of the trap arguments.** With a 16-bit `int`, `gemdos(Fread, h,
0x58, buf)` pushes the literal as a word, and every argument after it lands in
the wrong place: the font loader asked for 5,767,173 bytes. The database knows the
shape of each call — it is in the comment above it — so each argument is cast to
what the OS declares.

**The code between the functions.** Four of the library's arithmetic routines end
in a jump to a shared core and continue in a tail past it, and `linea_init` runs
straight on into one. The database ends each function at the jump, so those tails
belong to no function and were being emitted as data; without them `_ulmul`
returned into whatever followed. Four more entry points — the Line-A ones — are a
single `0xA00x` opcode and an `rts` that the decompiler never disassembled at all,
so `linea_fill_rect` was an empty symbol and `clear_requester` called straight
into `_ldiv_p`.

**Two instructions that the program writes into.** `install_interrupts` aims
`vbl_isr`'s final `jmp` by storing the old vector into its address field, and
`install_critical_handler` does the same. The word being written is in the middle
of an instruction, so it needs a name of its own and the instruction has to be
emitted as words.

**Addresses that appear as numbers.** `(void *)0x2015a` is a pointer to
`critical_error_handler`, and `advance_level` builds pointers into `g_characters`
by arithmetic on its address. Left as numbers they point at nothing here. And
where the compiler's switch defeated the decompiler, each `jsr` is rendered as a
store of the return address into a made-up stack frame — not in the original,
writing outside the local it aims at, and never read back, so those go.

## What the switch statements used to be

The compiler did not build jump tables for `switch`. It emitted a linear search
over `{value, target}` pairs and an indirect jump, which means the decompiler can
only label a case with the address it goes to:

    switch(pSVar2->pTarget) {
    case (undefined *)0x2387e:

The table is still in the binary and still says which value picks which target,
so the generator reads it, throws the search away, and puts the values back:

    switch (city_row) {
    case 4:

The last entry of each table is the default. Seven functions get this treatment.

## What this is not

It is not the original source. The C is the decompiler's, tidied rather than
rewritten: faithful about what the program does and casual about types — a GEMDOS
call returns a `long` that goes straight into a pointer, a pointer gets compared
against a `short` — and those conversions are the program's own, so they are
allowed through rather than papered over. Locals are still `sVar1` and `uVar3`
where nobody has been through and named them; the plate comments, the globals and
the function names are the work of the analysis and are worth more than the local
names.

## Driving it from a script

`tools/play.py` plays the game from a list of keys and photographs each step,
without patching the program or touching the emulator's keyboard.

**Keys work.** Pressing A at the guild opens the character list, with the roster
read off the disk -- Brian the Fist, Samson, El Cid, Markus, Merlin, Omar and the
A Team party. That exercises the input path, the menu dispatch, the AES window
and the list drawing, all in reconstructed code.

Getting there needed four things that are worth writing down, because none of
them is obvious and each cost a run to find:

- `n` in hatari's debugger does not step synchronously. It arms an internal
  breakpoint and returns to emulation, so the rest of a command file runs
  *before* the step -- writing D0 too early, where the call then overwrites it.
- A `:once` breakpoint re-enters the debugger once consumed, with no command
  file left to read, and blocks on stdin. A standing supply of `c` on stdin
  fixes it.
- The two BIOS calls come back through the same instruction in the stub, so
  arming the next stop while sitting on it matches again immediately, on the
  call that has already finished.
- **Bconin blocks.** Telling Bconstat a key is waiting makes the program call
  Bconin, and TOS then waits for a key that is never coming -- the emulator sits
  inside TOS and nothing downstream is reached. So Bconin is not called at all:
  execution stops on the jsr and resumes at the instruction after it, with the
  key already in D0.

**Clicks work too.** The list windows take no keys -- prompt_cancel_only accepts
only the INPUT_MENU codes a click produces -- so poll_mouse_buttons is stopped at
its return, the pointer put on the row from the rectangles in g_hotspot_recs, and
the answer replaced with MOUSE_LEFT_DOWN. The rows are x 173..292, y 17..24 for
the first and eight pixels apart after that, and find_menu_hotspot biases y by
two.

## It plays

    make play KEYS="A click:6 E UP LEFT UP"

A picks Add member, the click takes the A Team off the roster, E enters the city.
What follows is the game: the six characters come off the character file with
their armour class, hit points and classes; Skara Brae draws; the arrows walk and
turn; and wandering monsters interrupt with their picture and the Fight-or-Run
prompt. The original, driven through the same harness, does the same things.

A caught-mid-frame screenshot of the city view looks like torn horizontal bands.
That is the capture landing between the tile blits, not a fault: the stop is on a
BIOS return, which can fall anywhere in the drawing.

What has not been done is playing it *properly* -- a dungeon cleared, a fight won,
a character levelled. The parts of the program those exercise have been read but
not put through their paces.
