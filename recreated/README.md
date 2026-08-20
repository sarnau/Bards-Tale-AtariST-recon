# Reconstructed sources

Every routine in `BARD.PRG`, back in source form: 362 functions of C across
fourteen modules, and the seventeen that were written in assembly as three `.s`
files. Nothing here was typed by hand — `tools/gen_c.py` produces all of it from
the Ghidra database, and re-running it reproduces exactly what is committed.

    make            type-check every C module, assemble every .s
    make verify     check the assembly against the program, instruction by instruction
    make generate   rebuild src/ and include/ from the database

## What is here

| | |
|---|---|
| `include/bt.h` | the recovered types, every global, every prototype |
| `src/*.c` | 362 functions, in the order the binary has them |
| `src/*.s` | the assembly: startup, the interrupt and blitter module, the digitised-sound loop |
| `tools/gen_c.py` | the generator |
| `tools/gas.py` | Ghidra's Motorola listing to GNU as syntax |
| `tools/verify_asm.py` | assembles the `.s` and compares it with the program |
| `tools/dump_decomp.py`, `tools/dump_asm.py` | fill the caches the generator reads |

## Modules

The module boundaries are address ranges, not a filing decision. A 1987 linker
lays translation units down in the order it is given them, so a contiguous run of
functions is very close to one original source file. The groupings below are the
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

## The standard library is not recreated

Everything from `crys_if` at 0x2AD30 to the end of the text is the toolchain's,
not the game's: the AES and VDI bindings, the GEMDOS, BIOS and XBIOS trap stubs,
the Line-A entries, the 32-bit multiply and divide helpers, `strcmp` and `exit`.
Forty-two functions, declared in `bt.h` and left alone.

`strlen`, `strcpy`, `memcpy`, `memcmp` and `iabs` are *not* in that block — they
sit in the middle of game code, so the game defined its own and they are
reconstructed with everything else.

## The assembly is assembly

Seventeen routines were written by hand. They take their arguments in registers,
several end in `rte`, and two switch to supervisor mode, so giving them C
prototypes with stack arguments would be a lie about how they are called. They
are emitted as GNU as source instead.

`make verify` assembles each one at its own address, with every symbol it
mentions defined where the database says, and compares the result with
`BARD_unpacked.PRG` — relocations applied, so the addresses line up. All
seventeen come back instruction for instruction.

Eleven instructions assemble to a different encoding of the same instruction.
The 68000 can write `or.b #63,%d0` two ways, as `OR <ea>,Dn` with an immediate
operand or as `ORI`, and GNU as always picks the second; likewise `ADDI` for
`ADD`, `CMPI` for `CMP`, and `MOVEQ` for a `MOVE.L` of a small constant. The
original assembler chose the other form. `make verify` lists all eleven, and
compares by decoding both byte streams and matching them up instruction by
instruction, so a shorter encoding shifting everything after it does not hide a
real difference.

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

It compiles as C, but it has never been compiled *for* a 68000 — there is no
m68k C compiler here, only the assembler, so `make` type-checks with the host
compiler. The reconstruction would need a real cross-compiler and a link against
the original library before anyone could claim it rebuilds the game.

The C is the decompiler's, tidied rather than rewritten. It is faithful about
what the program does and casual about types — a GEMDOS call returns a `long`
that goes straight into a pointer, a pointer gets compared against a `short` —
and those conversions are the program's own, so they are allowed through rather
than papered over -- there are 79 warnings across 21,000 lines, all of that
kind. Local names are still `sVar1` and `uVar3` where nobody has
been through and named them; the plate comments, the globals and the function
names are the work of the analysis and are worth more than the local names.

The original was built with a compiler in which `int` was 16 bits. This
reconstruction uses `short` and `long` where the code means 16 and 32 bits, so it
means the same thing on a host where `int` is 32.
