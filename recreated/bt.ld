/* The Bard's Tale (Atari ST) -- link into the three segments a GEMDOS PRG has.
 *
 * Text, data and bss, in that order and contiguous, which is what the loader
 * expects.  BASE is passed in: linking twice at two addresses is how
 * tools/mkprg.py finds the longwords that need relocating.
 */
OUTPUT_ARCH(m68k)
ENTRY(_start)
SECTIONS
{
  . = BASE;
  .text : {
    /* A GEMDOS PRG begins at the first byte of the text segment, whatever the
       ELF entry says, so the startup stub has to come first. */
    KEEP(*start.o(.text))
    *(.text) *(.text.*)
    *(.rodata) *(.rodata.*) *(.rodata1)
    . = ALIGN(2);
  }
  .data : {
    *(.data) *(.data.*) *(.data1)
    . = ALIGN(2);
  }
  .bss : {
    *(.bss) *(.bss.*) *(COMMON)
    . = ALIGN(2);
  }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.debug*) }
}
