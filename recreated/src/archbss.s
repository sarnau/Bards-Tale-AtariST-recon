| Storage the archives supply, which our transcripts of them do not carry.
|
| linea0.o (LIBC.A) brings a 16-byte bss symbol along with its instructions: the
| movem.l at 0002B2A6 in libarchive.s writes into it.  The Mark Williams link
| gets it from the archive with the code; this file is here so a link that
| assembles src/ instead has the same storage.  Both names are one object --
| the database called it linea_regs, the C calls it la_init.
	.globl	la_init
	.globl	linea_regs
	.bss
la_init:
linea_regs:
	.space	16
