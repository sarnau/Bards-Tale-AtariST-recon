# The Bard's Tale (Atari ST) -- reconstructed sources.
#
#   make            compile every C module and assemble every .s, for a 68000
#   make link       link it and wrap it in a GEMDOS PRG -> BARD.PRG
#   make run        build the PRG and start it in hatari
#   make verify     check the assembly against the program, instruction by instruction
#   make verify-c DIR=x  check the C the same way, against what the ST compiler made
#   make check-knr  compile knr/ with gcc, as a quick check that it is valid C
#   make generate   rebuild src/ and include/ from the Ghidra database
#   make clean
#
# Needs m68k-elf-gcc and m68k-elf-binutils (brew install m68k-elf-gcc).

CROSS   ?= m68k-elf-
CC       = $(CROSS)gcc
AS       = $(CROSS)as
LD       = $(CROSS)ld

# -m68000 for the machine the game shipped on.  Not -mshort: the original
# compiler had a 16-bit int, but the decompiler writes `int` for the 32-bit
# values it finds, and this source says `short` wherever the code means 16 bits.
#
# The decompiler is correct about what the program does and casual about types:
# a GEMDOS call returns a long that goes straight into a pointer, a pointer gets
# compared against a short.  Those conversions are the program's own, so they
# are allowed through rather than papered over.
CFLAGS   = -m68000 -mshort -std=gnu89 -ffreestanding -fno-builtin -Iinclude \
           -Wno-int-conversion -Wno-incompatible-pointer-types \
           -Wno-discarded-qualifiers -Wno-pointer-to-int-cast -w
ASFLAGS  = -m68000

OBJDIR  := obj
CSRC    := $(wildcard src/*.c)
SSRC    := $(wildcard src/*.s)
OBJ     := $(patsubst src/%.c,$(OBJDIR)/%.o,$(CSRC)) \
           $(patsubst src/%.s,$(OBJDIR)/%.o,$(SSRC))

.PHONY: all link run verify generate clean

all: $(OBJ)
	@echo "$(words $(CSRC)) C modules and $(words $(SSRC)) assembly modules built for 68000."

$(OBJDIR)/%.o: src/%.c | $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJDIR)/%.o: src/%.s | $(OBJDIR)
	$(AS) $(ASFLAGS) -o $@ $<

$(OBJDIR):
	@mkdir -p $(OBJDIR)

# Link into the three segments a GEMDOS PRG has, then wrap it in one.  The only
# --defsym left is for fixed places: the 68000 vector table, the ST's system
# variables, the MFP and the sound chip.  Everything else is built here.
BARD.PRG: $(OBJ) bt.ld $(OBJDIR)/defsym
	@$(LD) -T bt.ld --defsym BASE=0 --emit-relocs -o $(OBJDIR)/bt.elf \
	      $(OBJ) @$(OBJDIR)/defsym \
	      $(shell $(CC) -m68000 -mshort -print-libgcc-file-name)
	@python3 tools/mkprg.py $(OBJDIR)/bt.elf $@

link: BARD.PRG

$(OBJDIR)/defsym: tools/linkflags.py | $(OBJDIR)
	@python3 tools/linkflags.py > $@

# Run it.  Needs hatari; the drive is built from the extracted disks with the
# reconstruction standing in for the game's own BARD.PRG.
DRIVE = $(OBJDIR)/drive
# A real TOS, not EmuTOS: EmuTOS's Line-A cannot draw this game's text.
TOS  ?= $(HOME)/Desktop/TOS104US.ROM

$(DRIVE): BARD.PRG
	@mkdir -p $(DRIVE)
	@cp ../extracted/disk_a/[A-Z]* ../extracted/disk_b/[A-Z]* $(DRIVE)/ 2>/dev/null || true
	@rm -f $(DRIVE)/BARD_unpacked.PRG $(DRIVE)/DESKTOP.INF
	@cp $(DRIVE)/STRTLST $(DRIVE)/NMLST
	@cp $(DRIVE)/STRTATT $(DRIVE)/NMATT
	@cp $(DRIVE)/STRTITEM $(DRIVE)/ITEMS
	@cp BARD.PRG $(DRIVE)/BARD.PRG

# --drive-b off leaves one floppy drive, which is what makes the game read its
# data off the current drive instead of prefixing every name with B:.
run: $(DRIVE)
	hatari --tos $(TOS) --machine st --monitor rgb --tos-res low \
	       --harddrive $(DRIVE) --drive-b off --auto 'C:\BARD.PRG'

# make play KEYS="C 1 1 T E S T RETURN E"
KEYS ?= C 1 1 T E S T RETURN E
play: $(DRIVE)
	@DRIVE=$(DRIVE) TOS=$(TOS) python3 tools/play.py BARD.PRG shots $(KEYS)

# The C, against the program.  Needs the .s files Mark Williams C wrote for
# knr/ on an emulated ST -- tools/compiler/build.sh --dk sets that up, and
# there is no way to run that compiler here, so this takes the directory.
#
#   make generate KNR=1        write knr/ as well as src/
#   make verify-c DIR=...      compare what the ST compiler made of it
verify-c:
	@python3 tools/verify_c.py $(DIR)

# A gate before the slow one.  gcc will not tell us whether the code matches
# the program, but it will say in a second whether knr/ is still valid C --
# which is what catches a fold that took a declaration and left a use behind.
check-knr:
	@for f in knr/*.c; do \
		$(CC) $(CFLAGS) -Iknr -std=gnu89 -S -o /dev/null $$f || exit 1; \
	done
	@echo "knr/ compiles: $(words $(wildcard knr/*.c)) modules, no errors."

verify:
	@python3 tools/verify_asm.py
	@python3 tools/verify_region.py
	@python3 tools/verify_globals.py

# both, always: a RENAME in gen_c.py has to reach the data too, or the C and
# the assembly disagree about what a global is called
generate:
	@python3 tools/gen_c.py
	@python3 tools/gen_data.py
	$(if $(KNR),@python3 tools/gen_c.py --knr-only)
	@python3 tools/gen_mwc.py
	@python3 tools/gen_libarchive.py

# What the assembler on the ST made of mwc/*.s, against the program.  Takes
# the directory the .o files came back in.
#
#   make verify-mwc DIR=.../mw104
verify-mwc:
	@python3 tools/verify_mwc.py $(DIR)

clean:
	@rm -rf $(OBJDIR) BARD.PRG tools/__pycache__
