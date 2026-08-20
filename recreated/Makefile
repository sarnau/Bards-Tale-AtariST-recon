# The Bard's Tale (Atari ST) -- reconstructed sources.
#
#   make            compile every C module and assemble every .s, for a 68000
#   make link       link the lot into bt.elf
#   make verify     check the assembly against the program, instruction by instruction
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
CFLAGS   = -m68000 -std=gnu89 -ffreestanding -fno-builtin -Iinclude \
           -Wno-int-conversion -Wno-incompatible-pointer-types \
           -Wno-discarded-qualifiers -Wno-pointer-to-int-cast -w
ASFLAGS  = -m68000

OBJDIR  := obj
CSRC    := $(wildcard src/*.c)
SSRC    := $(wildcard src/*.s)
OBJ     := $(patsubst src/%.c,$(OBJDIR)/%.o,$(CSRC)) \
           $(patsubst src/%.s,$(OBJDIR)/%.o,$(SSRC))

.PHONY: all link verify generate clean

all: $(OBJ)
	@echo "$(words $(CSRC)) C modules and $(words $(SSRC)) assembly modules built for 68000."

$(OBJDIR)/%.o: src/%.c | $(OBJDIR)
	$(CC) $(CFLAGS) -c -o $@ $<

$(OBJDIR)/%.o: src/%.s | $(OBJDIR)
	$(AS) $(ASFLAGS) -o $@ $<

$(OBJDIR):
	@mkdir -p $(OBJDIR)

# Every global and every library routine is defined at the address the original
# has it -- see tools/linkflags.py for why.  There are 600 of them, so they go
# in a file rather than on the command line.
link: $(OBJ) $(OBJDIR)/defsym
	@$(LD) -Ttext=0x10000 -e _start --oformat=elf32-m68k -o bt.elf \
	      $(OBJ) @$(OBJDIR)/defsym \
	      $(shell $(CC) -m68000 -print-libgcc-file-name)
	@$(CROSS)size bt.elf

$(OBJDIR)/defsym: tools/linkflags.py | $(OBJDIR)
	@python3 tools/linkflags.py > $@

verify:
	@python3 tools/verify_asm.py

generate:
	@python3 tools/gen_c.py

clean:
	@rm -rf $(OBJDIR) bt.elf tools/__pycache__
