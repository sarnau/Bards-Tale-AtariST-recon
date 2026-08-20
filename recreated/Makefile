# The Bard's Tale (Atari ST) -- reconstructed sources.
#
# There is no 68000 C compiler here, so `make` does what can honestly be done:
# it type-checks every C module with the host compiler and assembles every .s
# with m68k-elf-as.  `make verify` goes further and checks that the assembly
# really is the program's, instruction for instruction.
#
#   make            syntax-check the C and assemble the assembly
#   make verify     assemble each routine at its own address and compare it
#                   with BARD_unpacked.PRG
#   make generate   rebuild src/ and include/ from the Ghidra database
#   make clean

CC      ?= cc
AS68K   ?= m68k-elf-as

# The decompiler writes C that is correct about what the program does and casual
# about types: a GEMDOS call returns a long that goes straight into a pointer,
# and a pointer is compared against a short.  Those are the program's own
# conversions, so they are allowed through rather than papered over.
CFLAGS  = -std=gnu89 -ffreestanding -Iinclude -fsyntax-only \
          -Wno-int-conversion -Wno-incompatible-pointer-types \
          -Wno-int-to-pointer-cast -w

CSRC := $(wildcard src/*.c)
SSRC := $(wildcard src/*.s)

.PHONY: all verify generate clean

all:
	@for f in $(CSRC); do \
	    $(CC) $(CFLAGS) $$f || exit 1; \
	done
	@for f in $(SSRC); do \
	    $(AS68K) -m68000 -o /dev/null $$f || exit 1; \
	done
	@echo "$(words $(CSRC)) C modules type-check; $(words $(SSRC)) assembly modules assemble."

verify:
	@python3 tools/verify_asm.py

generate:
	@python3 tools/gen_c.py

clean:
	@rm -rf tools/__pycache__
