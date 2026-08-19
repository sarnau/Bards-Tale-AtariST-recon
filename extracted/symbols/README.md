# Symbol map

Exported from the Ghidra database by `../tools/AtariExportSymbols.java`.
Target: `../disk_a/BARD_unpacked.PRG`, TEXT base `0x10000`.

| File | Contents |
|---|---|
| `bardstale.h` | every recovered struct and enum, as C |
| `functions.txt` | address, name and signature for all 404 functions (all identified) |
| `globals.txt` | address, name, type, size and mutability for labelled data |

## Reading these

* `int` is 16 bits in the original toolchain; the header uses explicit widths.
* `bardstale.h` is written in Ghidra's C dialect, not strict C -- `byte`, `ushort`
  and bare enum type names. It is documentation of the layout, not a compilable
  header. Enumerator names are unique across all enums, so nothing is ambiguous.
* No name is left as `FUN_xxxxxxxx`, `DAT_` or `PTR_`.
* `const` in `globals.txt` means **no code path writes it**, established by
  scanning every absolute reference in the disassembly, not by assumption.
* Ghidra's naming linter adds Hungarian prefixes to struct fields
  (`wSt`, `nHp`, `pItems`), so field names differ slightly from the text.

## Confidence

Most entries are derived, not guessed. Examples of the evidence behind them:

* `BT_CHARACTER.hp` / `hp_max` — the temple charges `(hp_max - hp) * 10` gold and
  the full heal assigns `hp = hp_max`.
* `BT_STATUS` bits — read off the flag tests against the `DEAD/STON/POIS/NUTS/
  POSS/OLD/PARA` strings in `refresh_cast_list`.
* `spell_level[4]` order (Sorcerer, Conjurer, Magician, Wizard) — proven by
  `learn_next_spell_level`, which indexes it by class.
* The 27 spell handlers — grouped by the 79-entry `g_spell_handlers` table, so
  e.g. `start_light` is the target of all six light spells.

`BT_CHARACTER` has no unknown fields left. The last four to fall were
`wErraticChance` (the chance per round a character ignores their orders),
`wCriticalChance` (the Hunter's instant kill: `cast_spell` rolls `Random() & 0xFF`
against it and sets `MATK_DEATH`), and `wIsDoppleganger` / `wIsHostile`. Five
more are zeroed by `create_character` and never read again; they are named
`wUnused_*` rather than left as open questions.

## String tables

Every string set is a `char *[N]` pointer table plus N separate NUL-terminated
strings — not a flat array:

| Pointer table | Entries | Strings |
|---|---|---|
| `g_item_name_ptrs` `0x2CF76` | 128 | `0x2E30A` |
| `g_spell_name_ptrs` `0x2E1B6` | 57 | `0x2EDC3` |
| `g_item_type_name_ptrs` `0x2D176` | 10 | `0x2E855` |
| `g_race_name_ptrs` `0x2B88A` | 7 | `0x2BA91` |
| `g_class_name_ptrs` `0x2D19E` | 10 | `0x2E89E` |

57 spell-name strings serve 79 spells: entries are shared through the table.

## Per-spell metadata

Four parallel byte arrays indexed by spell number (0-78, in the order of the
four blocks in `g_spell_code_table`):

| Array | Meaning |
|---|---|
| `g_spell_cost` `0x2D490` | spell points, halved when a type-4 item is equipped |
| `g_spell_flags` `0x2D4E0` | low 5 bits = target class (`BT_SPELL_TARGET`); high 3 = handler-specific variant |
| `g_spell_param` `0x2DA6C` | handler-defined parameter: turns, or a summon index |
| `g_spell_handlers` `0x2C198` | `char *[79]` dispatch table -> 27 handlers |

`BT_SPELL_TARGET` is **inferred**, not proven: the values were derived by
grouping spells by their handler, so `TGT_ONE_FOE` (11) covers exactly the
single-target damage and status spells, `TGT_GROUP` (10) the group spells, and
so on. The high 3 bits mean different things per handler -- `start_detection`
reads bits 6-7 as a detection type (LOTR=0 traps, AREN=1 stairway call,
SESI/SOSI=2 full second sight).

`g_spell_code_table` starts at `0x2DDCC`, not `0x2DDCE`. Its grammar is four
class blocks, each `01 <tag>` then 4-char codes with `02`..`07` level markers,
the whole thing terminated by `00` (349 bytes). The tag bytes are `F1 F0 F2 F3`
-- low nibble 1, 0, 2, 3 -- independently confirming the `spell_level[]` index
order (Sorcerer 0, Conjurer 1, Magician 2, Wizard 3) that `learn_next_spell_level`
establishes.

## Item tables

Item ids are **1-based**. Id 0 means "no item", and everything is indexed by the id
itself -- including `g_item_name_ptrs`, whose entry 0 is a NULL pointer rather than a
name. An earlier note here claimed that table was indexed by `id - 1`; it is not, as
`format_item_name` shows with `g_item_name_ptrs[item & 0xff]`.

`BT_ITEM` names all 127 ids from those strings, so the constants scattered through
the puzzle code read as `party_has_item(ITEMID_ONYX_KEY)` rather than
`party_has_item(0x70)`. It is deliberately *not* applied to `BT_CHARACTER.pItems`,
which is a packed word -- bit 15 equipped, bits 12 and 13 further flags, low byte the
id -- nor to the by-id planes, which are indexed by an id rather than holding one.

| Array | Meaning |
|---|---|
| `g_item_type_by_id` `0x2D2D0` | `BT_ITEM_TYPE[128]` -- 0 Misc, 1 Weapon .. 9 Wand |
| `g_item_class_mask` `0x2D350` | per-item class-permission bitmask |
| `g_item_power_by_id` `0x2D3D0` | mostly zero; non-zero for magic items |
| `g_item_aux_by_id` `0x2D450` | unidentified |
| `g_item_price_packed` `0x3007A` | price, packed byte |
| `g_class_item_mask` `0x2D1C6` | per-class mask, ANDed with `g_item_class_mask` |

The type plane checks out against every basic item: id 1-2 Torch/Lamp are Misc,
3-9 the seven weapons, 10-11 the two shields, 12-16 the five armours, 17 Helm,
18-19 the gloves, 20-22 the three instruments, 23 Mithril Sword a Weapon.

Note `BT_ITEM_TYPE` is offset by one from the manual's list: the manual numbers
Weapon first, but the encoding reserves 0 for Misc, so `g_item_type_name_ptrs`
is indexed by `type - 1`.

## Traps

`g_trap_type` `0x2CD8A` is **one byte serving two unrelated trap systems**, which
is worth stating plainly because the enum on it can only name one of them.

**Floor traps** — `trap_triggered` picks `Random() & 7` and indexes three parallel
8-entry tables: `g_trap_name_ptrs` `0x31FA2`, `g_trap_damage_dice` `0x31F9A`
(multiplied by `g_dungeon_level`) and `g_trap_is_area` `0x31F92` (1 = hits the
whole party). The names run pit, spiked pit, timed Warstrike, poison gas cloud,
poison darts, stone block, crossbows, Basilisk snare. Enum: `BT_FLOOR_TRAP`.

**Chest traps** — `chest_encounter` indexes a different set: `g_apszTrap_names`
`0x2F558`, `g_trap_damage` `0x2F530`, `g_trap_effect` `0x2F528` (the effect as a
`BT_MONSTER_ATTACK`) and `g_level_trap` `0x2F538`. The names are POISON NEEDLE,
BLADES, DARTS, GAS CLOUD, SHOCKER, CRAZYCLOUD, MINDTRAP, and the same strings are
what the player must type to disarm one. Enum: `BT_CHEST_TRAP`.

The two lists share only the value 0, "no trap", which is all
`award_treasure_and_xp` tests for. `g_trap_type` is declared `BT_CHEST_TRAP`
because that is the larger share of the uses — **inside `trap_triggered` the enum
names the decompiler shows are from the wrong list**; the plate comment on the
variable says so.

## Picture buffers

`g_pic_mfdb` `0x37772` is `MFDB[11]` -- the GEM Memory Form Definition Block,
the same struct the VDI bindings use. `load_dungeon_pics` fills each entry with
the buffer address, pixel width, height, word width, `fd_stand = 1` and
`fd_nplanes = 4` (ST low resolution). The 20-byte stride is confirmed twice over
by the code indexing it as `[i*10]` on shorts and `[i*5]` on longs.

## Compressed resources

Graphics are Huffman-coded. `open_compressed_file(fhandle)` reads the first
block, skips an 8-byte header and rebuilds the code tree; `huffman_decompress
(dest, count)` then walks the tree bit by bit to emit `count` bytes.

```
struct HUFF_NODE  { void *left; void *right; short value; };   /* 10 bytes */
struct RES_READER { short fhandle; byte *buf_start, *buf_end;
                    byte buf[512]; byte bit_mask, pad;
                    byte *bit_pos; long read_size; };          /* 532 bytes */
```

### Tree encoding

`build_huffman_tree` reads the code tree recursively from the bit stream:

```
bit 0 -> internal: allocate left, recurse, SKIP ONE BIT,
                   allocate right, recurse
bit 1 -> leaf: the next 8 bits are the byte value
```

The bit between the two subtrees is genuinely read and discarded -- the `jsr`
at `0x1FFEA` never tests `D0` -- so the encoder emits a spare bit there. This is
in the disassembly, not a decompiler artefact.

`huffman_alloc_node` takes the next node from the pool, capped at 0x300 = 768
-- exactly the size of `g_huff_nodes`, which ends where `aes_pblock` begins. It
clears `pLeft` and `pRight` but not `nValue`; that is harmless, since a node's
value is only read after `build_huffman_tree` has written it as a leaf. On
exhaustion it prints "out of nodes for Huffman", waits for a key and returns
NULL, which the caller does not check.

`huffman_read_bit` refills `g_res.buf` with a 512-byte `Fread` when `bit_pos`
reaches `buf_end`, tests the current bit through `bit_mask`, then shifts the
mask right, resetting it to 0x80 and advancing `bit_pos` when it empties.

`huffman_read_byte` accumulates 8 bits MSB-first. `D7` is never initialised, but
eight left-shifts push the stale value out, so the result is well defined; it
saves and restores `D6`/`D7`.

`g_res` `0x33A36` is the reader; `g_huff_root` `0x2F714` the tree root;
`g_huff_nodes` `0x33C4A` a pool of `HUFF_NODE[768]` (`huffman_alloc_node` prints
"out of nodes for Huffman" past 0x300 entries). Two boundaries fall out exactly
right: `buf_end` is written as `&bit_mask`, i.e. the byte after the 512-byte
buffer, and the node pool ends precisely where `aes_pblock` begins.

`draw_bitmap` was a misnomer of mine -- it draws nothing, it is the
decompressor. Renamed `huffman_decompress`.

A full-screen picture is three decompressed chunks in sequence:

```c
void load_compressed_image(short fhandle) {
    fade_palette_to(black, 2);            /* fade out first        */
    open_compressed_file(fhandle);
    huffman_decompress(header,  2);       /* 2-byte header         */
    huffman_decompress(palette, 0x20);    /* 16 colours            */
    huffman_decompress(g_screen_base, 32000);  /* 320x200x4 planes */
    fade_palette_to(palette, 2);          /* fade in the real one  */
}
```

`fade_palette_to` was also misnamed by me as `set_palette`: it caches the live
colours in `g_palette_saved` `0x2C902`, then steps each RGB component toward
the target over 8 passes -- a fade, not a set. `load_and_show_picture(filename)`
wraps the whole thing with `open_file_with_disk_prompt` and `Fclose`.

## Picture MFDBs

Three arrays, all filled by `load_dungeon_pics` from separate source tables,
with element counts taken from its loop bounds rather than guessed:

| Array | Size |
|---|---|
| `g_pic_mfdb` `0x37772` | `MFDB[11]` |
| `g_pic_mfdb2` `0x3AA24` | `MFDB[6]` |
| `g_pic_mfdb3` `0x3C20E` | `MFDB[10]` |

The picture set is chosen by patching a digit into the `dpics2` filename at
`g_dpics_filename`, switched on `g_picture_set`.

## Interrupt trampolines

`chain_prev_handler_a` `0x20482` and `chain_prev_handler_b` `0x2048C` are each
`move.w #$2500,sr ; jmp $0.l`. The `jmp` operand is patched at install time with
the vector that was there before the game hooked `$120` (MFP Timer A) and `$70`
(VBL), so they chain to the previous handler. Ghidra classified them as thunks
to a non-existent external and dropped one during re-analysis;
`AtariFixThunks.java` restores both.

## BOOL16

`BOOL16` (`FALSE` 0, `TRUE` 1) is applied to the six functions verified to
return only 0 or 1: `huffman_read_bit`, `prompt_yes_no`, `add_item_to_inventory`,
`deduct_spell_points`, `has_enough_xp`, `timer_expired`. Note that some
similar-looking predicates are *not* booleans -- `prompt_cancel` returns a party
member index where 0 means cancelled -- so the enum was not applied blindly.

## A limitation of the const marking

`g_race_attr_min` (`BT_RACE_ATTR[7]`) and `ctrl_cnts` (`AES_CTRL_CNT[120]`) are
never written, but Ghidra does not support the mutability setting on arrays of
structures -- `setChoice` is a silent no-op and `hasValue` returns false. They
are left structured rather than flattened to `byte[]` just to carry the flag;
their immutability is recorded here instead.

### Mirrored enums

Two enums, one list of values, in two widths. The convention:

| | |
|---|---|
| `X2` | two bytes, the **master** -- for the word-sized function parameters |
| `X` | one byte, the **mirror** -- for the bytes that store the same value |

`BT_BPIC2` / `BT_BPIC` are picture ids: `load_bpics`, `load_bpics_wrapper` and
`show_class_picture` take the word, `g_portrait_by_type` and `g_city_bg_pic` store
the byte. `BT_TUNE2` / `BT_TUNE` are the bard tunes: `play_song_tune` and friends
take the word, `g_song_tune` and `g_song_tune_copy` are bytes -- and have to be,
since each sits at an even address with the next global two bytes on, so the value
lives in the high half of that word and a 2-byte type there would be wrong.

**Edit the master, never the mirror.** `AtariExportSymbols.java` regenerates every
mirror from its master at the start of each export, values and per-value comments
alike, so the two cannot drift; anything edited directly in `X` is overwritten on
the next export. It only touches pairs that already exist, so naming a new enum
`X2` does not silently conjure a twin -- create the 1-byte one by hand once and it
is maintained from then on. A master value that will not fit a byte is dropped from
the mirror with a warning rather than truncated.

In `bardstale.h` the mirror carries the enumerator list and the master is emitted
as a `typedef`, so no enumerator is ever defined twice.

## The program itself is never modified

Everything here is symbols, types and comments. No byte of the game is patched --
not to defeat the tamper flag, not to fix the `reset_combat_state` bug, not
anything.

`AtariVerifyBytes.java` proves it rather than asserting it. It compares Ghidra's
memory against `../disk_a/BARD_unpacked.PRG` byte for byte and reports every
difference:

    file: 154463 bytes
    bytes differing: 8363; of those 8363 are +1 at the second byte of an even
    longword, i.e. base 0x10000 applied by the loader
    NO OTHER DIFFERENCES -- no program byte has been altered

The count is the check. A GEMDOS `.PRG` stores its pointers unrelocated, and the
loader adds the load address to each one; at base `0x10000` that increments the
second byte of a longword and touches nothing else. The PRG's own fixup list has
**8363 entries**, and there are **8363 differing bytes** -- so every difference is
a relocation and none is an edit.

`unpack.py` still reproduces the file byte for byte from the disk images, which is
the same claim from the other end.
