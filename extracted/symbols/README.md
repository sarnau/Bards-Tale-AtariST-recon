# Symbol map

Exported from the Ghidra database by `../tools/AtariExportSymbols.java`.
Target: `../disk_a/BARD_unpacked.PRG`, TEXT base `0x10000`.

| File | Contents |
|---|---|
| `bardstale.h` | every recovered struct and enum, as C |
| `functions.txt` | address, name and signature for all 402 functions |
| `globals.txt` | address, name, type, size and mutability for labelled data |

## Reading these

* `int` is 16 bits in the original toolchain; the header uses explicit widths.
* Names still shown as `FUN_xxxxxxxx` are unidentified — 21 of 402 remain.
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

Fields still named `unk_*` in `BT_CHARACTER` (10 of 50) are genuinely unknown;
they are typed by observed access width only.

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
| `g_spell_duration` `0x2DA6C` | base duration for residual effects |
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

## A limitation of the const marking

`g_race_attr_min` (`BT_RACE_ATTR[7]`) and `ctrl_cnts` (`AES_CTRL_CNT[120]`) are
never written, but Ghidra does not support the mutability setting on arrays of
structures -- `setChoice` is a silent no-op and `hasValue` returns false. They
are left structured rather than flattened to `byte[]` just to carry the flag;
their immutability is recorded here instead.
