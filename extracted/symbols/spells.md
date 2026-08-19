# The Bard's Tale (Atari ST) — spell table

Decoded from `g_spell_code_table` (0x2DDCC, 349 bytes) and
`g_spell_names_by_class` (0x2E15E, `BT_SPELL_NAMES[4]`).

`g_spell_code_table` is a bytecode stream walked by `lookup_spell_by_code`:

| byte | meaning |
|---|---|
| `0xF0`–`0xF3` | set `g_magic_class` = byte & 3 |
| `0x01`–`0x07` | set `g_bSpell_level_req` = byte |
| 4 ASCII bytes | one spell code |
| `0x00` | end of table |

The index below is the running count of codes passed over, i.e. the value left
in `g_spell_index` on a match. It indexes `g_spell_handlers` (0x2C198),
`g_spell_cost` (0x2D490) and `g_spell_duration` (0x2DA6C).

The table is stored **Conjurer first**, which is why spell index 0 is MAFL even
though Sorcerer is magic class 0.


## Conjurer (magic class 1)

| # | lv | code | name |
|---:|---:|---|---|
| 0 | 1 | `MAFL` | MAGE FLAME |
| 1 | 1 | `ARFI` | ARC FIRE |
| 2 | 1 | `SOSH` | SORCERER SHIELD |
| 3 | 1 | `TRZP` | TRAP ZAP |
| 4 | 2 | `FRFO` | FREEZE FOES |
| 5 | 2 | `MACO` | MAGIC COMPASS |
| 6 | 2 | `BASK` | BATTLESKILL |
| 7 | 2 | `WOHL` | WORD OF HEALING |
| 8 | 3 | `MAST` | MAGESTAR |
| 9 | 3 | `LERE` | LESSER REV. |
| 10 | 3 | `LEVI` | LEVITATION |
| 11 | 3 | `WAST` | WARSTRIKE |
| 12 | 4 | `INWO` | INSTANT WOLF |
| 13 | 4 | `FLRE` | FLESH RESTORE |
| 14 | 4 | `POST` | POISON STRIKE |
| 15 | 5 | `GRRE` | GREATER REV. |
| 16 | 5 | `WROV` | WRATH OF VAL. |
| 17 | 5 | `SHSP` | SHOCK-SPHERE |
| 18 | 6 | `INOG` | INSTANT OGRE |
| 19 | 6 | `MALE` | MAJOR LEV. |
| 20 | 7 | `FLAN` | FLESH ANEW |
| 21 | 7 | `APAR` | APPORT ARCANE |

## Sorcerer (magic class 0)

| # | lv | code | name |
|---:|---:|---|---|
| 22 | 1 | `MIJA` | MIND JAB |
| 23 | 1 | `PHBL` | PHASE BLUR |
| 24 | 1 | `LOTR` | LOCATE TRAPS |
| 25 | 1 | `HYIM` | HYPNOTIC IMAGE |
| 26 | 2 | `DISB` | DISBELIEVE |
| 27 | 2 | `TADU` | TARGET-DUMMY |
| 28 | 2 | `MIFI` | MIND FIST |
| 29 | 2 | `FEAR` | WORD OF FEAR |
| 30 | 3 | `WIWO` | WIND WOLF |
| 31 | 3 | `VANI` | VANISHING SPELL |
| 32 | 3 | `SESI` | SECOND SIGHT |
| 33 | 3 | `CURS` | CURSE |
| 34 | 4 | `CAEY` | CAT EYES |
| 35 | 4 | `WIWA` | WIND WARRIOR |
| 36 | 4 | `INVI` | INVISIBILITY |
| 37 | 5 | `WIOG` | WIND OGRE |
| 38 | 5 | `DIIL` | DISRUPT ILL. |
| 39 | 5 | `MIBL` | MIND BLADE |
| 40 | 6 | `WIDR` | WIND DRAGON |
| 41 | 6 | `MIWP` | MIND WARP |
| 42 | 7 | `WIGI` | WINDGIANT |
| 43 | 7 | `SOSI` | SORCERER SIGHT |

## Magician (magic class 2)

| # | lv | code | name |
|---:|---:|---|---|
| 44 | 1 | `VOPL` | VORPAL PLATING |
| 45 | 1 | `AIAR` | AIR ARMOR |
| 46 | 1 | `STLI` | STEELIGHT SPELL |
| 47 | 1 | `SCSI` | SCRY SITE |
| 48 | 2 | `HOWA` | HOLY WATER |
| 49 | 2 | `WIST` | WITHER STRIKE |
| 50 | 2 | `MAGA` | MAGE GAUNTLETS |
| 51 | 2 | `AREN` | AREA ENCHANT |
| 52 | 3 | `MYSH` | MYSTIC SHIELD |
| 53 | 3 | `OGST` | OGRESTRENGTH |
| 54 | 3 | `MIMI` | MITHRIL MIGHT |
| 55 | 3 | `STFL` | STARFLARE |
| 56 | 4 | `SPTO` | SPECTRE TOUCH |
| 57 | 4 | `DRBR` | DRAGON BREATH |
| 58 | 4 | `STSI` | STONELIGHT |
| 59 | 5 | `ANMA` | ANTI-MAGIC |
| 60 | 5 | `ANSW` | ANIMATED SWORD |
| 61 | 5 | `STTO` | STONE TOUCH |
| 62 | 6 | `PHDO` | PHASE DOOR |
| 63 | 6 | `YMCA` | MYSTICAL ARMOR |
| 64 | 7 | `REST` | RESTORATION |
| 65 | 7 | `DEST` | DEATHSTRIKE |

## Wizard (magic class 3)

| # | lv | code | name |
|---:|---:|---|---|
| 66 | 1 | `SUDE` | SUMMON DEAD |
| 67 | 1 | `REDE` | REPEL DEAD |
| 68 | 2 | `LESU` | LESSER SUMMON |
| 69 | 2 | `DEBA` | DEMON BANE |
| 70 | 3 | `SUPH` | SUMMON PHANTOM |
| 71 | 3 | `DISP` | DISPOSSESS |
| 72 | 4 | `PRSU` | PRIME SUMMONING |
| 73 | 4 | `ANDE` | ANIMATE DEAD |
| 74 | 5 | `SPBI` | SPELL BIND |
| 75 | 5 | `DMST` | DEMON STRIKE |
| 76 | 6 | `SPSP` | SPELL SPIRIT |
| 77 | 6 | `BEDE` | BEYOND DEATH |
| 78 | 7 | `GRSU` | GREATER SUMMON |

**Totals:** Sorcerer 22, Conjurer 22, Magician 22, Wizard 13 = 79 spells.

The Wizard learns 2 spells per level plus a single level-7 spell, so its row in
`g_spell_names_by_class` uses only 13 of the 22 slots; the remaining nine are
null pointers. `g_abSpells_thru_level` (0x2E2EA) holds the cumulative counts
`{4,8,12,15,18,20,22}` for the first three classes and `{2,4,6,8,10,12,13}` for
the Wizard, indexed as `[(level-1) + (magic_class/3)*7]`.

## Handler dispatch

`g_spell_handlers` (0x2C198) is **82** slots, not 79. `dispatch_spell` (0x179E0)
remaps the index before using it:

```c
i = g_spell_index;
if (i > 78) i -= 11;   /* item pseudo-spells start at 79 */
if (i > 80) i = 81;    /* clamp */
(*g_spell_handlers[i])();
```

Items reach spell numbers the spellbook cannot: `use_item` assigns
`g_item_aux_by_id`, whose values run to 105. Values 79-89 alias back onto the
Wizard handlers in slots 68-78; 90 and 91 reach the dedicated slots 79 and 80;
92-105 all collapse onto slot 81 via the clamp. So `g_spell_index` is *not*
always a valid `BT_SPELL`.

Only 27 distinct functions back the 82 slots — each branches on `g_spell_index`.

| handler | n | spells |
|---|---:|---|
| `spell_summon_special` | 15 | `INWO`, `INOG`, `TADU`, `WIWO`, `WIWA`, `WIOG`, `WIDR`, `WIGI`, `ANSW`, `SUDE`, `LESU`, `SUPH`, `PRSU`, `SPSP`, `GRSU` + slot 81 (item-only) |
| `start_light` | 6 | `MAFL`, `LERE`, `GRRE`, `CAEY`, `STLI`, `STSI` + slot 79/slot 80 (item-only) |
| `spell_heal_restore` | 6 | `WOHL`, `FLRE`, `FLAN`, `REST`, `DISP`, `BEDE` |
| `spell_status_one_foe` | 6 | `POST`, `MIWP`, `WIST`, `STTO`, `DEST`, `ANDE` |
| `spell_damage_group` | 4 | `WAST`, `SHSP`, `STFL`, `DRBR` |
| `start_detection` | 4 | `LOTR`, `SESI`, `SOSI`, `AREN` |
| `spell_damage_undead_demon` | 4 | `HOWA`, `REDE`, `DEBA`, `DMST` |
| `spell_damage_one_foe` | 3 | `ARFI`, `MIJA`, `MIFI` |
| `spell_self_protection` | 3 | `SOSH`, `VANI`, `AIAR` |
| `spell_boost_character` | 3 | `BASK`, `WROV`, `OGST` |
| `spell_party_defence` | 3 | `PHBL`, `INVI`, `MIMI` |
| `spell_blind_group` | 2 | `MAST`, `HYIM` |
| `start_levitation` | 2 | `LEVI`, `MALE` |
| `spell_disbelieve` | 2 | `DISB`, `DIIL` |
| `spell_fear_curse` | 2 | `FEAR`, `CURS` |
| `spell_weapon_enchant` | 2 | `VOPL`, `MAGA` |
| `start_party_armor` | 2 | `MYSH`, `YMCA` |
| `spell_trap_zap` | 1 | `TRZP` |
| `spell_freeze_foes` | 1 | `FRFO` |
| `start_compass` | 1 | `MACO` |
| `spell_apport_arcane` | 1 | `APAR` |
| `spell_damage_all_foes` | 1 | `MIBL` |
| `spell_scry_site` | 1 | `SCSI` |
| `spell_spectre_touch` | 1 | `SPTO` |
| `start_antimagic` | 1 | `ANMA` |
| `spell_phase_door` | 1 | `PHDO` |
| `spell_spellbind` | 1 | `SPBI` |

## Item pseudo-spells

Items cast through the same dispatcher, but reach spell numbers 79-105 that no
character can learn. `use_item` resolves them in two steps:

```c
g_spell_index = g_power_spell_id[g_item_power_by_id[id] & 0x7f];
```

`g_power_spell_id` (0x2D450, 64 bytes) is indexed by the item's **power id**, not
its item id. Note also that item names are indexed by `id - 1` while every other
item table is indexed by `id`.

For summons, `g_spell_duration[n] & 0x3F` indexes `g_summon_monster_id` (0x2DD86);
a value below 6 picks a scripted character from `g_summon_npc_ptrs`, otherwise it
is a 1-based monster id into `g_monster_name_ptrs`.

| n | BT_SPELL | slot | handler | summons / effect | triggered by |
|---:|---|---:|---|---|---|
| 79 | `SPELL_ITEM_SUMMON_THOR` | 68 | `spell_summon_special` | Thor | Frost Horn (Instrument), Dragonshield (Shield) |
| 81 | `SPELL_ITEM_SUMMON_HALF_ORC` | 70 | `spell_summon_special` | Half orc | Flame Horn (Instrument) |
| 87 | `SPELL_ITEM_SUMMON_DEMON_LORD` | 76 | `spell_summon_special` | Demon lord | Fire Horn (Instrument) |
| 89 | `SPELL_ITEM_SUMMON_MONGO_WAND` | 78 | `spell_summon_special` | Mongo | Dragonwand (Wand) |
| 90 | `SPELL_ITEM_LIGHT_TORCH` | 79 | `start_light` | light, 6 turns | Torch (Misc. Item) |
| 91 | `SPELL_ITEM_LIGHT_LAMP` | 80 | `start_light` | light, 7 turns | Lamp (Misc. Item) |
| 92 | `SPELL_ITEM_SUMMON_GREEN_DRAGON` | 81 | `spell_summon_special` | Green dragon | Dragon Fgn (Figurine) |
| 93 | `SPELL_ITEM_SUMMON_WAR_GIANT` | 81 | `spell_summon_special` | War giant | Giant Fgn (Figurine) |
| 94 | `SPELL_ITEM_SUMMON_OGRE` | 81 | `spell_summon_special` | Ogre | Ogre Fgn (Figurine) |
| 95 | `SPELL_ITEM_SUMMON_MONGO_FGN` | 81 | `spell_summon_special` | Mongo | Mongo Fgn (Figurine) |
| 97 | `SPELL_ITEM_SUMMON_OLD_MAN` | 81 | `spell_summon_special` | Old man | Old Man Fgn (Figurine) |
| 99 | `SPELL_ITEM_SUMMON_THOR_FGN` | 81 | `spell_summon_special` | Thor | Thor Fgn (Figurine) |
| 100 | `SPELL_ITEM_SUMMON_MASTER_WIZARD` | 81 | `spell_summon_special` | Master wizard | Mage Fgn (Figurine) |
| 101 | `SPELL_ITEM_SUMMON_LICH` | 81 | `spell_summon_special` | Lich | Lich Fgn (Figurine) |
| 102 | `SPELL_ITEM_SUMMON_SAMURAI` | 81 | `spell_summon_special` | Samurai | Samurai Fgn (Figurine) |
| 103 | `SPELL_ITEM_SUMMON_TITAN` | 81 | `spell_summon_special` | Titan | Titan Fgn (Figurine) |
| 104 | `SPELL_ITEM_SUMMON_GOLEM` | 81 | `spell_summon_special` | Golem | Golem Fgn (Figurine) |

No item maps to 80, 82, 83, 84, 85, 86, 88, 96, 98, 105; those are named
`SPELL_ITEM_UNUSED_nn`.

Two cross-checks confirm the whole chain: the castable spells TARGET-DUMMY and
ANIMATED SWORD resolve through the same tables to `Dummy` and `Joe the Sword`,
and all eleven figurines summon exactly the creature their name promises.
