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
