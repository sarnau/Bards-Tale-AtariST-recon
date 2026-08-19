/* The Bard's Tale (Atari ST) -- recovered type definitions.
 * Generated from the Ghidra database by AtariExportSymbols.java.
 * 68000, big-endian; `int` is 16 bits in the original toolchain. */
#ifndef BARDSTALE_H
#define BARDSTALE_H

/* 24 bytes */
struct AESPB {
    /* +0x00 */ short *            pControl;       
    /* +0x04 */ short *            pGlobal;        
    /* +0x08 */ short *            pInt_in;        
    /* +0x0c */ short *            pInt_out;       
    /* +0x10 */ void *             pAddr_in;       
    /* +0x14 */ void *             pAddr_out;      
};

/* 3 bytes */
struct AES_CTRL_CNT {
    /* +0x00 */ byte               bN_intin;       
    /* +0x01 */ byte               bN_intout;      
    /* +0x02 */ byte               bN_addrin;      
};

/* 2 bytes */
enum AES_OPCODE {
    APPL_INIT              = 10,
    APPL_READ              = 11,
    APPL_WRITE             = 12,
    APPL_FIND              = 13,
    APPL_EXIT              = 19,
    EVNT_KEYBD             = 20,
    EVNT_BUTTON            = 21,
    EVNT_MOUSE             = 22,
    EVNT_MESAG             = 23,
    EVNT_TIMER             = 24,
    EVNT_MULTI             = 25,
    EVNT_DCLICK            = 26,
    MENU_BAR               = 30,
    MENU_ICHECK            = 31,
    MENU_IENABLE           = 32,
    MENU_TNORMAL           = 33,
    MENU_TEXT              = 34,
    MENU_REGISTER          = 35,
    OBJC_ADD               = 40,
    OBJC_DRAW              = 42,
    OBJC_FIND              = 43,
    FORM_DO                = 50,
    FORM_DIAL              = 51,
    FORM_ALERT             = 52,
    FORM_ERROR             = 53,
    FORM_CENTER            = 54,
    GRAF_RUBBERBOX         = 70,
    GRAF_DRAGBOX           = 71,
    GRAF_MOVEBOX           = 72,
    GRAF_GROWBOX           = 73,
    GRAF_SHRINKBOX         = 74,
    GRAF_WATCHBOX          = 75,
    GRAF_SLIDEBOX          = 76,
    GRAF_HANDLE            = 77,
    GRAF_MOUSE             = 78,
    GRAF_MKSTATE           = 79,
    WIND_CREATE            = 100,
    WIND_OPEN              = 101,
    WIND_CLOSE             = 102,
    WIND_DELETE            = 103,
    WIND_GET               = 104,
    WIND_SET               = 105,
    WIND_FIND              = 106,
    WIND_UPDATE            = 107,
    WIND_CALC              = 108,
    RSRC_LOAD              = 110,
    RSRC_FREE              = 111,
    RSRC_GADDR             = 112,
};

/* 2 bytes */
enum BIOS_ERR {
    EREADF                 = -11,
    EWRITF                 = -10,
    EPAPER                 = -9,
    ESECNF                 = -8,
    EMEDIA                 = -7,
    E_SEEK                 = -6,
    EBADRQ                 = -5,
    E_CRC                  = -4,
    EUNCMD                 = -3,
    EDRVNR                 = -2,
    ERROR                  = -1,
    E_OK                   = 0,
};

/* 2 bytes */
enum BIOS_FN {
    Getmpb                 = 0,
    Bconstat               = 1,
    Bconin                 = 2,
    Bconout                = 3,
    Rwabs                  = 4,
    Setexc                 = 5,
    Tickcal                = 6,
    Getbpb                 = 7,
    Bcostat                = 8,
    Mediach                = 9,
    Drvmap                 = 10,
    Kbshift                = 11,
};

/* 2 bytes */
enum BOOL16 {
    FALSE                  = 0,
    TRUE                   = 1,
};

/* 2 bytes */
enum BT_ATTRIB {
    ATTR_ST                = 0,
    ATTR_IQ                = 1,
    ATTR_DX                = 2,
    ATTR_CN                = 3,
    ATTR_LK                = 4,
};

/* 2 bytes */
enum BT_BARD_SONG {
    SONG_FALKENTYNES_FURY  = 1,
    SONG_SEEKERS_BALLAD    = 2,
    SONG_WAYLANDS_WATCH    = 3,
    SONG_BADHR_KILNFEST    = 4,
    SONG_TRAVELLERS_TUNE   = 5,
    SONG_LUCKLARAN         = 6,
};

/* 1 bytes */
enum BT_BPIC {
    BPIC_WARRIOR           = 0,    /* class portrait; same numbering as BT_CLASS */
    BPIC_PALADIN           = 1,    /* class portrait; same numbering as BT_CLASS */
    BPIC_ROGUE             = 2,    /* class portrait; same numbering as BT_CLASS */
    BPIC_BARD              = 3,    /* class portrait; same numbering as BT_CLASS */
    BPIC_HUNTER            = 4,    /* class portrait; same numbering as BT_CLASS */
    BPIC_MONK              = 5,    /* class portrait; same numbering as BT_CLASS */
    BPIC_CONJURER          = 6,    /* class portrait; same numbering as BT_CLASS */
    BPIC_MAGICIAN          = 7,    /* class portrait; same numbering as BT_CLASS */
    BPIC_SORCERER          = 8,    /* class portrait; same numbering as BT_CLASS */
    BPIC_WIZARD            = 9,    /* class portrait; same numbering as BT_CLASS */
    BPIC_TREASURE          = 10,
    BPIC_PARTY_DEAD        = 11,
    BPIC_MAGIC_MOUTH       = 12,
    BPIC_GUARD_CAPTAIN     = 23,
    BPIC_OLD_MAN__KEYMASTER = 25,
    BPIC_SPIDERGOD         = 26,
    BPIC_BASHA_KAVILOR     = 29,
    BPIC_GOLEM             = 34,
    BPIC_IRON_GATE         = 36,
    BPIC_GUARDED_GATE      = 37,
    BPIC_BUILDING          = 38,
    BPIC_WITCH_KING        = 40,
    BPIC_MANGAR            = 44,
    BPIC_OLD_STATUE        = 46,
    BPIC_GUILD             = 47,
    BPIC_ROBED_MEN         = 49,
    BPIC_TITLE             = 51,
    BPIC_KYLERAN           = 53,
    BPIC_CHEST             = 54,
    BPIC_GARTHS            = 55,
    BPIC_REVIEW_BOARD      = 56,
    BPIC_TOWER             = 57,
    BPIC_TEMPLE            = 58,
    BPIC_ROSCOES           = 59,
    BPIC_CASTLE            = 60,
    BPIC_BUILDING_ALT      = 61,
    BPIC_TAVERN            = 62,
};

/* 2 bytes.  Same enumerators as BT_BPIC; the two are kept in sync, see README. */
typedef unsigned short BT_BPIC2;

/* 1 bytes */
enum BT_BUILDING {
    BUILDING_EXIT_CITY     = 1,
    BUILDING_TAVERN        = 2,
    BUILDING_GARTHS        = 3,
    BUILDING_TEMPLE        = 4,
    BUILDING_REVIEW_BOARD  = 5,
    BUILDING_UNUSED_6      = 6,
    BUILDING_UNUSED_7      = 7,
    BUILDING_UNUSED_8      = 8,
    BUILDING_UNUSED_9      = 9,
    BUILDING_UNUSED_10     = 10,
    BUILDING_UNUSED_11     = 11,
    BUILDING_GUARDIAN_STATUE = 12,
    BUILDING_IRON_GATE     = 13,
    BUILDING_MAD_GOD       = 14,
    BUILDING_SEWER_ENTRANCE = 15,
    BUILDING_TITLE         = 16,
    BUILDING_ROSCOES       = 17,
    BUILDING_KYLEARANS_TOWER = 18,
    BUILDING_HARKYNS_CASTLE = 19,
    BUILDING_MANGARS_TOWER = 20,
    BUILDING_CITY_GATE     = 21,
};

/* 100 bytes */
struct BT_CHARACTER {
    /* +0x00 */ BT_STATUS          status;         
    /* +0x02 */ BT_RACE            race;           
    /* +0x04 */ BT_CLASS           cls;            
    /* +0x06 */ ushort             wSt;            
    /* +0x08 */ ushort             wIq;            
    /* +0x0a */ ushort             wDx;            
    /* +0x0c */ ushort             wCn;            
    /* +0x0e */ ushort             wLk;            
    /* +0x10 */ ushort             wSt_base;       
    /* +0x12 */ ushort             wIq_base;       
    /* +0x14 */ ushort             wDx_base;       
    /* +0x16 */ ushort             wCn_base;       
    /* +0x18 */ ushort             wLk_base;       
    /* +0x1a */ short              nAc;            
    /* +0x1c */ short              nHp_max;        
    /* +0x1e */ short              nHp;            
    /* +0x20 */ ushort             wSp;            
    /* +0x22 */ ushort             wSp_max;        
    /* +0x24 */ ushort[8]          pItems;         
    /* +0x34 */ uint               dwExperience;   
    /* +0x38 */ uint               dwGold;         
    /* +0x3c */ ushort             wLevel;         
    /* +0x3e */ ushort             wLevel_base;    
    /* +0x40 */ ushort[4]          pSpell_level;   
    /* +0x48 */ ushort             wUnused_48;       /* zeroed by create_character and never read */
    /* +0x4a */ ushort             wUnused_4a;       /* zeroed by create_character and never read */
    /* +0x4c */ ushort             wErraticChance;   /* chance per round that the character ignores their orders: combat_choose_actions compares it against Random() and skips the action menu when the roll is under it */
    /* +0x4e */ ushort             wCriticalChance;  /* the Hunter's instant-kill chance. cast_spell rolls Random() & 0xFF against it for a CLASS_HUNTER and sets g_monster_special to MATK_DEATH on success */
    /* +0x50 */ ushort             wSongs_left;    
    /* +0x52 */ ushort             wUnused_52;       /* zeroed by create_character and never read */
    /* +0x54 */ ushort             wIsDoppleganger;  /* this character is the doppelganger. DISBELIEVE at full strength overwrites their display row with "DOPPLEGANGER", which is the only way to tell the copy from the original */
    /* +0x56 */ ushort             wIsHostile;       /* the character is not under the player's control -- a doppelganger, or possessed by a monster through MATK_POSSESS. party_can_act refuses while one is present, which is what removes the Run option; temple_healing and death clear it */
    /* +0x58 */ ushort             wPossessed_flag;
    /* +0x5a */ ushort             wUnused_5a;       /* zeroed by create_character and never read */
    /* +0x5c */ ushort             wBattles;         /* battles survived; award_treasure_and_xp increments it, roll_combat_initiative uses it >> 9 as an initiative bonus */
    /* +0x5e */ ushort             wUnused_5e;       /* zeroed by create_character and never read */
    /* +0x60 */ uint               dwEffect_timer; 
};

/* 1 bytes */
enum BT_CHEST_TRAP {
    CHEST_TRAP_NONE        = 0,
    CHEST_POISON_NEEDLE    = 1,
    CHEST_BLADES           = 2,
    CHEST_DARTS            = 3,
    CHEST_GAS_CLOUD        = 4,
    CHEST_SHOCKER          = 5,
    CHEST_CRAZYCLOUD       = 6,
    CHEST_MINDTRAP         = 7,
};

/* 2 bytes */
enum BT_CLASS {
    CLASS_WARRIOR          = 0,
    CLASS_PALADIN          = 1,
    CLASS_ROGUE            = 2,
    CLASS_BARD             = 3,
    CLASS_HUNTER           = 4,
    CLASS_MONK             = 5,
    CLASS_CONJURER         = 6,
    CLASS_MAGICIAN         = 7,
    CLASS_SORCERER         = 8,
    CLASS_WIZARD           = 9,
};

/* 1 bytes */
enum BT_COMBAT_ACTION {
    ACT_NONE               = 0,
    ACT_ATTACK_FOES        = 1,
    ACT_DEFEND             = 2,
    ACT_CAST               = 3,
    ACT_USE_ITEM           = 4,
    ACT_HIDE               = 5,
    ACT_BARD_SONG          = 6,
    ACT_PARTY_ATTACK       = 7,
};

/* 1 bytes */
enum BT_CURSOR {
    CURSOR_BUSY            = 0,
    CURSOR_FORWARD         = 1,
    CURSOR_TURN_BACK       = 2,
    CURSOR_TURN_LEFT       = 3,
    CURSOR_TURN_RIGHT      = 4,
    CURSOR_HAND            = 5,
    CURSOR_ARROW           = 6,
};

/* 1 bytes */
enum BT_DAMAGE_MSG {
    DMG_FIRE               = 0,
    DMG_COLD               = 1,
    DMG_SHOCK              = 2,
    DMG_DRAIN              = 3,
    DMG_BURN               = 4,
    DMG_CHOKE              = 5,
    DMG_STEAM              = 6,
};

/* 17 bytes */
struct BT_DIRENT {
    /* +0x00 */ char[15]           pName;          
    /* +0x0f */ byte               bSlot;          
    /* +0x10 */ BT_DIRENT_TYPE     type;           
};

/* 1 bytes */
enum BT_DIRENT_TYPE {
    DIRENT_FREE            = 0,
    DIRENT_CHARACTER       = 1,
    DIRENT_PARTY           = 2,
};

/* 2 bytes */
enum BT_FACING {
    FACE_NORTH             = 0,
    FACE_EAST              = 1,
    FACE_SOUTH             = 2,
    FACE_WEST              = 3,
};

/* 1 bytes */
enum BT_FLOOR_TRAP {
    TRAP_PIT               = 0,
    TRAP_SPIKED_PIT        = 1,
    TRAP_WARSTRIKE         = 2,
    TRAP_GAS_CLOUD         = 3,
    TRAP_POISON_DARTS      = 4,
    TRAP_STONE_BLOCK       = 5,
    TRAP_CROSSBOWS         = 6,
    TRAP_BASILISK_SNARE    = 7,
};

/* 2 bytes */
enum BT_INPUT {
    INPUT_NONE             = 0,
    INPUT_RETURN           = 13,
    INPUT_PARTY_1          = 49,
    INPUT_PARTY_2          = 50,
    INPUT_PARTY_3          = 51,
    INPUT_PARTY_4          = 52,
    INPUT_PARTY_5          = 53,
    INPUT_PARTY_6          = 54,
    INPUT_N                = 78,
    INPUT_P                = 80,
    INPUT_S                = 83,   /* the letter S. It means Sell at Garth's, Save at the guild, Sorcerer in choose_spell_class and something different again in mad_god_temple, review_board and spidergod_statue_special -- so it is named for the key, not for any one of those. */
    INPUT_T                = 84,
    INPUT_Y                = 89,
    INPUT_PARTY_WIPED      = 255,
    INPUT_ENCOUNTER        = 268,
    INPUT_ENCOUNTER_ALT    = 269,
    INPUT_MENU_1           = 270,
    INPUT_MENU_2           = 271,
    INPUT_MENU_3           = 272,
    INPUT_MENU_4           = 273,
    INPUT_MENU_5           = 274,
    INPUT_MENU_6           = 275,
    INPUT_MENU_7           = 276,
    INPUT_MENU_8           = 277,
    INPUT_MENU_9           = 278,
    INPUT_MENU_10          = 279,
    INPUT_MENU_11          = 280,
    INPUT_MENU_12          = 281,
    INPUT_WIND_MSG         = 282,
    INPUT_MOUSE_MOVED      = 284,
    INPUT_KEY_F1           = 4155,
    INPUT_KEY_F2           = 4156,
    INPUT_KEY_F3           = 4157,
    INPUT_KEY_F4           = 4158,
    INPUT_KEY_F5           = 4159,
    INPUT_KEY_F6           = 4160,
    INPUT_KEY_UP           = 4168,
    INPUT_KEY_LEFT         = 4171,
    INPUT_KEY_RIGHT        = 4173,
    INPUT_KEY_DOWN         = 4176,
};

/* 2 bytes */
enum BT_ITEM {
    ITEMID_NONE            = 0,    /* an empty inventory slot */
    ITEMID_TORCH           = 1,    /* Torch */
    ITEMID_LAMP            = 2,    /* Lamp */
    ITEMID_BROADSWORD      = 3,    /* Broadsword */
    ITEMID_SHORT_SWORD     = 4,    /* Short Sword */
    ITEMID_DAGGER          = 5,    /* Dagger */
    ITEMID_WAR_AXE         = 6,    /* War Axe */
    ITEMID_HALBARD         = 7,    /* Halbard */
    ITEMID_MACE            = 8,    /* Mace */
    ITEMID_STAFF           = 9,    /* Staff */
    ITEMID_BUCKLER         = 10,   /* Buckler */
    ITEMID_TOWER_SHIELD    = 11,   /* Tower Shield */
    ITEMID_LEATHER_ARMOR   = 12,   /* Leather Armor */
    ITEMID_CHAIN_MAIL      = 13,   /* Chain Mail */
    ITEMID_SCALE_ARMOR     = 14,   /* Scale Armor */
    ITEMID_PLATE_ARMOR     = 15,   /* Plate Armor */
    ITEMID_ROBES           = 16,   /* Robes */
    ITEMID_HELM            = 17,   /* Helm */
    ITEMID_LEATHER_GLVS    = 18,   /* Leather Glvs. */
    ITEMID_GAUNTLETS       = 19,   /* Gauntlets */
    ITEMID_MANDOLIN        = 20,   /* Mandolin */
    ITEMID_HARP            = 21,   /* Harp */
    ITEMID_FLUTE           = 22,   /* Flute */
    ITEMID_MTHR_SWORD      = 23,   /* Mthr Sword */
    ITEMID_MTHR_SHIELD     = 24,   /* Mthr Shield */
    ITEMID_MTHR_CHAIN      = 25,   /* Mthr Chain */
    ITEMID_MTHR_SCALE      = 26,   /* Mthr Scale */
    ITEMID_SAMURAI_FGN     = 27,   /* Samurai Fgn */
    ITEMID_BRACERS_6       = 28,   /* Bracers [6] */
    ITEMID_BARDSWORD       = 29,   /* Bardsword */
    ITEMID_FIRE_HORN       = 30,   /* Fire Horn */
    ITEMID_LIGHTWAND       = 31,   /* Lightwand */
    ITEMID_MTHR_DAGGER     = 32,   /* Mthr Dagger */
    ITEMID_MTHR_HELM       = 33,   /* Mthr Helm */
    ITEMID_MTHR_GLOVES     = 34,   /* Mthr Gloves */
    ITEMID_MTHR_AXE        = 35,   /* Mthr Axe */
    ITEMID_MTHR_MACE       = 36,   /* Mthr Mace */
    ITEMID_MTHR_PLATE      = 37,   /* Mthr Plate */
    ITEMID_OGRE_FGN        = 38,   /* Ogre Fgn */
    ITEMID_LAK_S_LYRE      = 39,   /* Lak's Lyre */
    ITEMID_SHIELD_RING     = 40,   /* Shield Ring */
    ITEMID_DORK_RING       = 41,   /* Dork Ring */
    ITEMID_FIN_S_FLUTE     = 42,   /* Fin's Flute */
    ITEMID_KAEL_S_AXE      = 43,   /* Kael's Axe */
    ITEMID_BLOOD_AXE       = 44,   /* Blood Axe */
    ITEMID_DAYBLADE        = 45,   /* Dayblade */
    ITEMID_SHIELD_STAFF    = 46,   /* Shield Staff */
    ITEMID_ELF_CLOAK       = 47,   /* Elf Cloak */
    ITEMID_HAWKBLADE       = 48,   /* Hawkblade */
    ITEMID_ADMT_SWORD      = 49,   /* Admt Sword */
    ITEMID_ADMT_SHIELD     = 50,   /* Admt Shield */
    ITEMID_ADMT_DAGGER     = 51,   /* Admt Dagger */
    ITEMID_ADMT_HELM       = 52,   /* Admt Helm */
    ITEMID_ADMT_GLOVES     = 53,   /* Admt Gloves */
    ITEMID_ADMT_MACE       = 54,   /* Admt Mace */
    ITEMID_BROOM           = 55,   /* Broom */
    ITEMID_PUREBLADE       = 56,   /* Pureblade */
    ITEMID_EXORWAND        = 57,   /* Exorwand */
    ITEMID_ALI_S_CARPET    = 58,   /* Ali's Carpet */
    ITEMID_MAGIC_MOUTH     = 59,   /* Magic Mouth */
    ITEMID_LUCKSHIELD      = 60,   /* Luckshield */
    ITEMID_GIANT_FGN       = 61,   /* Giant Fgn */
    ITEMID_ADMT_CHAIN      = 62,   /* Admt Chain */
    ITEMID_ADMT_SCALE      = 63,   /* Admt Scale */
    ITEMID_ADMT_PLATE      = 64,   /* Admt Plate */
    ITEMID_BRACERS_4       = 65,   /* Bracers [4] */
    ITEMID_ARCSHIELD       = 66,   /* Arcshield */
    ITEMID_PURE_SHIELD     = 67,   /* Pure Shield */
    ITEMID_MAGE_STAFF      = 68,   /* Mage Staff */
    ITEMID_WAR_STAFF       = 69,   /* War Staff */
    ITEMID_THIEF_DAGGER    = 70,   /* Thief Dagger */
    ITEMID_SOUL_MACE       = 71,   /* Soul Mace */
    ITEMID_WITHER_STAFF    = 72,   /* Wither Staff */
    ITEMID_SORCERSTAFF     = 73,   /* Sorcerstaff */
    ITEMID_SWORD_OF_PAK    = 74,   /* Sword of Pak */
    ITEMID_HEAL_HARP       = 75,   /* Heal Harp */
    ITEMID_GALT_S_FLUTE    = 76,   /* Galt's Flute */
    ITEMID_FROST_HORN      = 77,   /* Frost Horn */
    ITEMID_DMND_SWORD      = 78,   /* Dmnd Sword */
    ITEMID_DMND_SHIELD     = 79,   /* Dmnd Shield */
    ITEMID_DMND_DAGGER     = 80,   /* Dmnd Dagger */
    ITEMID_DMND_HELM       = 81,   /* Dmnd Helm */
    ITEMID_GOLEM_FGN       = 82,   /* Golem Fgn */
    ITEMID_TITAN_FGN       = 83,   /* Titan Fgn */
    ITEMID_CONJURSTAFF     = 84,   /* Conjurstaff */
    ITEMID_ARC_S_HAMMER    = 85,   /* Arc's Hammer */
    ITEMID_STAFF_OF_LOR    = 86,   /* Staff of Lor */
    ITEMID_POWERSTAFF      = 87,   /* Powerstaff */
    ITEMID_MOURNBLADE      = 88,   /* Mournblade */
    ITEMID_DRAGONSHIELD    = 89,   /* Dragonshield */
    ITEMID_DMND_PLATE      = 90,   /* Dmnd Plate */
    ITEMID_WARGLOVES       = 91,   /* Wargloves */
    ITEMID_LOREHELM        = 92,   /* Lorehelm */
    ITEMID_DRAGONWAND      = 93,   /* Dragonwand */
    ITEMID_KIELS_COMPASS   = 94,   /* Kiels Compass */
    ITEMID_SPEEDBOOTS      = 95,   /* Speedboots */
    ITEMID_FLAME_HORN      = 96,   /* Flame Horn */
    ITEMID_TRUTHDRUM       = 97,   /* Truthdrum */
    ITEMID_SPIRITDRUM      = 98,   /* Spiritdrum */
    ITEMID_PIPES_OF_PAN    = 99,   /* Pipes of Pan */
    ITEMID_RING_OF_POWER   = 100,  /* Ring of Power */
    ITEMID_DEATHRING       = 101,  /* Deathring */
    ITEMID_YBARRASHIELD    = 102,  /* Ybarrashield */
    ITEMID_SPECTRE_MACE    = 103,  /* Spectre Mace */
    ITEMID_DAG_STONE       = 104,  /* Dag Stone */
    ITEMID_ARC_S_EYE       = 105,  /* Arc's Eye */
    ITEMID_OGREWAND        = 106,  /* Ogrewand */
    ITEMID_SPIRITHELM      = 107,  /* Spirithelm */
    ITEMID_DRAGON_FGN      = 108,  /* Dragon Fgn */
    ITEMID_MAGE_FGN        = 109,  /* Mage Fgn */
    ITEMID_TROLL_RING      = 110,  /* Troll Ring */
    ITEMID_TROLL_STAFF     = 111,  /* Troll Staff */
    ITEMID_ONYX_KEY        = 112,  /* Onyx Key */
    ITEMID_CRYSTAL_SWORD   = 113,  /* Crystal Sword */
    ITEMID_STONEBLADE      = 114,  /* Stoneblade */
    ITEMID_TRAVELHELM      = 115,  /* Travelhelm */
    ITEMID_DEATH_DAGGER    = 116,  /* Death Dagger */
    ITEMID_MONGO_FGN       = 117,  /* Mongo Fgn */
    ITEMID_LICH_FGN        = 118,  /* Lich Fgn */
    ITEMID_EYE             = 119,  /* Eye */
    ITEMID_MASTER_KEY      = 120,  /* Master Key */
    ITEMID_WIZWAND         = 121,  /* WizWand */
    ITEMID_SILVR_SQUARE    = 122,  /* Silvr Square */
    ITEMID_SILVR_CIRCLE    = 123,  /* Silvr Circle */
    ITEMID_SILVR_TRIANG    = 124,  /* Silvr Triang */
    ITEMID_THOR_FGN        = 125,  /* Thor Fgn */
    ITEMID_OLD_MAN_FGN     = 126,  /* Old Man Fgn */
    ITEMID_SPECTRE_SNARE   = 127,  /* Spectre Snare */
};

/* 1 bytes */
enum BT_ITEM_TYPE {
    ITEM_MISC              = 0,
    ITEM_WEAPON            = 1,
    ITEM_SHIELD            = 2,
    ITEM_ARMOR             = 3,
    ITEM_HELM              = 4,
    ITEM_GLOVES            = 5,
    ITEM_INSTRUMENT        = 6,
    ITEM_FIGURINE          = 7,
    ITEM_RING              = 8,
    ITEM_WAND              = 9,
};

/* 2 bytes */
enum BT_MAGIC_CLASS {
    MAGE_SORCERER          = 0,
    MAGE_CONJURER          = 1,
    MAGE_MAGICIAN          = 2,
    MAGE_WIZARD            = 3,
};

/* 2 bytes */
enum BT_MAZE_CELL {
    MC_STAIRS_MASK         = 3,
    MC_SPECIAL             = 4,
    MC_DARKNESS            = 8,
    MC_TRAP                = 16,
    MC_FEATURE_LOW         = 32,
    MC_FEATURE_HIGH        = 64,
    MC_ENCOUNTER           = 128,
};

/* 1 bytes */
enum BT_MONSTER_ATTACK {
    MATK_NONE              = 0,
    MATK_POISON            = 1,
    MATK_DRAIN             = 2,
    MATK_INSANE            = 3,
    MATK_AGE               = 4,
    MATK_POSSESS           = 5,
    MATK_STONE             = 6,
    MATK_DEATH             = 7,
};

/* 2 bytes */
enum BT_MOUSE_EVENT {
    MOUSE_NONE             = 0,
    MOUSE_LEFT_DOWN        = 104,
    MOUSE_RIGHT_DOWN       = 105,
    MOUSE_LEFT_UP          = 232,
    MOUSE_RIGHT_UP         = 233,
};

/* 2 bytes */
enum BT_PANEL {
    PANEL_LIGHT            = 0,
    PANEL_LEVITATION       = 1,
    PANEL_COMPASS          = 2,
    PANEL_DETECT           = 3,
    PANEL_ARMOR            = 4,
};

/* 1 bytes */
enum BT_PICSET {
    PICSET_CITY            = 0,
    PICSET_SEWERS          = 1,
    PICSET_CATACOMBS       = 2,
    PICSET_MAD_GOD         = 3,
    PICSET_HARKYN          = 4,
    PICSET_KYLEARAN        = 5,
    PICSET_MANGAR          = 6,
};

/* 2 bytes */
enum BT_RACE {
    RACE_HUMAN             = 0,
    RACE_ELF               = 1,
    RACE_DWARF             = 2,
    RACE_HOBBIT            = 3,
    RACE_HALF_ELF          = 4,
    RACE_HALF_ORC          = 5,
    RACE_GNOME             = 6,
};

/* 5 bytes */
struct BT_RACE_ATTR {
    /* +0x00 */ byte               bSt;            
    /* +0x01 */ byte               bIq;            
    /* +0x02 */ byte               bDx;            
    /* +0x03 */ byte               bCn;            
    /* +0x04 */ byte               bLk;            
};

/* 1 bytes */
enum BT_SPELL {
    SPELL_C_MAFL           = 0,
    SPELL_C_ARFI           = 1,
    SPELL_C_SOSH           = 2,
    SPELL_C_TRZP           = 3,
    SPELL_C_FRFO           = 4,
    SPELL_C_MACO           = 5,
    SPELL_C_BASK           = 6,
    SPELL_C_WOHL           = 7,
    SPELL_C_MAST           = 8,
    SPELL_C_LERE           = 9,
    SPELL_C_LEVI           = 10,
    SPELL_C_WAST           = 11,
    SPELL_C_INWO           = 12,
    SPELL_C_FLRE           = 13,
    SPELL_C_POST           = 14,
    SPELL_C_GRRE           = 15,
    SPELL_C_WROV           = 16,
    SPELL_C_SHSP           = 17,
    SPELL_C_INOG           = 18,
    SPELL_C_MALE           = 19,
    SPELL_C_FLAN           = 20,
    SPELL_C_APAR           = 21,
    SPELL_S_MIJA           = 22,
    SPELL_S_PHBL           = 23,
    SPELL_S_LOTR           = 24,
    SPELL_S_HYIM           = 25,
    SPELL_S_DISB           = 26,
    SPELL_S_TADU           = 27,
    SPELL_S_MIFI           = 28,
    SPELL_S_FEAR           = 29,
    SPELL_S_WIWO           = 30,
    SPELL_S_VANI           = 31,
    SPELL_S_SESI           = 32,
    SPELL_S_CURS           = 33,
    SPELL_S_CAEY           = 34,
    SPELL_S_WIWA           = 35,
    SPELL_S_INVI           = 36,
    SPELL_S_WIOG           = 37,
    SPELL_S_DIIL           = 38,
    SPELL_S_MIBL           = 39,
    SPELL_S_WIDR           = 40,
    SPELL_S_MIWP           = 41,
    SPELL_S_WIGI           = 42,
    SPELL_S_SOSI           = 43,
    SPELL_M_VOPL           = 44,
    SPELL_M_AIAR           = 45,
    SPELL_M_STLI           = 46,
    SPELL_M_SCSI           = 47,
    SPELL_M_HOWA           = 48,
    SPELL_M_WIST           = 49,
    SPELL_M_MAGA           = 50,
    SPELL_M_AREN           = 51,
    SPELL_M_MYSH           = 52,
    SPELL_M_OGST           = 53,
    SPELL_M_MIMI           = 54,
    SPELL_M_STFL           = 55,
    SPELL_M_SPTO           = 56,
    SPELL_M_DRBR           = 57,
    SPELL_M_STSI           = 58,
    SPELL_M_ANMA           = 59,
    SPELL_M_ANSW           = 60,
    SPELL_M_STTO           = 61,
    SPELL_M_PHDO           = 62,
    SPELL_M_YMCA           = 63,
    SPELL_M_REST           = 64,
    SPELL_M_DEST           = 65,
    SPELL_W_SUDE           = 66,
    SPELL_W_REDE           = 67,
    SPELL_W_LESU           = 68,
    SPELL_W_DEBA           = 69,
    SPELL_W_SUPH           = 70,
    SPELL_W_DISP           = 71,
    SPELL_W_PRSU           = 72,
    SPELL_W_ANDE           = 73,
    SPELL_W_SPBI           = 74,
    SPELL_W_DMST           = 75,
    SPELL_W_SPSP           = 76,
    SPELL_W_BEDE           = 77,
    SPELL_W_GRSU           = 78,
    SPELL_ITEM_SUMMON_THOR = 79,   /* Frost Horn, Dragonshield -> Thor */
    SPELL_ITEM_UNUSED_80   = 80,   /* no item maps to this slot */
    SPELL_ITEM_SUMMON_HALF_ORC = 81,   /* Flame Horn -> Half orc */
    SPELL_ITEM_UNUSED_82   = 82,   /* no item maps to this slot */
    SPELL_ITEM_UNUSED_83   = 83,   /* no item maps to this slot */
    SPELL_ITEM_UNUSED_84   = 84,   /* no item maps to this slot */
    SPELL_ITEM_UNUSED_85   = 85,   /* no item maps to this slot */
    SPELL_ITEM_UNUSED_86   = 86,   /* no item maps to this slot */
    SPELL_ITEM_SUMMON_DEMON_LORD = 87,   /* Fire Horn -> Demon lord */
    SPELL_ITEM_UNUSED_88   = 88,   /* no item maps to this slot */
    SPELL_ITEM_SUMMON_MONGO_WAND = 89,   /* Dragonwand -> Mongo */
    SPELL_ITEM_LIGHT_TORCH = 90,   /* Torch -> light, 6 turns */
    SPELL_ITEM_LIGHT_LAMP  = 91,   /* Lamp -> light, 7 turns */
    SPELL_ITEM_SUMMON_GREEN_DRAGON = 92,   /* Dragon Fgn -> Green dragon */
    SPELL_ITEM_SUMMON_WAR_GIANT = 93,   /* Giant Fgn -> War giant */
    SPELL_ITEM_SUMMON_OGRE = 94,   /* Ogre Fgn -> Ogre */
    SPELL_ITEM_SUMMON_MONGO_FGN = 95,   /* Mongo Fgn -> Mongo */
    SPELL_ITEM_UNUSED_96   = 96,   /* no item maps to this slot */
    SPELL_ITEM_SUMMON_OLD_MAN = 97,   /* Old Man Fgn -> Old man */
    SPELL_ITEM_UNUSED_98   = 98,   /* no item maps to this slot */
    SPELL_ITEM_SUMMON_THOR_FGN = 99,   /* Thor Fgn -> Thor */
    SPELL_ITEM_SUMMON_MASTER_WIZARD = 100,  /* Mage Fgn -> Master wizard */
    SPELL_ITEM_SUMMON_LICH = 101,  /* Lich Fgn -> Lich */
    SPELL_ITEM_SUMMON_SAMURAI = 102,  /* Samurai Fgn -> Samurai */
    SPELL_ITEM_SUMMON_TITAN = 103,  /* Titan Fgn -> Titan */
    SPELL_ITEM_SUMMON_GOLEM = 104,  /* Golem Fgn -> Golem */
    SPELL_ITEM_UNUSED_105  = 105,  /* no item maps to this slot */
};

/* 2 bytes */
enum BT_SPELL_CONJURER {
    SP_MAFL                = 0,
    SP_ARFI                = 1,
    SP_SOSH                = 2,
    SP_TRZP                = 3,
    SP_FRFO                = 4,
    SP_MACO                = 5,
    SP_BASK                = 6,
    SP_WOHL                = 7,
    SP_MAST                = 8,
    SP_LERE                = 9,
    SP_LEVI                = 10,
    SP_WAST                = 11,
    SP_INWO                = 12,
    SP_FLRE                = 13,
    SP_POST                = 14,
    SP_GRRE                = 15,
    SP_WROV                = 16,
    SP_SHSP                = 17,
    SP_INOG                = 18,
    SP_MALE                = 19,
    SP_FLAN                = 20,
    SP_APAR                = 21,
};

/* 1 bytes */
enum BT_SPELL_FLAG {
    SPF_TARGET_MASK        = 7,
    SPF_IN_COMBAT          = 8,
    SPF_OUT_OF_COMBAT      = 16,
    SPF_VARIANT_MASK       = 224,
};

/* 2 bytes */
enum BT_SPELL_MAGICIAN {
    SP_VOPL                = 0,
    SP_AIAR                = 1,
    SP_STLI                = 2,
    SP_SCSI                = 3,
    SP_HOWA                = 4,
    SP_WIST                = 5,
    SP_MAGA                = 6,
    SP_AREN                = 7,
    SP_MYSH                = 8,
    SP_OGST                = 9,
    SP_MIMI                = 10,
    SP_STFL                = 11,
    SP_SPTO                = 12,
    SP_DRBR                = 13,
    SP_STSI                = 14,
    SP_ANMA                = 15,
    SP_ANSW                = 16,
    SP_STTO                = 17,
    SP_PHDO                = 18,
    SP_YMCA                = 19,
    SP_REST                = 20,
    SP_DEST                = 21,
};

/* 88 bytes */
struct BT_SPELL_NAMES {
    /* +0x00 */ char *[22]         pApszName;      
};

/* 2 bytes */
enum BT_SPELL_SORCERER {
    SP_MIJA                = 0,
    SP_PHBL                = 1,
    SP_LOTR                = 2,
    SP_HYIM                = 3,
    SP_DISB                = 4,
    SP_TADU                = 5,
    SP_MIFI                = 6,
    SP_FEAR                = 7,
    SP_WIWO                = 8,
    SP_VANI                = 9,
    SP_SESI                = 10,
    SP_CURS                = 11,
    SP_CAEY                = 12,
    SP_WIWA                = 13,
    SP_INVI                = 14,
    SP_WIOG                = 15,
    SP_DIIL                = 16,
    SP_MIBL                = 17,
    SP_WIDR                = 18,
    SP_MIWP                = 19,
    SP_WIGI                = 20,
    SP_SOSI                = 21,
};

/* 2 bytes */
enum BT_SPELL_WIZARD {
    SP_SUDE                = 0,
    SP_REDE                = 1,
    SP_LESU                = 2,
    SP_DEBA                = 3,
    SP_SUPH                = 4,
    SP_DISP                = 5,
    SP_PRSU                = 6,
    SP_ANDE                = 7,
    SP_SPBI                = 8,
    SP_DMST                = 9,
    SP_SPSP                = 10,
    SP_BEDE                = 11,
    SP_GRSU                = 12,
};

/* 2 bytes */
enum BT_STATUS {
    ST_EMPTY               = 1,
    ST_DEAD                = 2,
    ST_OLD                 = 4,
    ST_POISONED            = 8,
    ST_STONED              = 16,
    ST_PARALYSED           = 32,
    ST_POSSESSED           = 64,
    ST_INSANE              = 128,
};

/* 1 bytes */
enum BT_TARGET_MODE {
    TGTM_PARTY_MEMBER      = 0,
    TGTM_PARTY_MEMBER_HEAL = 1,
    TGTM_MONSTER_GROUP     = 2,
    TGTM_ONE_MONSTER       = 3,
    TGTM_CASTER            = 4,
    TGTM_PARTY             = 5,
    TGTM_ALL_FOES          = 6,
};

/* 1 bytes */
enum BT_TUNE {
    TUNE_FALKENS_FURY      = 0,    /* bard_song_effect puts g_level_song_spell[level] into g_eff_song_spell at the start of a fight; out of combat bard_play_tune_travel adds it instead */
    TUNE_SEEKERS_BALLAD    = 1,    /* the light song -- start_light and close_panel(PANEL_LIGHT) both stop it, since a real light source supersedes it. Adds to g_eff_song_misc */
    TUNE_WAYLANDS_WATCH    = 2,    /* adds g_level_song_spell[level] to g_group_song_effect for all four monster groups */
    TUNE_BADHR_KILNFEST    = 3,    /* heals one hit point a tick to every member who is not dead, stoned or paralysed, and regenerates the playing bard's spell points (regen_spell_points_tick) */
    TUNE_TRAVELLER_TUNE    = 4,    /* adds g_level_song_spell[level] to g_eff_party_ac */
    TUNE_LUCKLARAN         = 5,    /* +2 to g_eff_hit_bonus; bard_song_effect also sets it from g_level_song_spell at the start of a fight */
};

/* 2 bytes.  Same enumerators as BT_TUNE; the two are kept in sync, see README. */
typedef unsigned short BT_TUNE2;

/* 1 bytes */
enum BT_VIEW_CELL {
    VC_DOOR                = 2,
    VC_TYPE_MASK           = 15,
    VC_FEATURE_LOW         = 32,
    VC_FEATURE_HIGH        = 64,
    VC_SIDE_WALL           = 128,
    VC_WALL_MASK           = 159,
};

/* 2 bytes */
enum BT_WALK_STEP {
    WALK_SETTLED           = 0,
    WALK_QUARTER           = 1,
    WALK_HALF              = 2,
    WALK_THREE_QUARTER     = 3,
};

/* 2 bytes */
enum BT_WALL_DIR {
    WALLDIR_NORTH          = 0,
    WALLDIR_SOUTH          = 2,
    WALLDIR_EAST           = 4,
    WALLDIR_WEST           = 6,
};

/* 2 bytes */
enum BT_WALL_TYPE {
    WALL_NONE              = 0,
    WALL_SOLID             = 1,
    WALL_DOOR              = 2,
    WALL_SECRET            = 3,
};

/* 3 bytes */
struct CITY_VIEW_ROW {
    /* +0x00 */ byte               bLeft;          
    /* +0x01 */ byte               bCentre;        
    /* +0x02 */ byte               bRight;         
};

/* 88 bytes */
struct FONT_HDR {
    /* +0x00 */ short              nFont_id;       
    /* +0x02 */ short              nPoint;         
    /* +0x04 */ char[32]           pName;          
    /* +0x24 */ ushort             wFirst_ade;     
    /* +0x26 */ ushort             wLast_ade;      
    /* +0x28 */ ushort             wTop;           
    /* +0x2a */ ushort             wAscent;        
    /* +0x2c */ ushort             wHalf;          
    /* +0x2e */ ushort             wDescent;       
    /* +0x30 */ ushort             wBottom;        
    /* +0x32 */ ushort             wMax_char_width;
    /* +0x34 */ ushort             wMax_cell_width;
    /* +0x36 */ ushort             wLeft_offset;   
    /* +0x38 */ ushort             wRight_offset;  
    /* +0x3a */ ushort             wThicken;       
    /* +0x3c */ ushort             wUl_size;       
    /* +0x3e */ ushort             wLighten;       
    /* +0x40 */ ushort             wSkew;          
    /* +0x42 */ ushort             wFlags;         
    /* +0x44 */ byte *             pHor_table;     
    /* +0x48 */ ushort *           pOff_table;     
    /* +0x4c */ ushort *           pDat_table;     
    /* +0x50 */ ushort             wForm_width;    
    /* +0x52 */ ushort             wForm_height;   
    /* +0x54 */ void *             pNext_font;     
};

/* 2 bytes */
enum GEMDOS_FN {
    Pterm0                 = 0,
    Cconin                 = 1,
    Cconout                = 2,
    Cconws                 = 9,
    Cconrs                 = 10,
    Dsetdrv                = 14,
    Dgetdrv                = 25,
    Fsetdta                = 26,
    Super                  = 32,
    Tgetdate               = 42,
    Tgettime               = 44,
    Fgetdta                = 47,
    Sversion               = 48,
    Ptermres               = 49,
    Dfree                  = 54,
    Dcreate                = 57,
    Ddelete                = 58,
    Dsetpath               = 59,
    Fcreate                = 60,
    Fopen                  = 61,
    Fclose                 = 62,
    Fread                  = 63,
    Fwrite                 = 64,
    Fdelete                = 65,
    Fseek                  = 66,
    Fattrib                = 67,
    Fdup                   = 69,
    Fforce                 = 70,
    Dgetpath               = 71,
    Malloc                 = 72,
    Mfree                  = 73,
    Mshrink                = 74,
    Pexec                  = 75,
    Pterm                  = 76,
    Fsfirst                = 78,
    Fsnext                 = 79,
    Frename                = 86,
    Fdatime                = 87,
};

/* 20 bytes */
struct HOTSPOT {
    /* +0x00 */ int                nX1;            
    /* +0x04 */ int                nY1;            
    /* +0x08 */ int                nX2;            
    /* +0x0c */ int                nY2;            
    /* +0x10 */ short              nPad;           
    /* +0x12 */ BT_INPUT           nCode;          
};

/* 10 bytes */
struct HUFF_NODE {
    /* +0x00 */ void *             pLeft;          
    /* +0x04 */ void *             pRight;         
    /* +0x08 */ short              nValue;         
};

/* 22 bytes */
struct INSTRUMENT {
    /* +0x00 */ short              nNoise_enable;  
    /* +0x02 */ short              nTone_enable;   
    /* +0x04 */ short              nRelease_at;    
    /* +0x06 */ short              nOctave_shift;  
    /* +0x08 */ short              nAttack_rate;   
    /* +0x0a */ short              nPeak_volume;   
    /* +0x0c */ short              nDecay_rate;    
    /* +0x0e */ short              nSustain_level; 
    /* +0x10 */ short              nRelease_rate;  
    /* +0x12 */ short              nVibrato_rate;  
    /* +0x14 */ short              nVibrato_depth; 
};

/* 6 bytes */
struct KEY_HANDLER {
    /* +0x00 */ short              nKey;           
    /* +0x02 */ void *             pHandler;       
};

/* 122 bytes */
struct LINEA {
    /* +0x00 */ short              nV_planes;      
    /* +0x02 */ short              nV_lin_wr;      
    /* +0x04 */ short *            pContrl;        
    /* +0x08 */ short *            pIntin;         
    /* +0x0c */ short *            pPtsin;         
    /* +0x10 */ short *            pIntout;        
    /* +0x14 */ short *            pPtsout;        
    /* +0x18 */ short              nColbit0;       
    /* +0x1a */ short              nColbit1;       
    /* +0x1c */ short              nColbit2;       
    /* +0x1e */ short              nColbit3;       
    /* +0x20 */ short              nLstlin;        
    /* +0x22 */ short              nLnmask;        
    /* +0x24 */ short              nWmode;         
    /* +0x26 */ short              nX1;            
    /* +0x28 */ short              nY1;            
    /* +0x2a */ short              nX2;            
    /* +0x2c */ short              nY2;            
    /* +0x2e */ short *            pPatptr;        
    /* +0x32 */ short              nPatmsk;        
    /* +0x34 */ short              nMultifill;     
    /* +0x36 */ short              nClip;          
    /* +0x38 */ short              nXmincl;        
    /* +0x3a */ short              nYmincl;        
    /* +0x3c */ short              nXmaxcl;        
    /* +0x3e */ short              nYmaxcl;        
    /* +0x40 */ short              nXdda;          
    /* +0x42 */ short              nDdainc;        
    /* +0x44 */ short              nScaldir;       
    /* +0x46 */ short              nMono;          
    /* +0x48 */ short              nSourcex;       
    /* +0x4a */ short              nSourcey;       
    /* +0x4c */ short              nDestx;         
    /* +0x4e */ short              nDesty;         
    /* +0x50 */ short              nDelx;          
    /* +0x52 */ short              nDely;          
    /* +0x54 */ short *            pFbase;         
    /* +0x58 */ short              nFwidth;        
    /* +0x5a */ short              nStyle;         
    /* +0x5c */ short              nLitemask;      
    /* +0x5e */ short              nSkewmask;      
    /* +0x60 */ short              nWeight;        
    /* +0x62 */ short              nR_off;         
    /* +0x64 */ short              nL_off;         
    /* +0x66 */ short              nScale;         
    /* +0x68 */ short              nChup;          
    /* +0x6a */ short              nText_fg;       
    /* +0x6c */ void *             pScrtchp;       
    /* +0x70 */ short              nScrpt2;        
    /* +0x72 */ short              nText_bg;       
    /* +0x74 */ short              nCopytran;      
    /* +0x76 */ void *             pSeedabort;     
};

/* 2 bytes */
enum LINEA_OPCODE {
    LA_INIT                = 40960,
    LA_PUTPIXEL            = 40961,
    LA_GETPIXEL            = 40962,
    LA_LINE                = 40963,
    LA_HLINE               = 40964,
    LA_FILLRECT            = 40965,
    LA_FILLPOLY            = 40966,
    LA_BITBLT              = 40967,
    LA_TEXTBLT             = 40968,
    LA_SHOWMOUSE           = 40969,
    LA_HIDEMOUSE           = 40970,
    LA_TRANSMOUSE          = 40971,
    LA_UNDRAWSPRITE        = 40972,
    LA_DRAWSPRITE          = 40973,
    LA_COPYRASTER          = 40974,
    LA_SEEDFILL            = 40975,
};

/* 16 bytes */
struct LINEA_REGS {
    /* +0x00 */ LINEA *            pLa_base;       
    /* +0x04 */ LINEA *            pLa_vars;       
    /* +0x08 */ FONT_HDR * *       pLa_fontbase;   
    /* +0x0c */ void *             pLa_funcs;      
};

/* 20 bytes */
struct MFDB {
    /* +0x00 */ void *             pFd_addr;       
    /* +0x04 */ short              nFd_w;          
    /* +0x06 */ short              nFd_h;          
    /* +0x08 */ short              nFd_wdwidth;    
    /* +0x0a */ short              nFd_stand;      
    /* +0x0c */ short              nFd_nplanes;    
    /* +0x0e */ short              nFd_r1;         
    /* +0x10 */ short              nFd_r2;         
    /* +0x12 */ short              nFd_r3;         
};

/* 74 bytes */
struct MFORM {
    /* +0x00 */ short              nMf_xhot;       
    /* +0x02 */ short              nMf_yhot;       
    /* +0x04 */ short              nMf_nplanes;    
    /* +0x06 */ short              nMf_fg;         
    /* +0x08 */ short              nMf_bg;         
    /* +0x0a */ short[16]          pMf_mask;       
    /* +0x2a */ short[16]          pMf_data;       
};

/* 6 bytes */
struct MOUSE_SHAPE {
    /* +0x00 */ short              nMode;          
    /* +0x02 */ MFORM *            pForm;          
};

/* 8 bytes */
struct PANEL_DESC {
    /* +0x00 */ void * *           pPapFrames;     
    /* +0x04 */ short              nHeight;        
    /* +0x06 */ short              nY;             
};

/* 532 bytes */
struct RES_READER {
    /* +0x00 */ short              nFhandle;       
    /* +0x02 */ byte *             pBuf_start;     
    /* +0x06 */ byte *             pBuf_end;       
    /* +0x0a */ byte[512]          pBuf;           
    /* +0x20a */ byte               bBit_mask;      
    /* +0x20b */ byte               bPad;           
    /* +0x20c */ byte *             pBit_pos;       
    /* +0x210 */ long               nRead_size;     
};

/* 56 bytes */
struct SCENE_ROW {
    /* +0x00 */ byte[56]           pPlanes;        
};

/* 28 bytes */
struct SND_CHANNEL {
    /* +0x00 */ short              nVolume;        
    /* +0x02 */ short              nPeriod;        
    /* +0x04 */ short              nBase_period;   
    /* +0x06 */ short              nVibrato_pos;   
    /* +0x08 */ short              nVibrato_up;    
    /* +0x0a */ short              nNote_len;      
    /* +0x0c */ short              nNote_timer;    
    /* +0x0e */ short              nPhase;         
    /* +0x10 */ INSTRUMENT *       pInstrument;    
    /* +0x14 */ byte *             pScore_start;   
    /* +0x18 */ byte *             pScore;         
};

/* 6 bytes */
struct SWITCH_16BIT_VAL {
    /* +0x00 */ short              nKey;           
    /* +0x02 */ pointer            pTarget;        
};

/* 20 bytes */
struct TEXT_ELEMENT {
    /* +0x00 */ byte               bFg;            
    /* +0x01 */ byte               bBg;            
    /* +0x02 */ short              nPad;           
    /* +0x04 */ short              nX;             
    /* +0x06 */ short              nY;             
    /* +0x08 */ long               nSpacing;       
    /* +0x0c */ char *             pText;          
    /* +0x10 */ void *             pNext;          
};

/* 20 bytes */
struct VDIPB {
    /* +0x00 */ short *            pContrl;        
    /* +0x04 */ short *            pIntin;         
    /* +0x08 */ short *            pPtsin;         
    /* +0x0c */ short *            pIntout;        
    /* +0x10 */ short *            pPtsout;        
};

/* 2 bytes */
enum VDI_OPCODE {
    V_OPNWK                = 1,
    V_CLSWK                = 2,
    V_CLRWK                = 3,
    V_UPDWK                = 4,
    V_ESCAPE               = 5,
    V_PLINE                = 6,
    V_PMARKER              = 7,
    V_GTEXT                = 8,
    V_FILLAREA             = 9,
    VSL_TYPE               = 15,
    VSL_WIDTH              = 16,
    VSL_COLOR              = 17,
    VSF_INTERIOR           = 23,
    VSF_STYLE              = 24,
    VSF_COLOR              = 25,
    VSWR_MODE              = 32,
    VSIN_MODE              = 33,
    V_OPNVWK               = 100,
    V_CLSVWK               = 101,
    VQ_EXTND               = 102,
    V_CONTOURFILL          = 103,
    V_GET_PIXEL            = 105,
    VST_EFFECTS            = 106,
    VST_POINT              = 107,
    VRO_CPYFM              = 109,
    VR_TRNFM               = 110,
    VSC_FORM               = 111,
    VR_RECFL               = 114,
    VQT_EXTENT             = 116,
    VRT_CPYFM              = 121,
    V_SHOW_C               = 122,
    V_HIDE_C               = 123,
    VQ_MOUSE               = 124,
    VS_CLIP                = 129,
};

/* 8 bytes */
struct VDI_RECT {
    /* +0x00 */ short              nX1;            
    /* +0x02 */ short              nY1;            
    /* +0x04 */ short              nX2;            
    /* +0x06 */ short              nY2;            
};

/* 2 bytes */
enum VRO_MODE {
    ALL_WHITE              = 0,
    S_AND_D                = 1,
    S_ONLY                 = 3,
    NOTS_AND_D             = 4,
    D_ONLY                 = 5,
    S_XOR_D                = 6,
    S_OR_D                 = 7,
    ALL_BLACK              = 15,
};

/* 2 bytes */
enum WIND_FIELD {
    WF_KIND                = 1,
    WF_NAME                = 2,
    WF_INFO                = 3,
    WF_WORKXYWH            = 4,
    WF_CURRXYWH            = 5,
    WF_PREVXYWH            = 6,
    WF_FULLXYWH            = 7,
    WF_HSLIDE              = 8,
    WF_VSLIDE              = 9,
    WF_TOP                 = 10,
    WF_FIRSTXYWH           = 11,
    WF_NEXTXYWH            = 12,
    WF_RESVD               = 13,
    WF_NEWDESK             = 14,
    WF_HSLSIZE             = 15,
    WF_VSLSIZE             = 16,
    WF_SCREEN              = 17,
};

/* 2 bytes */
enum XBIOS_FN {
    Initmous               = 0,
    Ssbrk                  = 1,
    Physbase               = 2,
    Logbase                = 3,
    Getrez                 = 4,
    Setscreen              = 5,
    Setpalette             = 6,
    Setcolor               = 7,
    Floprd                 = 8,
    Flopwr                 = 9,
    Flopfmt                = 10,
    Midiws                 = 12,
    Mfpint                 = 13,
    Iorec                  = 14,
    Rsconf                 = 15,
    Keytbl                 = 16,
    Random                 = 17,
    Protobt                = 18,
    Flopver                = 19,
    Scrdmp                 = 20,
    Cursconf               = 21,
    Settime                = 22,
    Gettime                = 23,
    Bioskeys               = 24,
    Ikbdws                 = 25,
    Jdisint                = 26,
    Jenabint               = 27,
    Giaccess               = 28,
    Offgibit               = 29,
    Ongibit                = 30,
    Xbtimer                = 31,
    Dosound                = 32,
    Setprt                 = 33,
    Kbdvbase               = 34,
    Kbrate                 = 35,
    Prtblk                 = 36,
    Vsync                  = 37,
    Supexec                = 38,
    Puntaes                = 39,
};

#endif
