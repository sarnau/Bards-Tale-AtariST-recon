/* The Bard's Tale (Atari ST) -- reconstructed C.
 *
 * Types and declarations shared by the reconstructed sources.  Layouts match the
 * original binary exactly; see ../extracted/symbols/bardstale.h for the full set
 * recovered from Ghidra, of which this is the part the item and shop code needs.
 *
 * The original toolchain had a 16-bit int.  Rather than depend on a compiler that
 * still does, every quantity here is written with an explicit width, so the same
 * source is correct under vbcc for m68k and under a host compiler used to check it.
 */
#ifndef BT_H
#define BT_H

typedef signed char    i8;
typedef unsigned char  u8;
typedef short          i16;
typedef unsigned short u16;
typedef long           i32;
typedef unsigned long  u32;

/* The game's boolean: 0 or 1 in a 16-bit word. */
typedef i16 BOOL16;
#define FALSE 0
#define TRUE  1

#include "bt_items.h"

/* ------------------------------------------------------------------ status */

enum {
    ST_EMPTY     = 0x01,
    ST_DEAD      = 0x02,
    ST_OLD       = 0x04,
    ST_POISONED  = 0x08,
    ST_STONED    = 0x10,
    ST_PARALYSED = 0x20,
    ST_POSSESSED = 0x40,
    ST_INSANE    = 0x80
};

/* ------------------------------------------------------------- item planes */

enum {
    ITEM_MISC = 0, ITEM_WEAPON, ITEM_SHIELD, ITEM_ARMOR, ITEM_HELM,
    ITEM_GLOVES, ITEM_INSTRUMENT, ITEM_FIGURINE, ITEM_RING, ITEM_WAND
};

/* An inventory word is not just an id.
 *
 *   bit 15  equipped        set by equip_item, cleared by unequip_item
 *   bit 14  unidentified    read only by format_item_name
 *   bit 13  blocks use      tested by use_item
 *   bit 12  blocks use      tested by use_item
 *   low byte  the item id
 */
#define ITEM_EQUIPPED     0x8000
#define ITEM_UNIDENTIFIED 0x4000
#define ITEM_NOUSE_13     0x2000
#define ITEM_NOUSE_12     0x1000
#define ITEM_ID(w)        ((w) & 0xFF)

/* A power of 16 or more is an item spell; below that it is a passive property.
   A power of 48 or more, after masking, means the item is consumed on use. */
#define ITEM_POWER(p)     ((p) & 0x7F)
#define ITEM_POWER_SPELL  16
#define ITEM_POWER_ONEUSE 48

/* --------------------------------------------------------------- character */

typedef struct {
    u16 status;             /* +0x00  ST_* bits                              */
    u16 race;               /* +0x02                                         */
    u16 cls;                /* +0x04                                         */
    u16 wSt, wIq, wDx, wCn, wLk;                /* +0x06  current attributes */
    u16 wSt_base, wIq_base, wDx_base, wCn_base, wLk_base;   /* +0x10  before aging */
    i16 nAc;                /* +0x1a                                         */
    i16 nHp_max;            /* +0x1c                                         */
    i16 nHp;                /* +0x1e                                         */
    u16 wSp;                /* +0x20                                         */
    u16 wSp_max;            /* +0x22                                         */
    u16 pItems[8];          /* +0x24  packed as above, kept gap-free         */
    u32 dwExperience;       /* +0x34                                         */
    u32 dwGold;             /* +0x38                                         */
    u16 wLevel;             /* +0x3c                                         */
    u16 wLevel_base;        /* +0x3e  before draining                        */
    u16 pSpell_level[4];    /* +0x40  sorcerer, conjurer, magician, wizard   */
    u16 wUnused_48;
    u16 wUnused_4a;
    u16 wErraticChance;     /* +0x4c                                         */
    u16 wCriticalChance;    /* +0x4e  the Hunter's instant kill              */
    u16 wSongs_left;        /* +0x50                                         */
    u16 wUnused_52;
    u16 wIsDoppleganger;    /* +0x54                                         */
    u16 wIsHostile;         /* +0x56                                         */
    u16 wPossessed_flag;    /* +0x58                                         */
    u16 wUnused_5a;
    u16 wBattles;           /* +0x5c                                         */
    u16 wUnused_5e;
    u32 dwEffect_timer;     /* +0x60                                         */
} BT_CHARACTER;             /* 100 bytes                                     */

/* ----------------------------------------------------------------- globals */

extern BT_CHARACTER g_characters[7];      /* 0..5 the party, 6 the summoned creature */
extern u8  g_party_slot_to_char[7];       /* marching order -> record index          */

extern const u8  g_item_type_by_id[128];
extern const u8  g_item_power_by_id[128];
extern const u8  g_item_class_mask[128];
extern const u8  g_item_price_packed[128];
extern const u8  g_class_item_mask[10];
extern u8        g_saved_items[128];      /* Garth's stock, and the ITEMS file        */

extern u8  g_caster_slot;
extern u8  g_spell_caster_slot;
extern u8  g_current_actor;
extern u8  g_random_target;
extern u8  g_song_bard_slot;
extern u16 g_spell_index;
extern u8  g_party_item_slot[7];
extern const u8 g_power_spell_id[64];
extern const u8 g_spell_flags[128];
extern BOOL16 g_spell_blocked;
extern u8  g_text_row, g_text_col;
extern u8  g_fMember_prompt;
extern BOOL16 g_fNight;
extern u32 g_number_acc;

/* --------------------------------------------- functions outside this slice */

void   print_char(i16 c);
void   print_string(const char *s);
void   print_number(i32 value, i16 width);
void   print_line_delay(const char *s);
void   print_and_wait_continue(const char *s);
void   print_cast_list_entry(u16 party_slot);
void   pick_party_member(u16 party_slot);
void   reset_text_x(void);
void   clear_requester(void);
void   clear_valid_choices(void);
void   set_valid_choices(u16 first, u16 last);
void   clear_input_flag(void);
i16    wait_for_input(void);
i16    prompt_cancel(void);
/* The list printer is called back as (index, list_pointer_as_two_words, party_slot);
   the pointer is split because the original pushes it as two 16-bit halves. */
typedef void (*BT_LINE_PRINTER)(i16 index, i32 list, i16 party_slot);
i16    prompt_cancel_only(i16 count, BT_LINE_PRINTER printer, i16 hi, i16 lo, i16 party_slot);
BOOL16 prompt_member_number(u16 target_class);
void   prompt_continue(void);
void   scroll_delay(i16 ticks);
void   redraw_screen(void);
void   redraw_status_area(void);
void   view_character(i16 party_slot);
void   draw_picture_by_name(const char *name);
void   load_bpics(i16 pic);
void   add_gold(u16 party_slot, u32 amount);
void   pool_gold(u16 party_slot);
i16    find_instrument(u16 party_slot);
void   stop_bard_song(void);
void   play_you_sample(void);
void   dispatch_spell(void);
void   monster_breath_attack(void);
i16    number_width(u32 value);
i32    xbios_random(void);

/* ------------------------------------------------------------- this slice */

i32    unpack_number(u16 packed);
i32    get_item_price(u16 item);

void   equip_item(i16 item_index, u16 party_slot);
void   unequip_item(i16 item_index, u16 party_slot);
BOOL16 add_item_to_inventory(i16 party_slot, u16 item);
i16    find_item_slot(i16 party_slot, u16 item);
void   compact_inventory(i16 party_slot);
void   remove_item_at(i16 item_index);
void   maybe_break_item(u16 item_index);
void   give_item_to(i16 item_index, u16 from_slot);

void   format_item_name(u16 item, i16 width);
void   print_item_name(u16 item);
void   print_item_entry(u16 item, i16 party_slot, i16 width);
void   print_item_line_short(u16 item, i16 party_slot);
void   print_item_slot_line(i16 item_index, i16 party_slot);
void   print_item_list(i16 party_slot);

i16    use_item(void);
i16    prompt_which_item(i16 party_slot);
i16    sell_item(u16 party_slot);
void   identify_item(i16 party_slot);
void   show_item_line(i16 index, i32 list, i16 party_slot);
i16    buy_item(i16 party_slot);
void   garths_shoppe(void);

#endif /* BT_H */
