/* The Bard's Tale (Atari ST) -- reconstructed C: items, inventory and Garth's shop.
 *
 * Reconstructed from BARD_unpacked.PRG.  Behaviour follows the original exactly,
 * including the parts that look like mistakes; where the original does something
 * surprising it is commented rather than corrected.
 *
 * Input codes are the raw values wait_for_input returns: '1'..'8' and 'A'..'Z' as
 * themselves, and the menu lines as 0x10E + n.
 */
#include "bt.h"

#define INPUT_MENU(n)   (0x10E + (n))
#define INPUT_MENU_9    INPUT_MENU(9)
#define INPUT_MENU_12   INPUT_MENU(12)

#define PARTY(slot)     (g_characters[g_party_slot_to_char[slot]])

/* ==================================================================== prices */

/* value = (b >> 3 & 0x1F) * 10 ^ (b & 7)
 *
 * Five bits of mantissa and three of exponent in one byte.  The exponent is built
 * by repeated multiplication rather than a table, so one byte can cost seven long
 * multiplies.
 */
i32 unpack_number(u16 packed)
{
    i32 scale = 1;
    u16 i;

    for (i = 0; i < (packed & 7); i++)
        scale *= 10;
    return (i32)((packed >> 3) & 0x1F) * scale;
}

/* Returns the price; prints nothing, whatever its original name suggested. */
i32 get_item_price(u16 item)
{
    return unpack_number(g_item_price_packed[ITEM_ID(item)]);
}

/* ================================================================= inventory */

/* Close the gaps, so the eight slots stay packed.  find_item_slot takes the first
 * zero as free and add_item_to_inventory tests slot 7 alone; both rely on this.
 */
void compact_inventory(i16 party_slot)
{
    i16 i, donor;

    for (i = 0; i <= 6; i++) {
        if (PARTY(party_slot).pItems[i] != 0)
            continue;
        for (donor = i + 1; donor < 8; donor++)
            if (PARTY(party_slot).pItems[donor] != 0)
                break;
        if (donor < 8) {
            /* whole word, flags included: an equipped item stays equipped */
            PARTY(party_slot).pItems[i]     = PARTY(party_slot).pItems[donor];
            PARTY(party_slot).pItems[donor] = 0;
        }
        if (donor == 8)
            return;             /* nothing left after this one */
    }
}

/* Put the item in the first free slot.  Returns 1 if it fitted. */
i16 find_item_slot(i16 party_slot, u16 item)
{
    i16 i;

    if (PARTY(party_slot).status & ST_EMPTY)
        return 0;
    for (i = 0; i < 8; i++) {
        if (PARTY(party_slot).pItems[i] == 0) {
            PARTY(party_slot).pItems[i] = item;
            return 1;
        }
    }
    return 0;
}

/* Slot 7 alone decides whether there is room, because the slots are kept packed.
 * The unequip is what stops anything arriving already equipped.
 */
BOOL16 add_item_to_inventory(i16 party_slot, u16 item)
{
    BOOL16 room = (PARTY(party_slot).pItems[7] == 0);

    if (room) {
        PARTY(party_slot).pItems[7] = item;
        unequip_item(7, party_slot);
        compact_inventory(party_slot);
    }
    return room;
}

/* The character is g_caster_slot, not a parameter. */
void remove_item_at(i16 item_index)
{
    i16 i;

    for (i = item_index; i < 7; i++)
        PARTY(g_caster_slot).pItems[i] = PARTY(g_caster_slot).pItems[i + 1];
    PARTY(g_caster_slot).pItems[7] = 0;
}

/* Destroyed outright at power 48 and above -- the torch, the lamp and the eleven
 * figurines -- and otherwise one time in 64.  The test is for exactly 1, not 0.
 */
void maybe_break_item(u16 item_index)
{
    u16 item = PARTY(g_caster_slot).pItems[item_index];

    if (ITEM_POWER(g_item_power_by_id[ITEM_ID(item)]) >= ITEM_POWER_ONEUSE
        || (xbios_random() & 0x3F) == 1)
        remove_item_at(item_index);
}

/* ============================================================ equip / unequip */

/* Equipping unequips any other equipped item of the same type.  The original
 * masks the type with 0x0F, which Ghidra renders as (ITEM_RING|ITEM_FIGURINE)
 * because 8|7 is 15; it is a plain type comparison and nothing to do with rings.
 *
 * A class that may not use the item is refused in silence -- no message, no sound,
 * just the redraw that happens either way.  That is why 'E' in the character sheet
 * appears to do nothing.
 */
void equip_item(i16 item_index, u16 party_slot)
{
    i16 i;
    u16 item = PARTY(party_slot).pItems[item_index];

    if (g_class_item_mask[PARTY(party_slot).cls] & g_item_class_mask[ITEM_ID(item)]) {
        for (i = 0; i < 8; i++) {
            u16 other = PARTY(party_slot).pItems[i];
            if (i != item_index && (other & ITEM_EQUIPPED)
                && (g_item_type_by_id[ITEM_ID(other)] & 0x0F)
                   == (g_item_type_by_id[ITEM_ID(item)] & 0x0F))
                unequip_item(i, party_slot);
        }
        PARTY(party_slot).pItems[item_index] |= ITEM_EQUIPPED;
    }
    redraw_screen();
}

/* Only the playing bard's own slot can stop a song, and only when nothing else
 * is left to play on -- two instruments means one can come off mid-song.
 */
void unequip_item(i16 item_index, u16 party_slot)
{
    PARTY(party_slot).pItems[item_index] &= ~ITEM_EQUIPPED;
    if (g_song_bard_slot == party_slot && find_instrument(party_slot) == 0)
        stop_bard_song();
    redraw_screen();
}

/* ===================================================================== naming */

/* Bit 14 is the only thing that hides an item's identity, and this is the only
 * place it is read.  The real name is built with a '~' in front; the type name is
 * printed straight from the table without one.
 *
 * The copy is one character looser than the buffer: str[0] holds the '~', the loop
 * may fill str[1..width] and the terminator lands at str[width+1], which is
 * width+2 bytes of a 40-byte buffer.  The widest caller passes 40.  It cannot bite
 * with the shipped data -- the longest name is "Leather Armor" -- so it is left as
 * the original had it.
 */
void format_item_name(u16 item, i16 width)
{
    char str[40];
    const char *s;
    i16 i;

    if (ITEM_ID(item) == 0)
        return;

    if (item & ITEM_UNIDENTIFIED) {
        extern const char *g_item_type_name_ptrs[11];
        s = g_item_type_name_ptrs[g_item_type_by_id[ITEM_ID(item)] & 0x0F];
    } else {
        extern const char *g_item_name_ptrs[128];
        const char *src = g_item_name_ptrs[ITEM_ID(item)];
        str[0] = '~';
        for (i = 1; *src != '\0' && i <= width; i++)
            str[i] = *src++;
        str[i] = '\0';
        s = str;
    }
    print_string(s);
}

void print_item_name(u16 item)
{
    format_item_name(item, 0x28);
}

/* The whole inventory UI is one character: '*' equipped, '@' this class may never
 * equip it, ' ' it could but has not.  The '@' is the only feedback the player
 * ever gets about class restrictions.
 */
void print_item_entry(u16 item, i16 party_slot, i16 width)
{
    i16 c;

    if (ITEM_ID(item) == 0)
        return;                 /* an empty slot prints nothing at all */

    if (item & ITEM_EQUIPPED)
        c = '*';
    else if ((g_class_item_mask[PARTY(party_slot).cls]
              & g_item_class_mask[ITEM_ID(item)]) == 0)
        c = '@';
    else
        c = ' ';

    print_char(c);
    format_item_name(item, width);
}

void print_item_line_short(u16 item, i16 party_slot)
{
    print_item_entry(item, party_slot, 0x28);
}

void print_item_slot_line(i16 item_index, i16 party_slot)
{
    print_char('\n');
    print_number(item_index + 1, 1);
    print_char(')');
    print_item_line_short(PARTY(party_slot).pItems[item_index], party_slot);
}

/* All eight lines, empty or not, which is what lets the callers take a slot number
 * straight from the key without checking it against a count.
 */
void print_item_list(i16 party_slot)
{
    i16 i;

    for (i = 0; i < 8; i++)
        print_item_slot_line(i, party_slot);
}

/* ==================================================================== give */

/* The item is offered to the recipient before it is taken from the giver, so a
 * failed hand-over loses nothing.
 */
void give_item_to(i16 item_index, u16 from_slot)
{
    i16 key, to_slot;

    clear_requester();
    print_string("\nWho does ");
    print_cast_list_entry(from_slot);
    print_string(" want to give the ");
    print_item_name(PARTY(from_slot).pItems[item_index]);
    print_string(" to?");
    g_fMember_prompt = 1;
    g_text_row = 10;
    print_string("~\n    (CANCEL)");
    set_valid_choices(11, 11);
    key = wait_for_input();
    clear_valid_choices();
    g_fMember_prompt = 0;

    if (key <= '0' || key >= '7')
        return;
    to_slot = key - '0';
    if (to_slot == (i16)from_slot)                  /* not to yourself */
        return;
    if (PARTY(to_slot).status & ST_EMPTY)
        return;

    if (add_item_to_inventory(to_slot, PARTY(from_slot).pItems[item_index]) == FALSE) {
        clear_requester();
        print_cast_list_entry(to_slot);
        print_string(" has no room for that item!");
        scroll_delay(6);
    } else {
        unequip_item(item_index, from_slot);        /* may stop a bard's song */
        PARTY(from_slot).pItems[item_index] = 0;
        compact_inventory(from_slot);
        redraw_status_area();
    }
}

/* ===================================================================== use */

/* An item is usable only when it is equipped, its power is above 15, and neither
 * of bits 13 and 12 is set.  The Dork Ring is the one item written into the code:
 * its power is 0, so without this branch the joke would simply be unusable.
 */
i16 use_item(void)
{
    u16 party_slot, item;
    i16 key, index;

    clear_requester();
    print_string("Who wishes to use an item?");
    party_slot = prompt_cancel();
    if (party_slot == 0
        || (PARTY(party_slot).status & (ST_PARALYSED|ST_STONED|ST_DEAD|ST_EMPTY)))
        goto done;

    clear_requester();
    print_item_list(party_slot);
    print_string("\n\nUse item #(1-8)\n");
    g_text_row = 10;
    print_string("~\n    (CANCEL)");

    do {
        set_valid_choices(11, 11);
        set_valid_choices(1, 8);
        key = wait_for_input();
        clear_valid_choices();
        if (key >= '1' && key <= '8')
            index = key - '1';
        else if (key >= INPUT_MENU(2) && key <= INPUT_MENU(9))
            index = key - INPUT_MENU(2);
        else
            goto done;
        item = PARTY(party_slot).pItems[index];
    } while (item == 0);        /* an empty slot just asks again */

    if (ITEM_ID(item) == ITEMID_DORK_RING) {
        play_you_sample();
        maybe_break_item(index);
        clear_requester();
        pick_party_member(party_slot);
        print_line_delay(" uses an item with no effect...\n\n");
        goto done;
    }

    if ((item & ITEM_EQUIPPED)
        && ITEM_POWER(g_item_power_by_id[ITEM_ID(item)]) >= ITEM_POWER_SPELL
        && (item & ITEM_NOUSE_13) == 0
        && (item & ITEM_NOUSE_12) == 0) {

        g_spell_index = g_power_spell_id[ITEM_POWER(g_item_power_by_id[ITEM_ID(item)])];
        g_party_item_slot[party_slot] = (u8)index;
        g_random_target = g_spell_flags[g_spell_index] & 7;

        if (g_random_target < 4) {
            clear_requester();
            print_string("Use on:\n");
            if (prompt_member_number(g_random_target) == FALSE)
                goto done;
        }
        g_current_actor      = g_random_target;
        g_caster_slot        = (u8)party_slot;
        g_spell_caster_slot  = g_caster_slot;

        maybe_break_item(index);        /* before the effect: it can break on this use */
        clear_requester();
        pick_party_member(g_spell_caster_slot);

        if (g_spell_index < 0x4F || g_spell_index > 0x59) {
            if (g_spell_index == 0x5A || g_spell_index == 0x5B)
                print_string(" makes a light");
            else
                print_string(" casts a spell");
            dispatch_spell();
        } else {
            monster_breath_attack();    /* the summon and breath items say nothing */
        }
        if (g_spell_blocked != FALSE)
            return 0xFF;
        goto done;
    }

    clear_requester();
    print_line_delay("\nYou can't use that.");

done:
    clear_requester();
    return 0;
}

/* ================================================================ the shop */

/* Lists the inventory to the first empty slot, with the price Garth would pay --
 * get_item_price halved, the same figure sell_item hands over and identify_item
 * charges.
 */
i16 prompt_which_item(i16 party_slot)
{
    i16 i, key;
    u16 item;

    clear_valid_choices();
    clear_requester();
    print_string("\nWhich item:");

    for (i = 0; i < 8; i++) {
        print_char('\n');
        item = PARTY(party_slot).pItems[i];
        if (item == 0)
            break;
        print_item_entry(item, party_slot, 9);
        reset_text_x();
        g_text_col = 11;
        print_number(get_item_price(item) >> 1, 7);
    }
    if (i > 7)
        i = 7;

    set_valid_choices(2, i + 2);
    g_text_row = 10;
    print_string("~\n    (CANCEL)");
    set_valid_choices(11, 11);
    key = wait_for_input();
    clear_valid_choices();
    clear_requester();

    if (key >= '1' && key <= i + '1')
        return key - '1';
    if (key >= INPUT_MENU(2) && key <= i + INPUT_MENU(2))
        return key - INPUT_MENU(2);
    return -1;
}

/* Half price, no confirmation, and the id comes back so the caller can add it to
 * Garth's stock.
 */
i16 sell_item(u16 party_slot)
{
    i16 item_index = prompt_which_item(party_slot);
    u16 item;

    if (item_index == -1)
        return -1;
    item = PARTY(party_slot).pItems[item_index];
    if (item == 0)
        return -1;

    add_gold(party_slot, (u32)(get_item_price(item) >> 1));
    unequip_item(item_index, party_slot);
    PARTY(party_slot).pItems[item_index] = 0;
    compact_inventory(party_slot);
    redraw_status_area();
    return ITEM_ID(item);
}

/* The fee is what Garth would pay for it, and clearing bit 14 is the whole
 * transaction -- nothing about the item's behaviour ever depended on the flag.
 */
void identify_item(i16 party_slot)
{
    i16 item_index = prompt_which_item(party_slot);
    u32 fee;

    if (item_index == -1)
        return;

    if ((PARTY(party_slot).pItems[item_index] & ITEM_UNIDENTIFIED) == 0) {
        print_string("\nThat item is known already.");
        prompt_continue();
        return;
    }

    fee = (u32)(get_item_price(PARTY(party_slot).pItems[item_index]) >> 1);
    if (fee > PARTY(party_slot).dwGold) {
        print_string("\nYou don't have enough gold.");
        prompt_continue();
        return;
    }
    PARTY(party_slot).dwGold -= fee;
    PARTY(party_slot).pItems[item_index] &= ~ITEM_UNIDENTIFIED;
}

/* One line of Garth's stock list: the name nine columns wide, then the price --
 * unhalved here, because this is what the player pays.
 */
void show_item_line(i16 index, i32 list, i16 party_slot)
{
    u16 item = (u16)(u8)((const char *)list)[index];

    print_item_entry(item, party_slot, 9);
    reset_text_x();
    g_text_col = 11;
    print_number(get_item_price(item), 7);
}

/* The shop's window is g_saved_items, so it offers only what it holds, and the
 * list is rebuilt after every purchase.  0xFF is its infinity, matching the
 * saturation in garths_shoppe when an item is sold to it.
 */
i16 buy_item(i16 party_slot)
{
    char stock[128];
    i16 count, i, choice;
    u32 price;

    if (PARTY(party_slot).pItems[7] != 0) {
        clear_requester();
        print_line_delay("\nYour pockets are full.");
        return 0;
    }

    clear_input_flag();
    do {
        count = 0;
        for (i = 1; i < 0x80; i++)
            if (g_saved_items[i] != 0)
                stock[count++] = (char)i;

        do {
            choice = prompt_cancel_only(count, show_item_line,
                                        (i16)((u32)(i32)stock >> 16),
                                        (i16)(i32)stock, party_slot);
            if (choice == -1)
                return 0;
            clear_requester();
            price = (u32)get_item_price((u16)(u8)stock[choice]);
            if (PARTY(party_slot).dwGold < price) {
                print_line_delay("\nYou don't have enough gold.");
                return 0;       /* and out, rather than back to the list */
            }
            /* cannot fail: slot 7 was free when the list was built */
        } while (add_item_to_inventory(party_slot, (u16)(u8)stock[choice]) == FALSE);

        if (g_saved_items[(u8)stock[choice]] != 0xFF)
            g_saved_items[(u8)stock[choice]]--;
        PARTY(party_slot).dwGold -= price;
        reset_text_x();
        print_string("\nAnd may it serve you well.");
        scroll_delay(2);
    } while (PARTY(party_slot).pItems[7] == 0);

    return 0;
}

/* Two nested prompts: who is shopping, then what they want.  Done is tested before
 * the command table, which is why the five-line menu has four commands.
 */
void garths_shoppe(void)
{
    u16 party_slot;
    i16 key, sold;

    if (g_fNight) {
        clear_requester();
        print_string("\nThe shoppe is closed at night.");
        prompt_continue();
        clear_requester();
        return;
    }

    load_bpics(55 /* BPIC_GARTHS */);
    draw_picture_by_name("The Shoppe");

    for (;;) {
        do {
            clear_requester();
            print_string("Welcome to Garth's Equipment Shoppe, oh wealthy travellers!");
            print_string("\nWhich of you is interested in my fine wares?");
            g_text_row = 10;
            print_string("~\n     (EXIT)   ");
            set_valid_choices(11, 11);
            g_fMember_prompt = 1;
            key = wait_for_input();
            g_fMember_prompt = 0;
            clear_valid_choices();
            if (key == INPUT_MENU_12 || key == 'E') {
                clear_requester();
                return;
            }
        } while (key < '1' || key > '6');
        party_slot = key - '0';

        while ((PARTY(party_slot).status & ST_EMPTY) == 0) {
            clear_requester();
            print_string("Greetings, ");
            print_cast_list_entry(party_slot);
            print_string(". Would you like to:");
            g_text_row = 3;
            print_string("\nBuy an item.");
            print_string("\nSell an item.");
            print_string("\nIdentify item.");
            print_string("\nPool gold.");
            print_string("\nDone.");
            print_string("\n\nYou have: ");
            print_number(PARTY(party_slot).dwGold,
                         number_width(PARTY(party_slot).dwGold));
            print_string(" gold.");
            set_valid_choices(4, 8);
            g_fMember_prompt = 1;
            key = wait_for_input();
            g_fMember_prompt = 0;
            clear_valid_choices();

            if (key == 'D' || key == INPUT_MENU_9)
                break;

            switch (key) {
            case 'B': case INPUT_MENU(5):
                buy_item(party_slot);
                break;
            case 'S': case INPUT_MENU(6):
                sold = sell_item(party_slot);
                if (sold != 0 && sold != -1 && g_saved_items[sold] != 0xFF)
                    g_saved_items[sold]++;      /* into the ITEMS file, and so persistent */
                break;
            case 'I': case INPUT_MENU(7):
                identify_item(party_slot);
                break;
            case 'P': case INPUT_MENU(8):
                pool_gold(party_slot);
                break;
            case '1': case '2': case '3': case '4': case '5': case '6':
                view_character(key - '0');
                draw_picture_by_name("The Shoppe");
                load_bpics(55 /* BPIC_GARTHS */);
                break;
            default:
                break;          /* redraw the menu */
            }
        }
    }
}
