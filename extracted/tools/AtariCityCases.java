//Name city_main_loop's switch targets.  Never delete symbols at a case target -- a
//JumpTable override keeps its destination list there.
//After running this, re-run AtariFixSwitch.java: rewriting the JumpTable override is
//what makes the decompiler adopt these labels and comments inside the switch.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariCityCases extends GhidraScript {
    void lab(long addr, String name, String cmt) throws Exception {
        Address a = toAddr(addr);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        boolean have = false;
        for (int i = 0; i < ss.length; i++) if (ss[i].getName().equals(name)) have = true;
        if (!have) st.createLabel(a, name, SourceType.USER_DEFINED);
        if (cmt != null) currentProgram.getListing().setComment(a, CodeUnit.PRE_COMMENT, cmt);
        println("  " + a + "  " + name);
    }
    public void run() throws Exception {
        lab(0x2182aL, "city_cmd_view_member",
            "'1'..'6' -- open that member's sheet, unless the slot is empty.");
        lab(0x21882L, "city_cmd_forward",
            "cursor up -- step one square.  Unlike the dungeon this is where buildings are\n"
          + "entered: a zero cell in g_city_map is open street and the party simply moves,\n"
          + "anything else goes to city_building_dispatch, whose result decides whether the\n"
          + "party ends up inside (1, move in), bounced back the way it came (2, facing + 2),\n"
          + "or out of the city entirely (>2).\n"
          + "One square is special-cased: stepping to row 27, column 25 puts the party at row\n"
          + "22 instead.");
        lab(0x219f2L, "city_cmd_turn_around", "cursor down -- turn 180 degrees.");
        lab(0x21a0aL, "city_cmd_turn_right",  "cursor right -- turn 90 degrees clockwise.");
        lab(0x21a14L, "city_cmd_turn_left",   "cursor left -- turn 90 degrees anticlockwise.");
        lab(0x21a1eL, "city_cmd_cast",        "'C' -- cast a spell.");
        lab(0x21a36L, "city_cmd_class_action",
            "F1..F6 -- the class action of that party slot, do_class_action(key - 0x3A).");
        lab(0x21a4aL, "city_cmd_attack_group",
            "'P' -- fight what is already there, with g_scripted_fight set so the groups are\n"
          + "not rolled again.");
        lab(0x21a70L, "city_cmd_reorder",     "'N' -- change the marching order.");
        lab(0x21a7aL, "city_cmd_bard_song",   "'B' -- ask which bard plays, and which tune.");
        lab(0x21a8cL, "city_cmd_use_item",    "'U' -- use an item.");
        lab(0x21a96L, "city_cmd_pause",
            "'T' -- \"Pausing ! ! !\", holding g_fPause_upkeep so the clock and the light do\n"
          + "not run down while the player is away.");
        lab(0x21ac2L, "city_cmd_where_am_i",
            "'?' -- where the party is standing.  Prints the street name from\n"
          + "g_apszStreet_names[g_city_map2[row * 30 + col]], the direction from\n"
          + "g_apszFacing_names[g_city_facing], and the hour as a phrase through\n"
          + "g_hour_phrase into g_apszTime_of_day.  The dungeon has no equivalent.");
        lab(0x21bc8L, "city_cmd_toggle_sound",
            "'V' -- sound on or off; restarts the bard's tune when switched back on, and\n"
          + "waits for the driver before switching off.");
        lab(0x21c10L, "city_cmd_encounter",
            "INPUT_ENCOUNTER -- a random fight from wait_for_input's per-tick roll, with both\n"
          + "g_scripted_fight and g_fixed_encounter cleared so the groups are rolled fresh.");
        lab(0x217e4L, "city_loop_top",
            "The top of the input loop, and the table's default: every command that finishes\n"
          + "comes back here, and so does any key not in the table.");

        /* the same label in dungeon_loop is the loop top too, not just \"ignored\" */
        Address d = toAddr(0x25f38L);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(d);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getName().equals("dungeon_cmd_ignored")) {
                ss[i].setName("dungeon_loop_top", SourceType.USER_DEFINED);
                println("  renamed dungeon_cmd_ignored -> dungeon_loop_top");
            }
        currentProgram.getListing().setComment(d, CodeUnit.PRE_COMMENT,
            "The top of the input loop, and the table's default: every command that finishes\n"
          + "comes back here, and so does any key not in the table.");
    }
}
