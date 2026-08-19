//Name dungeon_loop's switch targets.
//After running this, re-run AtariFixSwitch.java: rewriting the JumpTable override is
//what makes the decompiler adopt these labels and comments inside the switch.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariDungeonCases extends GhidraScript {
    void lab(long addr, String name, String cmt) throws Exception {
        Address a = toAddr(addr);
        /* Do NOT delete symbols here.  A JumpTable override records its destinations as
           symbols at the case targets; deleting them silently drops the switch and the
           function decompiles back to a stub. */
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        boolean have = false;
        for (int i = 0; i < ss.length; i++) if (ss[i].getName().equals(name)) have = true;
        if (!have) st.createLabel(a, name, SourceType.USER_DEFINED);
        currentProgram.getListing().setComment(a, CodeUnit.PRE_COMMENT, cmt);
        println("  " + a + "  " + name);
    }
    public void run() throws Exception {
        lab(0x25fc8L, "dungeon_cmd_view_member",
            "'1'..'6' -- open that member's sheet, unless the slot is empty.");
        lab(0x26026L, "dungeon_cmd_forward",
            "cursor up -- step one square the way the party faces.\n"
          + "Refuses while g_fApport_square is set, prints \"Ouch!!\" into a wall, and wraps\n"
          + "the maze: row or column 22 becomes 0 and -1 becomes 21.  Clears the per-square\n"
          + "state -- antimagic, regeneration, spinner, darkness, damage, phase door -- then\n"
          + "runs the new square's trigger.");
        lab(0x2624aL, "dungeon_cmd_turn_around",
            "cursor down -- turn 180 degrees, facing + FACE_SOUTH masked to two bits.");
        lab(0x262a0L, "dungeon_cmd_turn_right", "cursor right -- turn 90 degrees clockwise.");
        lab(0x262aaL, "dungeon_cmd_turn_left",  "cursor left -- turn 90 degrees anticlockwise.");
        lab(0x262b4L, "dungeon_cmd_cast",       "'C' -- cast a spell out of combat.");
        lab(0x262d6L, "dungeon_cmd_class_action",
            "F1..F6 -- the class action of that party slot: do_class_action(key - 0x3A)\n"
          + "turns the function key straight into a slot number.");
        lab(0x262f2L, "dungeon_cmd_attack_group",
            "'P' -- fight what is already standing there.  It sets g_scripted_fight before\n"
          + "entering combat_round, so bard_song_effect leaves the monster groups exactly as\n"
          + "they are instead of rolling a fresh encounter.");
        lab(0x262feL, "dungeon_cmd_reorder",    "'N' -- change the marching order.");
        lab(0x26308L, "dungeon_cmd_bard_song",  "'B' -- ask which bard plays, and which tune.");
        lab(0x26310L, "dungeon_cmd_ascend",
            "'A' -- go up.  Needs MC_FEATURE_HIGH on the square and levitation running;\n"
          + "without both it does nothing.  Bit 0 of g_maze_data[0x415] decides whether the\n"
          + "dungeon number goes up or down, so a level can be built either way round.");
        lab(0x2634cL, "dungeon_cmd_descend",
            "'D' -- go down.  Needs MC_FEATURE_LOW on the square.  Without levitation the\n"
          + "party takes damage_party_by_level on the way; reaching dungeon 0 leaves the\n"
          + "maze altogether.");
        lab(0x2639cL, "dungeon_cmd_use_item",   "'U' -- use an item.");
        lab(0x263a6L, "dungeon_cmd_pause",
            "'T' -- prints \"Pausing ! ! !\" and waits.  It raises g_fPause_upkeep for the\n"
          + "duration, which is what stops the clock and the light burning down while the\n"
          + "player is away.");
        lab(0x263d2L, "dungeon_cmd_toggle_sound",
            "'V' -- sound on or off.  Turning it back on restarts the bard's tune if one was\n"
          + "playing; turning it off waits for the driver first, so a note is never left\n"
          + "sounding on the PSG.");
        lab(0x2641aL, "dungeon_cmd_encounter",
            "INPUT_ENCOUNTER -- a random fight, from wait_for_input's per-tick roll.  Clears\n"
          + "both g_scripted_fight and g_fixed_encounter so the groups are rolled fresh.");
        lab(0x26444L, "dungeon_cmd_wandering_offer",
            "INPUT_ENCOUNTER_ALT -- \"A wandering creature offers to join you\".  Rolls one\n"
          + "monster of the level's type range, then: (E) or menu 12 sends it away, (F) or\n"
          + "the last menu line fights it with g_fixed_encounter set, and (A) or the line\n"
          + "above accepts -- which rolls its hit points and race attributes into party slot\n"
          + "0's character record.");
        lab(0x25f38L, "dungeon_cmd_ignored",
            "The table's default: anything not listed above just goes back for another key.\n"
          + "Reached by exhausting the search, not by matching the final entry's key.");
    }
}
