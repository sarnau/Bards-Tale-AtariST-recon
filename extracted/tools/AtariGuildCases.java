//Name adventurers_guild_menu's switch targets.
//After running this, re-run AtariFixSwitch.java: rewriting the JumpTable override is
//what makes the decompiler adopt these labels and comments inside the switch.
//Never delete symbols at a case target -- the override keeps its destinations there.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariGuildCases extends GhidraScript {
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
        lab(0x1a828L, "guild_cmd_add",
            "'A' or menu line 5 -- add members.  Keeps offering the character directory until\n"
          + "slot 6 is taken, so one command fills as many slots as are free; refuses with\n"
          + "\"No room to add new members.\" when the party is already full.");
        lab(0x1a832L, "guild_cmd_remove",
            "'R' or menu line 6 -- write a member back to disk and drop them from the party.");
        lab(0x1a83cL, "guild_cmd_create",  "'C' or menu line 7 -- roll a new character.");
        lab(0x1a846L, "guild_cmd_delete",  "'D' or menu line 8 -- delete a character from the disk.");
        lab(0x1a850L, "guild_cmd_save_party",
            "'S' or menu line 9 -- save the party under a name.  Refuses with \"There is no\n"
          + "party to save!\" when slot 1 is empty.");
        lab(0x1a9a6L, "guild_cmd_leave_game",
            "'L' or menu line 10 -- \"Leave the game?\".  On yes it saves slots 1 to 6 and\n"
          + "returns TRUE, which is what ends the program.");
        lab(0x1aa7eL, "guild_cmd_enter_city",
            "'E' or menu line 11 -- into Skara Brae.  Returns FALSE only if slot 1 holds\n"
          + "someone who is not dead, stoned, paralysed or empty; otherwise \"You must have a\n"
          + "party to enter the city.\"");
        lab(0x1aa32L, "guild_cmd_view_member",
            "'1'..'6' -- open that member's sheet, then redraw the guild title.");
        lab(0x1aabeL, "guild_cmd_toggle_sound",
            "'V' -- sound on or off.  Switching on restarts the bard's tune through\n"
          + "start_bard_song rather than play_song_tune, so the song's own state is rebuilt.");
        lab(0x1ab2cL, "guild_cmd_cast",    "'Z' -- cast a spell.  Not on the menu.");
        lab(0x1ab36L, "guild_cmd_reorder", "'N' -- change the marching order.  Not on the menu.");
        lab(0x1ab06L, "guild_cmd_encounter_unreachable",
            "INPUT_ENCOUNTER -- and it can never arrive.  wait_for_input only rolls an\n"
          + "encounter while g_fExploring is set, and that is raised solely by city_main_loop\n"
          + "and dungeon_loop around their own wait_for_input calls; the guild never sets it.\n"
          + "So this is dead code, and it reads like a test hook: it forces PICSET_SEWERS and\n"
          + "dungeon level 7 before calling combat_round, which would drop the deepest sewer\n"
          + "monsters on a party standing in the guild.");
        lab(0x1a7ccL, "guild_loop_top",
            "The top of the menu loop, and the table's default: every command that finishes\n"
          + "comes back here, and so does any key not in the table.");
    }
}
