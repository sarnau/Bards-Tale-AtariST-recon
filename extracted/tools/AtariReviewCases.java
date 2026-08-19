//Name review_board's switch targets, and fix g_advance_cost, which is the spell price.
//Run AtariCaseComments.java and then AtariFixSwitch.java afterwards.
//Never delete symbols at a case target: the JumpTable override keeps its destinations there.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariReviewCases extends GhidraScript {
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
        lab(0x241c2L, "review_cmd_advance",
            "menu line 1 or 'A' -- Advancement.  \"The Guild leaders prepare to weigh thy\n"
          + "merits.\"  Picks a member, then restore_level_xp.");
        lab(0x23bbcL, "review_cmd_learn_spells",
            "menu line 2 or 'S' -- Spell Acquiring.  \"Who seeks knowledge of the mystic\n"
          + "arts?\"  Quotes the next spell level's price from g_spell_level_cost and takes\n"
          + "the gold if the player agrees.");
        lab(0x23db0L, "review_cmd_change_class",
            "menu line 3 or 'C' -- Class Change.  \"Which mage seeks to change his class?\"");
        lab(0x23a96L, "review_cmd_exit",
            "'E' or menu line 12, the (EXIT) line -- leave, returning 0.  The same code is\n"
          + "the tail of the closed-for-the-evening path.");
        lab(0x23adaL, "review_menu_top",
            "The top of the menu loop, and the table's default.\n\n"
          + "Note what the loop does to a mouse click before searching: a click on one of the\n"
          + "three menu rows is folded to 1, 2 or 3 by subtracting the first row and\n"
          + "INPUT_ENCOUNTER_ALT.  That is why this table holds both letters and the bare\n"
          + "values 1, 2 and 3 -- they are line numbers, not keys.  '1'..'6' never reach the\n"
          + "table at all; they are handled earlier and open a member's sheet.");

        /* g_advance_cost is the price of a spell level, not of a character level */
        Address g = toAddr(0x2e0f2L);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(g);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getName().equals("g_advance_cost")) {
                ss[i].setName("g_spell_level_cost", SourceType.USER_DEFINED);
                println("  g_advance_cost -> g_spell_level_cost");
            }
        currentProgram.getListing().setComment(g, CodeUnit.PLATE_COMMENT,
            "What the Spell Sages charge for the next spell level, indexed by the level being\n"
          + "bought: 0, 0, 1000, 2000, 4000, 7000, 10000, 20000 gold.\n\n"
          + "review_cmd_learn_spells prints the member's name, \" spell level \", the level,\n"
          + "\" will cost thee \", this, \" in gold. \".  It was named g_advance_cost here on\n"
          + "the strength of the last two strings alone; the one before them says the level is\n"
          + "a spell level, and the code that reads it is inside the Spell Acquiring branch,\n"
          + "not Advancement.  Advancement is free -- review_cmd_advance only calls\n"
          + "restore_level_xp.");
    }
}
