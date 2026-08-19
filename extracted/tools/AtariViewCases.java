//Name view_character's switch targets -- the item sub-menu.
//Run AtariCaseComments.java and then AtariFixSwitch.java afterwards.
//Never delete symbols at a case target: the JumpTable override keeps its destinations there.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariViewCases extends GhidraScript {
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
        lab(0x10a02L, "view_item_trade",
            "'T' or menu line 5 -- hand the item to another member.");
        lab(0x10a16L, "view_item_drop",
            "'D' or menu line 6 -- unequip it, clear the slot, then compact_inventory so the\n"
          + "eight slots stay packed.");
        lab(0x10a64L, "view_item_toggle",
            "menu line 7 -- do whatever the third line says.\n\n"
          + "That line is drawn only when the class may use the item, and reads \"Equip the\n"
          + "item\" or \"Unequip the item\" depending on bit 15 of the inventory word.  So the\n"
          + "one menu line is a toggle: this re-checks the class mask, equips when bit 15 is\n"
          + "clear, and otherwise falls straight through into view_item_unequip.");
        lab(0x10ab6L, "view_item_unequip", "'U' -- unequip, whatever the menu is showing.");
        lab(0x10ac8L, "view_item_equip",
            "'E' -- equip, whatever the menu is showing.\n\n"
          + "The letters bypass the check that decides whether the third line is drawn at\n"
          + "all, so 'E' is accepted for an item the class may not use.  It is not a way\n"
          + "round the restriction: equip_item repeats the same g_class_item_mask &\n"
          + "g_item_class_mask test and simply does nothing.  The keypress is silently\n"
          + "ignored rather than refused.");
        lab(0x10adaL, "view_item_cancel",
            "'C' or menu line 12, the (CANCEL) line -- back to the item list with nothing\n"
          + "changed.");
        lab(0x109e0L, "view_item_menu_top",
            "The top of the item menu's input loop, and the table's default: every command\n"
          + "returns here, and so does any key not in the table.");
    }
}
