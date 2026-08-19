//Name garths_shoppe's switch targets.
//After running this, re-run AtariFixSwitch.java: rewriting the JumpTable override is
//what makes the decompiler adopt these labels and comments inside the switch.
//Never delete symbols at a case target -- the override keeps its destinations there.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariGarthCases extends GhidraScript {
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
        lab(0x2277aL, "garth_cmd_buy",      "'B' or menu line 5 -- buy an item.");
        lab(0x2278aL, "garth_cmd_sell",
            "'S' or menu line 6 -- sell an item, and put it into Garth's stock.\n\n"
          + "sell_item returns the item id, and the shop's count for it goes up by one in\n"
          + "g_saved_items, saturating at 0xFF.  That array is the ITEMS file -- the same 128\n"
          + "bytes adventurers_guild_menu checksums and writes back, and whose checksum arms\n"
          + "g_fTamper_detected.  So Garth's stock is persistent: what one party sells, the\n"
          + "next can buy, and editing the file to stock yourself is exactly what that\n"
          + "checksum is there to catch.");
        lab(0x227ceL, "garth_cmd_identify",  "'I' or menu line 7 -- identify an item.");
        lab(0x227daL, "garth_cmd_pool_gold", "'P' or menu line 8 -- pool the party's gold on this member.");
        lab(0x227e6L, "garth_cmd_view_member",
            "'1'..'6' -- open that member's sheet, then redraw the shop picture and portrait.");
        lab(0x22622L, "garth_menu_top",
            "The top of the per-member menu, and the table's default.\n\n"
          + "Buy, Sell, Identify, Pool gold, Done are menu lines 5 to 9, but only the first\n"
          + "four are in the table: 'D' and menu line 9 are tested before the search and break\n"
          + "out of the loop.  Anything else lands here and the menu is simply drawn again.\n"
          + "The loop also ends if the chosen slot turns out to be empty.");
    }
}
