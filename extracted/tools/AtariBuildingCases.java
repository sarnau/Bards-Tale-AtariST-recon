//Name city_building_dispatch's case targets, its table, and the building codes.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;

public class AtariBuildingCases extends GhidraScript {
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
    void rename(long addr, String name) throws Exception {
        Address a = toAddr(addr);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getName().startsWith("switchdataD")) {
                ss[i].setName(name, SourceType.USER_DEFINED);
                println("  " + a + "  " + name);
            }
    }
    public void run() throws Exception {
        lab(0x21c9aL, "building_leave_city",
            "code 1 -- returns 0xFF, which city_cmd_forward reads as \"out of the city\".");
        lab(0x21d18L, "building_tavern",       "code 2 -- the tavern, which gets the row and column.");
        lab(0x21d2cL, "building_garths",       "code 3 -- Garth's Equipment Shoppe.");
        lab(0x21d36L, "building_temple",
            "code 4 -- a temple.  Redraws all five panels first, runs temple_healing, then\n"
          + "shows again whichever panels still have turns left, because the temple's picture\n"
          + "covers them.");
        lab(0x21dceL, "building_review_board", "code 5 -- the Review Board.");
        lab(0x21dd8L, "building_guardian_statue", "code 12 -- the guardian statue.");
        lab(0x21deaL, "building_iron_gate",       "code 13 -- the iron gate.");
        lab(0x21dfcL, "building_mad_god",         "code 14 -- the Mad God's temple.");
        lab(0x21e0eL, "building_sewer_entrance",  "code 15 -- down into the sewers.");
        lab(0x21e16L, "building_title",           "code 16 -- shows the title screen.");
        lab(0x21e1eL, "building_roscoes",         "code 17 -- Roscoe's Energy Emporium.");
        lab(0x21e26L, "building_kylearans_tower", "code 18 -- Kylearan's Tower.");
        lab(0x21e2eL, "building_harkyns_castle",  "code 19 -- Harkyn's Castle.");
        lab(0x21e36L, "building_mangars_tower",   "code 20 -- Mangar's Tower.");
        lab(0x21e3eL, "building_city_gate",
            "code 21 -- the city gate, which is always shut: it draws the picture and prints\n"
          + "g_msg_building_shut.");
        lab(0x21e6eL, "building_unknown",
            "codes 6 to 11, and anything past 21.\n\n"
          + "Prints \"I don't know. code == \" and the number.  Six of the twenty-one slots in\n"
          + "the table point here, so those codes were never used -- and a developer's message\n"
          + "for them shipped in the retail binary.");

        rename(0x2b5a4L, "jt_city_building_dispatch");
        rename(0x2b432L, "jt_apply_status_effect");
        rename(0x2b4f8L, "jt_speed_slider_dialog");
        rename(0x2b5f8L, "jt_get_tavern_name");
        rename(0x2b7a0L, "jt_load_dungeon_pics");
        rename(0x2b7b8L, "jt_spidergod_statue_special");

        EnumDataType e = new EnumDataType(new CategoryPath("/atari"), "BT_BUILDING", 1);
        String[] n = {"BUILDING_EXIT_CITY","BUILDING_TAVERN","BUILDING_GARTHS","BUILDING_TEMPLE",
                      "BUILDING_REVIEW_BOARD","BUILDING_UNUSED_6","BUILDING_UNUSED_7",
                      "BUILDING_UNUSED_8","BUILDING_UNUSED_9","BUILDING_UNUSED_10",
                      "BUILDING_UNUSED_11","BUILDING_GUARDIAN_STATUE","BUILDING_IRON_GATE",
                      "BUILDING_MAD_GOD","BUILDING_SEWER_ENTRANCE","BUILDING_TITLE",
                      "BUILDING_ROSCOES","BUILDING_KYLEARANS_TOWER","BUILDING_HARKYNS_CASTLE",
                      "BUILDING_MANGARS_TOWER","BUILDING_CITY_GATE"};
        for (int i = 0; i < n.length; i++) e.add(n[i], i + 1);
        e.setDescription("What stands on a city square: the top five bits of the g_city_map cell, "
            + "so the cell is (BT_BUILDING << 3) | flags and zero in those bits means open "
            + "street. Codes 6 to 11 are unused -- city_building_dispatch sends them to its "
            + "\"I don't know\" message.");
        currentProgram.getDataTypeManager().addDataType(e, DataTypeConflictHandler.REPLACE_HANDLER);
        println("  BT_BUILDING created");
    }
}
