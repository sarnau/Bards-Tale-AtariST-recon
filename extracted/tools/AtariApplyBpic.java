//Apply the 1-byte BT_BPIC to the byte tables that hold picture ids, and fix their sizes.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.CodeUnit;

public class AtariApplyBpic extends GhidraScript {
    DataType findDt(String n) {
        java.util.Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext()) { DataType d = it.next(); if (d.getName().equals(n)) return d; }
        return null;
    }
    void label(long addr, String name) throws Exception {
        Address a = toAddr(addr);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getSource() != SourceType.DEFAULT) ss[i].delete();
        st.createLabel(a, name, SourceType.USER_DEFINED);
    }
    void put(long addr, String name, DataType elem, int count, String plate) throws Exception {
        Address a = toAddr(addr);
        DataType dt = (count > 1) ? new ArrayDataType(elem, count, elem.getLength()) : elem;
        clearListing(a, a.add(dt.getLength() - 1));
        createData(a, dt);
        label(addr, name);
        if (plate != null) currentProgram.getListing().setComment(a, CodeUnit.PLATE_COMMENT, plate);
        println("  " + a + "  " + name + "  " + dt.getName());
    }
    public void run() throws Exception {
        DataType bpic = findDt("BT_BPIC");
        if (bpic == null || bpic.getLength() != 1) { println("BT_BPIC missing or not 1 byte"); return; }

        put(0x31ba8L, "g_city_bg_pic", bpic, 32,
            "The backdrop for a city cell that carries one, indexed by the cell's top five\n"
          + "bits.  BPIC_WARRIOR (0) means ordinary street, which is why load_city_background\n"
          + "returns FALSE on a zero entry and lets redraw_city_view draw tiles instead.");

        put(0x2dbb8L, "g_portrait_by_type", bpic, 128,
            "The portrait for a creature, as a BT_BPIC.  Monsters index it by monster type;\n"
          + "the party indexes it by the character's race, so both share one table.\n"
          + "show_party_picture feeds the result straight to load_bpics_wrapper, and\n"
          + "report_attack_damage feeds it on into g_pic_impersonal to choose the wording.");

        put(0x2dc38L, "g_pic_impersonal", new ByteDataType(), 52,
            "Whether a portrait is addressed as \"it\" rather than \"him\", indexed by BT_BPIC.\n"
          + "report_attack_damage picks g_damage_msg_ptrs[n] for a nonzero entry and\n"
          + "g_damage_msg_ptrs[n + 7] for a zero one -- \" and fries it for \" against\n"
          + "\" and fries him for \".  Party members reach the zero entries through their race\n"
          + "and so are always \"him\"; the thirteen 0xFF entries cover the class and interface\n"
          + "portraits, which never reach here.\n"
          + "Was declared byte[8]; it runs to g_damage_msg_ptrs, and is indexed by values up\n"
          + "to 50, so the real length is 52.");

        Address a = toAddr(0x2cd00L);
        clearListing(a, a.add(3));
        createData(a, new IntegerDataType());
        currentProgram.getListing().setComment(a, CodeUnit.PLATE_COMMENT,
            "The BT_BPIC currently on screen, kept so show_party_picture only reloads the\n"
          + "portrait when the monster in front actually changes.  A full longword: every\n"
          + "access is a move.l, so this is not the byte it was declared as.");
        println("  " + a + "  g_combat_picture  int (was byte)");
    }
}

