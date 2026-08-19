//Name the remaining PTR_ globals.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;

public class AtariNamePtrs extends GhidraScript {

    void label(long addr, String name) throws Exception {
        Address a = toAddr(addr);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getSource() != SourceType.DEFAULT) ss[i].delete();
        st.createLabel(a, name, SourceType.USER_DEFINED);
        println("  " + a + "  " + name);
    }

    void typed(long addr, String name, DataType elem, int count) throws Exception {
        Address a = toAddr(addr);
        DataType dt = (count > 1) ? new ArrayDataType(elem, count, elem.getLength()) : elem;
        clearListing(a, a.add(dt.getLength() - 1));
        createData(a, dt);
        label(addr, name);
    }

    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        DataType cp = dtm.getPointer(new CharDataType());
        DataType matk = null;
        DataType trap = null;
        java.util.Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) {
            DataType d = it.next();
            if (d.getName().equals("BT_MONSTER_ATTACK")) matk = d;
            if (d.getName().equals("BT_TRAP")) trap = d;
        }

        typed(0x2db18L, "g_apszMelee_verbs",      cp, 16);
        typed(0x2db58L, "g_apszAttack_effects",   cp, 8);
        typed(0x2db78L, "g_apszEncounter_intros", cp, 4);
        typed(0x2dcd0L, "g_apszCompass_names",    cp, 4);
        typed(0x2f1a6L, "g_apszDisk_names",       cp, 2);
        typed(0x2f558L, "g_apszTrap_names",       cp, 8);
        typed(0x30018L, "g_apszStreet_names",     cp, 20);
        typed(0x30068L, "g_apszFacing_names",     cp, 4);
        typed(0x3019eL, "g_apszBarkeep_hints",    cp, 6);
        typed(0x30392L, "g_apszCredits",          cp, 9);
        typed(0x3303eL, "g_apszSpidergod_words",  cp, 7);
        typed(0x2f528L, "g_trap_effect", matk != null ? matk : (DataType) new ByteDataType(), 8);
        label(0x2b4e8L, "jt_list_scroll");

        if (trap != null) {
            ghidra.program.model.data.Enum e = (ghidra.program.model.data.Enum) trap;
            String[] old = e.getNames();
            for (int i = 0; i < old.length; i++) e.remove(old[i]);
            String[] nm = {"TRAP_NONE","TRAP_POISON_NEEDLE","TRAP_BLADES","TRAP_DARTS",
                           "TRAP_GAS_CLOUD","TRAP_SHOCKER","TRAP_CRAZYCLOUD","TRAP_MINDTRAP"};
            for (int i = 0; i < nm.length; i++) e.add(nm[i], i);
            println("BT_TRAP renamed");
        }

        EnumDataType ws = new EnumDataType(new CategoryPath("/atari"), "BT_WALK_STEP", 2);
        ws.add("WALK_SETTLED", 0);
        ws.add("WALK_QUARTER", 1);
        ws.add("WALK_HALF", 2);
        ws.add("WALK_THREE_QUARTER", 3);
        dtm.addDataType(ws, DataTypeConflictHandler.REPLACE_HANDLER);
        println("BT_WALK_STEP created");
    }
}
