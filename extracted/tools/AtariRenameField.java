//Rename a BT_CHARACTER field.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;

public class AtariRenameField extends GhidraScript {
    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        Structure st = null;
        java.util.Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) { DataType c = it.next();
            if (c.getName().equals("BT_CHARACTER") && c instanceof Structure) {
                st = (Structure) c; break; } }
        if (st == null) { println("BT_CHARACTER not found"); return; }
        for (DataTypeComponent dc : st.getDefinedComponents()) {
            if ("wUnk_5c".equals(dc.getFieldName())) {
                dc.setFieldName("wBattles");
                dc.setComment("battles survived; award_treasure_and_xp increments it, "
                            + "roll_combat_initiative uses it >> 9 as an initiative bonus");
                println("renamed at offset " + dc.getOffset());
            }
        }
    }
}
