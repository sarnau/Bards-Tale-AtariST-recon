//Add the class-portrait entries to BT_BPIC.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import java.util.*;

public class AtariAddEnumValues extends GhidraScript {
    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        ghidra.program.model.data.Enum e = null;
        java.util.Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) { DataType c = it.next();
            if (c.getName().equals("BT_BPIC") && c instanceof ghidra.program.model.data.Enum) {
                e = (ghidra.program.model.data.Enum) c; break; } }
        if (e == null) { println("BT_BPIC not found"); return; }
        String[][] v = {
            {"0","BPIC_WARRIOR"},  {"1","BPIC_PALADIN"},  {"2","BPIC_ROGUE"},
            {"3","BPIC_BARD"},     {"4","BPIC_HUNTER"},   {"5","BPIC_MONK"},
            {"6","BPIC_CONJURER"}, {"7","BPIC_MAGICIAN"}, {"8","BPIC_SORCERER"},
            {"9","BPIC_WIZARD"},
        };
        int added = 0;
        for (String[] r : v) {
            long val = Long.parseLong(r[0]);
            String cur = null;
            try { cur = e.getName(val); } catch (Exception ignore) {}
            if (cur != null) { println("  " + val + " already present as " + cur); continue; }
            e.add(r[1], val, "class portrait; same numbering as BT_CLASS");
            added++;
        }
        println("added " + added + "; BT_BPIC now has " + e.getCount() + " entries");
    }
}
