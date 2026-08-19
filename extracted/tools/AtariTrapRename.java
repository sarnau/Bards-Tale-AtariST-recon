//Prefix the chest-trap enumerators so they cannot collide with BT_FLOOR_TRAP.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;

public class AtariTrapRename extends GhidraScript {
    public void run() throws Exception {
        java.util.Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        ghidra.program.model.data.Enum e = null;
        while (it.hasNext()) {
            DataType d = it.next();
            if (d.getName().equals("BT_CHEST_TRAP")) e = (ghidra.program.model.data.Enum) d;
        }
        if (e == null) { println("BT_CHEST_TRAP not found"); return; }
        String[] nm = {"CHEST_TRAP_NONE","CHEST_POISON_NEEDLE","CHEST_BLADES","CHEST_DARTS",
                       "CHEST_GAS_CLOUD","CHEST_SHOCKER","CHEST_CRAZYCLOUD","CHEST_MINDTRAP"};
        String[] old = e.getNames();
        for (int i = 0; i < old.length; i++) e.remove(old[i]);
        for (int i = 0; i < nm.length; i++) e.add(nm[i], i);
        println("BT_CHEST_TRAP enumerators prefixed");
    }
}
