//INPUT_ROW_TOP is just the letter S.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
public class AtariRenameInputS extends GhidraScript {
    public void run() throws Exception {
        java.util.Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext()) {
            DataType d = it.next();
            if (!d.getName().equals("BT_INPUT")) continue;
            ghidra.program.model.data.Enum e = (ghidra.program.model.data.Enum) d;
            long v = e.getValue("INPUT_ROW_TOP");
            e.remove("INPUT_ROW_TOP");
            e.add("INPUT_S", v, "the letter S. It means Sell at Garth's, Save at the guild, "
                + "Sorcerer in choose_spell_class and something different again in "
                + "mad_god_temple, review_board and spidergod_statue_special -- so it is named "
                + "for the key, not for any one of those.");
            println("INPUT_ROW_TOP -> INPUT_S (" + v + ")");
        }
    }
}
