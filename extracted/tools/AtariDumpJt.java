//Dump one switch table with key names.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
public class AtariDumpJt extends GhidraScript {
    public void run() throws Exception {
        ghidra.program.model.data.Enum in = null;
        java.util.Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext()) { DataType d = it.next();
            if (d.getName().equals("BT_INPUT") && d instanceof ghidra.program.model.data.Enum)
                in = (ghidra.program.model.data.Enum) d; }
        long base = 0x2b508L; int n = 26;
        for (int i = 0; i < n; i++) {
            int key = getShort(toAddr(base + i * 6L)) & 0xFFFF;
            long dst = getInt(toAddr(base + i * 6L + 2)) & 0xFFFFFFFFL;
            String nm = "";
            if (in != null) { String[] ns = in.getNames();
                for (int k = 0; k < ns.length; k++) if (in.getValue(ns[k]) == key) nm = ns[k]; }
            if (nm.isEmpty() && key >= 0x21 && key < 0x7F) nm = "'" + (char) key + "'";
            println(String.format("%2d  %04X %-20s -> %06X%s", i, key, nm, dst, i == n - 1 ? "   (default)" : ""));
        }
    }
}
