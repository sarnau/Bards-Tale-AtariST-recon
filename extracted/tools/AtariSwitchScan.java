//Every SWITCH_16BIT_VAL table, its entries, and the indirect jump it feeds.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.*;

public class AtariSwitchScan extends GhidraScript {
    public void run() throws Exception {
        DataIterator di = currentProgram.getListing().getDefinedData(true);
        while (di.hasNext()) {
            Data d = di.next();
            String tn = d.getDataType().getName();
            if (!tn.startsWith("SWITCH_16BIT_VAL[")) continue;
            Address a = d.getAddress();
            int n = d.getNumComponents();
            println("==== " + a + "  " + tn + "  entries=" + n);
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < n; i++) {
                int key = getShort(a.add(i * 6L)) & 0xFFFF;
                long dst = getInt(a.add(i * 6L + 2)) & 0xFFFFFFFFL;
                sb.append(String.format("%04X->%06X  ", key, dst));
            }
            println("   " + sb);
            /* who reads it, and where the jmp is */
            for (Reference r : currentProgram.getReferenceManager().getReferencesTo(a)) {
                Function f = getFunctionContaining(r.getFromAddress());
                println("   read at " + r.getFromAddress() + " in " + (f == null ? "?" : f.getName()));
                Address p = r.getFromAddress();
                for (int k = 0; k < 12; k++) {
                    Instruction ins = getInstructionAt(p);
                    if (ins == null) break;
                    if (ins.getMnemonicString().startsWith("jmp")) {
                        println("     jmp at " + p + " : " + ins);
                        break;
                    }
                    p = p.add(ins.getLength());
                }
            }
        }
    }
}
