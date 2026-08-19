//Access widths for a few globals.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import java.util.*;

public class AtariWidths extends GhidraScript {
    public void run() throws Exception {
        long[] tgt = {0x2cd3eL, 0x2cd40L, 0x2cd42L, 0x2cd44L, 0x2cd46L, 0x2cd48L};
        ReferenceManager rm = currentProgram.getReferenceManager();
        for (int i = 0; i < tgt.length; i++) {
            Address a = toAddr(tgt[i]);
            Map<String,Integer> w = new TreeMap<>();
            for (Reference r : rm.getReferencesTo(a)) {
                Instruction ins = getInstructionAt(r.getFromAddress());
                if (ins == null) continue;
                String m = ins.getMnemonicString();
                w.merge(m, 1, Integer::sum);
            }
            println(a + "  " + w);
        }
    }
}
