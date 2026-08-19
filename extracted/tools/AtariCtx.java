//Context for the remaining unnamed data.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;

public class AtariCtx extends GhidraScript {
    public void run() throws Exception {
        long[] tgt = {0x37756L,0x3c15eL,0x3c160L,0x3c164L,0x2cd8cL,0x2cd8eL};
        ReferenceManager rm = currentProgram.getReferenceManager();
        for (int i = 0; i < tgt.length; i++) {
            Address a = toAddr(tgt[i]);
            println("==== " + a);
            for (Reference r : rm.getReferencesTo(a)) {
                Function f = getFunctionContaining(r.getFromAddress());
                Instruction ins = getInstructionAt(r.getFromAddress());
                println("   " + r.getFromAddress() + "  " + (f == null ? "?" : f.getName())
                        + "   " + (ins == null ? "" : ins.toString()));
            }
            StringBuilder sb = new StringBuilder("   bytes:");
            for (int k = 0; k < 24; k++) { try { sb.append(String.format(" %02X", getByte(a.add(k)))); } catch (Exception ex) { sb.append(" ??"); } }
            println(sb.toString());
        }
    }
}
