//Map each building code to its block and the function it calls.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
public class AtariCbdMap extends GhidraScript {
    public void run() throws Exception {
        for (int i = 0; i < 21; i++) {
            long t = getInt(toAddr(0x2b5a4L + i * 4L)) & 0xFFFFFFFFL;
            Address a = toAddr(t);
            StringBuilder sb = new StringBuilder(String.format("code %2d  %s : ", i + 1, a));
            Address p = a;
            for (int k = 0; k < 4; k++) {
                Instruction ins = getInstructionAt(p);
                if (ins == null) break;
                String s = ins.toString();
                if (ins.getMnemonicString().startsWith("jsr")) {
                    Function f = getFunctionAt(ins.getFlows()[0]);
                    if (f != null) s = "jsr " + f.getName();
                }
                sb.append(s).append(" | ");
                p = p.add(ins.getLength());
            }
            println(sb.toString());
        }
    }
}
