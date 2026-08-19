//Disassembly around specific reference sites.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;

public class AtariSite extends GhidraScript {
    public void run() throws Exception {
        long[] sites = {0x23c92L, 0x232d4L};
        for (int i = 0; i < sites.length; i++) {
            Address a = toAddr(sites[i]);
            println("======== " + a + "  " + getFunctionContaining(a));
            Address p = a;
            for (int k = 0; k < 22; k++) {
                Instruction pr = getInstructionBefore(p);
                if (pr == null) break;
                p = pr.getAddress();
            }
            for (int k = 0; k < 26; k++) {
                Instruction ins = getInstructionAt(p);
                if (ins == null) break;
                println((p.equals(a) ? " >> " : "    ") + p + "  " + ins.toString());
                p = p.add(ins.getLength());
            }
        }
    }
}
