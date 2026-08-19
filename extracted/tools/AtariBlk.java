//Dump specific blocks with call names and strings.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.scalar.Scalar;
public class AtariBlk extends GhidraScript {
    String str(long a) {
        try { StringBuilder sb = new StringBuilder();
            for (int k = 0; k < 60; k++) { byte b = getByte(toAddr(a + k)); if (b == 0) break;
                sb.append((b >= 32 && b < 127) ? (char) b : '.'); }
            return sb.toString(); } catch (Exception e) { return ""; }
    }
    public void run() throws Exception {
        long[] blocks = {0x28c58L, 0x29932L, 0x2993eL, 0x299aeL, 0x29b04L, 0x282d6L, 0x282e0L};
        for (int i = 0; i < blocks.length; i++) {
            println("======== " + toAddr(blocks[i]));
            Address p = toAddr(blocks[i]);
            for (int k = 0; k < 22; k++) {
                Instruction ins = getInstructionAt(p);
                if (ins == null) break;
                String s = ins.toString();
                if (ins.getMnemonicString().startsWith("jsr") && ins.getFlows().length > 0) {
                    Function f = getFunctionAt(ins.getFlows()[0]);
                    if (f != null) s = "jsr " + f.getName();
                }
                String extra = "";
                for (int op = 0; op < ins.getNumOperands(); op++)
                    for (Object o : ins.getOpObjects(op))
                        if (o instanceof Scalar) {
                            long v = ((Scalar) o).getUnsignedValue();
                            if (v > 0x30000L && v < 0x36000L) extra = "   \"" + str(v) + "\"";
                        }
                println("   " + p + "  " + s + extra);
                p = p.add(ins.getLength());
            }
        }
    }
}
