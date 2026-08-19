//Where is 0x53 compared as an input code?
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.scalar.Scalar;
public class AtariFind53 extends GhidraScript {
    public void run() throws Exception {
        InstructionIterator ii = currentProgram.getListing().getInstructions(true);
        while (ii.hasNext()) {
            Instruction ins = ii.next();
            String m = ins.getMnemonicString();
            if (!m.startsWith("cmp") && !m.startsWith("sub")) continue;
            for (int op = 0; op < ins.getNumOperands(); op++) {
                Object[] o = ins.getOpObjects(op);
                for (int k = 0; k < o.length; k++)
                    if (o[k] instanceof Scalar && ((Scalar) o[k]).getUnsignedValue() == 0x53) {
                        Function f = getFunctionContaining(ins.getAddress());
                        println(ins.getAddress() + "  " + (f == null ? "?" : f.getName()) + "  " + ins);
                    }
            }
        }
    }
}
