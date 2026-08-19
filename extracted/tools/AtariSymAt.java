//What symbols sit at a switch target?
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
public class AtariSymAt extends GhidraScript {
    public void run() throws Exception {
        long[] a = {0x26310L, 0x25fc8L, 0x25fc2L};
        for (int i = 0; i < a.length; i++) {
            Address ad = toAddr(a[i]);
            Symbol[] ss = currentProgram.getSymbolTable().getSymbols(ad);
            StringBuilder sb = new StringBuilder(ad + " : ");
            for (int k = 0; k < ss.length; k++)
                sb.append(ss[k].getName()).append("[").append(ss[k].getSource())
                  .append(ss[k].isPrimary() ? ",primary" : "").append("] ");
            println(sb.toString());
        }
    }
}
