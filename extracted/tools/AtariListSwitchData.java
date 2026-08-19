//All Ghidra-recognised dense jump tables.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
public class AtariListSwitchData extends GhidraScript {
    public void run() throws Exception {
        for (Symbol s : currentProgram.getSymbolTable().getAllSymbols(true)) {
            if (!s.getName().startsWith("switchdataD")) continue;
            Address a = s.getAddress();
            Data d = getDataAt(a);
            StringBuilder sb = new StringBuilder(a + "  " + s.getName() + "  "
                + (d == null ? "?" : d.getDataType().getName()));
            for (Reference r : currentProgram.getReferenceManager().getReferencesTo(a)) {
                Function f = getFunctionContaining(r.getFromAddress());
                sb.append("   from ").append(r.getFromAddress())
                  .append(" in ").append(f == null ? "?" : f.getName());
            }
            println(sb.toString());
        }
    }
}
