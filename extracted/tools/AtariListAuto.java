//List data symbols with Ghidra's default PTR_/DAT_ style names.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;

public class AtariListAuto extends GhidraScript {
    public void run() throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        int n = 0;
        for (Symbol s : st.getAllSymbols(true)) {
            String nm = s.getName();
            if (!nm.startsWith("PTR_")) continue;
            if (s.getSymbolType() != SymbolType.LABEL) continue;
            Address a = s.getAddress();
            Data d = getDataAt(a);
            int refs = currentProgram.getReferenceManager().getReferenceCountTo(a);
            println(String.format("%s  %-28s %-16s refs=%d", a, nm,
                    d == null ? "-" : d.getDataType().getName(), refs));
            n++;
        }
        println("total PTR_ labels: " + n);
    }
}
