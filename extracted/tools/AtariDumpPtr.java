//Dump PTR_ arrays' contents plus xrefs.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;

public class AtariDumpPtr extends GhidraScript {
    public void run() throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        for (Symbol s : st.getAllSymbols(true)) {
            String nm = s.getName();
            if (!nm.startsWith("PTR_") || s.getSymbolType() != SymbolType.LABEL) continue;
            Address a = s.getAddress();
            println("==== " + nm);
            for (Reference r : currentProgram.getReferenceManager().getReferencesTo(a)) {
                Function f = getFunctionContaining(r.getFromAddress());
                println("   from " + r.getFromAddress() + " in " + (f==null?"?":f.getName()));
            }
            Data d = getDataAt(a);
            int n = (d != null && d.isArray()) ? d.getNumComponents() : 1;
            for (int i = 0; i < n && i < 24; i++) {
                Address pa = a.add(i*4L);
                long v = getInt(pa) & 0xFFFFFFFFL;
                String txt = "";
                try {
                    Address t = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(v);
                    StringBuilder sb = new StringBuilder();
                    for (int k = 0; k < 60; k++) {
                        byte b = getByte(t.add(k));
                        if (b == 0) break;
                        sb.append((b >= 32 && b < 127) ? (char)b : '.');
                    }
                    txt = sb.toString();
                } catch (Exception e) { txt = "<?>"; }
                println(String.format("   [%2d] %08X  \"%s\"", i, v, txt));
            }
        }
    }
}
