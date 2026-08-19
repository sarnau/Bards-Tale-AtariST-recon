//List referenced addresses below 0x800 with their referrers.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.listing.*;
import java.util.*;

public class AtariListLowRefs extends GhidraScript {
    public void run() throws Exception {
        ReferenceManager rm = currentProgram.getReferenceManager();
        TreeMap<Long,Set<String>> hits = new TreeMap<>();
        AddressIterator it = rm.getReferenceDestinationIterator(
            currentProgram.getAddressFactory().getAddressSet(toAddr(0), toAddr(0x7ff)), true);
        while (it.hasNext()) {
            Address d = it.next();
            Set<String> src = new TreeSet<>();
            for (Reference r : rm.getReferencesTo(d)) {
                Function f = getFunctionContaining(r.getFromAddress());
                src.add(f == null ? r.getFromAddress().toString() : f.getName());
            }
            hits.put(d.getOffset(), src);
        }
        println("referenced addresses below 0x800: " + hits.size());
        for (Map.Entry<Long,Set<String>> e : hits.entrySet()) {
            Symbol s = getSymbolAt(toAddr(e.getKey()));
            println(String.format("0x%03X  %-24s %s", e.getKey(),
                    s == null ? "-" : s.getName(), e.getValue()));
        }
    }
}
