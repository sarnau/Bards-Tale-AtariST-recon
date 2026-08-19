//Everything in the data areas that still has no name of ours.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.util.*;

public class AtariListUnnamed extends GhidraScript {
    public void run() throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        Map<String,Integer> kinds = new TreeMap<>();
        List<String> rows = new ArrayList<>();
        for (Symbol s : st.getAllSymbols(true)) {
            if (s.getSymbolType() != SymbolType.LABEL) continue;
            String n = s.getName();
            boolean auto = n.startsWith("DAT_") || n.startsWith("PTR_") || n.startsWith("UNK_")
                        || n.startsWith("BYTE_") || n.startsWith("WORD_") || n.startsWith("DWORD_")
                        || n.startsWith("SHORT_") || n.startsWith("LONG_") || n.startsWith("ARRAY_")
                        ;
            if (!auto) continue;
            String k = n.substring(0, Math.min(n.indexOf('_') + 1, n.length()));
            kinds.merge(k, 1, Integer::sum);
            Address a = s.getAddress();
            Data d = getDataAt(a);
            int refs = currentProgram.getReferenceManager().getReferenceCountTo(a);
            Function f = getFunctionContaining(a);
            if (rows.size() < 120)
                rows.add(String.format("%s  %-26s %-14s refs=%-3d %s", a, n,
                    d == null ? "-" : d.getDataType().getName(), refs,
                    f == null ? "" : "in " + f.getName()));
        }
        for (String r : rows) println(r);
        println("---- by prefix: " + kinds);

        /* referenced addresses in DATA/BSS with no symbol at all */
        int nosym = 0;
        List<String> bare = new ArrayList<>();
        ReferenceManager rm = currentProgram.getReferenceManager();
        AddressIterator ai = rm.getReferenceDestinationIterator(currentProgram.getMemory(), true);
        while (ai.hasNext()) {
            Address a = ai.next();
            long o = a.getOffset();
            if (o < 0x2b3f6L || o > 0x3c2eaL) continue;
            if (st.getPrimarySymbol(a) != null) continue;
            nosym++;
            if (bare.size() < 40) {
                Data d = getDataAt(a);
                bare.add(String.format("%s  refs=%d  %s", a, rm.getReferenceCountTo(a),
                         d == null ? "no data" : d.getDataType().getName()));
            }
        }
        for (String b : bare) println("  bare " + b);
        println("---- referenced but unnamed in DATA/BSS: " + nosym);
    }
}
