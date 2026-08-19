// Correct the string tables.
//
// These were wrongly typed as flat char[N] blobs. Each is really a
// char *[N] pointer table plus N individual NUL-terminated strings.
// This clears the blobs, defines a TerminatedCString per entry, types and
// labels the pointer tables, and marks both the tables and the strings
// constant (none are ever written).
//
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Data;
import ghidra.program.model.symbol.SourceType;

public class AtariFixStringTables extends GhidraScript {

    // pointer table addr, entry count, label, blob start, blob end
    private static final Object[][] T = {
        {0x2cf76L, 128, "g_item_name_ptrs",      0x2e30aL, 0x2e855L},
        {0x2e1b6L,  57, "g_spell_name_ptrs",     0x2edc3L, 0x2f094L},
        {0x2d176L,  10, "g_item_type_name_ptrs", 0x2e855L, 0x2e89eL},
        {0x2b88aL,   7, "g_race_name_ptrs",      0x2ba91L, 0x2bac0L},
        {0x2d19eL,  10, "g_class_name_ptrs",     0x2e89eL, 0x2e8e7L},
    };

    public void run() throws Exception {
        DataType charPtr = new PointerDataType(CharDataType.dataType, 4);
        int tables = 0, strings = 0;
        for (Object[] t : T) {
            Address tab = toAddr((Long) t[0]);
            int n = (Integer) t[1];
            String name = (String) t[2];
            Address lo = toAddr((Long) t[3]), hi = toAddr((Long) t[4]);

            // 1. the pointer table
            clearListing(tab, tab.add(n * 4L - 1));
            Data d = createData(tab, new ArrayDataType(charPtr, n, 4));
            createLabel(tab, name, true);
            MutabilitySettingsDefinition.DEF.setChoice(d, MutabilitySettingsDefinition.CONSTANT);

            // 2. the strings it points at -- one TerminatedCString each
            clearListing(lo, hi.subtract(1));
            Address a = lo;
            int cnt = 0;
            while (a.compareTo(hi) < 0) {
                Data s;
                try {
                    s = createData(a, TerminatedStringDataType.dataType);
                } catch (Exception e) {
                    break;
                }
                MutabilitySettingsDefinition.DEF.setChoice(s,
                        MutabilitySettingsDefinition.CONSTANT);
                a = a.add(s.getLength());
                cnt++;
            }
            println(String.format("  %-24s table %s [%d]   strings %s..%s = %d",
                    name, tab, n, lo, hi, cnt));
            tables++;
            strings += cnt;
            if (cnt != n)
                println(String.format("     NOTE: %d strings for %d pointers (shared entries)",
                        cnt, n));
        }
        println("");
        println("pointer tables: " + tables + "   strings defined: " + strings);
    }
}
