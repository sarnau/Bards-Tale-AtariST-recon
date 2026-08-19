//Every switch case gets a comment naming the real key, because the case label the
//decompiler prints is the jump target address, not the value that selects it.
//Idempotent: re-run after any AtariFixSwitch or case-naming pass.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.symbol.*;
import java.util.*;

public class AtariCaseComments extends GhidraScript {
    static final String MARK = "The case labels below are jump target addresses, not the values that select them.";
    ghidra.program.model.data.Enum input;

    /* A printable key is shown as the character.  The BT_INPUT names for plain letters
       say what the letter meant in one menu and mislead in every other, so the letter
       comes first and the enum name only when there is no character to show. */
    String keyName(int v) {
        if (v >= 0x21 && v < 0x7F) return "'" + (char) v + "'";
        if (input != null) {
            String[] ns = input.getNames();
            for (int i = 0; i < ns.length; i++)
                if (input.getValue(ns[i]) == v) return ns[i];
        }
        return String.format("0x%X", v);
    }
    /* wrap a key list so a long one does not run off the plate comment */
    String wrap(List<String> keys, String indent) {
        StringBuilder sb = new StringBuilder();
        int col = 0;
        for (int i = 0; i < keys.size(); i++) {
            String k = keys.get(i) + (i < keys.size() - 1 ? ", " : "");
            if (col > 0 && col + k.length() > 46) { sb.append("\n").append(indent); col = 0; }
            sb.append(k); col += k.length();
        }
        return sb.toString();
    }
    String labelAt(Address a) {
        Symbol[] ss = currentProgram.getSymbolTable().getSymbols(a);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getSource() == SourceType.USER_DEFINED
                && ss[i].getParentNamespace().isGlobal()) return ss[i].getName();
        return null;
    }
    /* keep any description already written, drop a previous key line */
    String merge(String head, String old) {
        if (old == null || old.isEmpty()) return head;
        StringBuilder sb = new StringBuilder(head);
        String[] lines = old.split("\n", -1);
        boolean skipping = true;
        for (int i = 0; i < lines.length; i++) {
            String l = lines[i];
            if (skipping && (l.startsWith("case ") || l.startsWith("default")
                             || l.trim().isEmpty())) continue;
            skipping = false;
            sb.append("\n").append(l);
        }
        return sb.toString();
    }

    public void run() throws Exception {
        Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext()) {
            DataType d = it.next();
            if (d.getName().equals("BT_INPUT") && d instanceof ghidra.program.model.data.Enum)
                input = (ghidra.program.model.data.Enum) d;
        }
        List<Data> tables = new ArrayList<>();
        DataIterator di = currentProgram.getListing().getDefinedData(true);
        while (di.hasNext()) {
            Data d = di.next();
            if (d.getDataType().getName().startsWith("SWITCH_16BIT_VAL[")) tables.add(d);
        }
        int cases = 0;
        for (Data d : tables) {
            Address ta = d.getAddress();
            int cnt = d.getNumComponents();
            Function f = null;
            for (Reference r : currentProgram.getReferenceManager().getReferencesTo(ta)) {
                Function g = getFunctionContaining(r.getFromAddress());
                if (g != null) f = g;
            }
            LinkedHashMap<Long, List<String>> byTarget = new LinkedHashMap<>();
            long def = -1;
            for (int i = 0; i < cnt; i++) {
                int key = getShort(ta.add(i * 6L)) & 0xFFFF;
                long dst = getInt(ta.add(i * 6L + 2)) & 0xFFFFFFFFL;
                if (i == cnt - 1) { def = dst; continue; }
                byTarget.computeIfAbsent(dst, k -> new ArrayList<>()).add(keyName(key));
            }
            StringBuilder map = new StringBuilder(MARK + "\n"
                + "The compiler searches {value, target} pairs and jumps, so the decompiler can\n"
                + "only label a case with where it goes.  What actually gets you there:\n\n");
            for (Map.Entry<Long, List<String>> e : byTarget.entrySet()) {
                Address t = toAddr(e.getKey());
                String lbl = labelAt(t);
                String keys = String.join(", ", e.getValue());
                map.append(String.format("  case %s  %-24s %s%n", t.toString().toUpperCase(),
                          lbl == null ? "" : lbl, wrap(e.getValue(), "                                              ")));
                String head = "case " + keys + (lbl == null ? "" : "   -- " + lbl);
                Listing ls = currentProgram.getListing();
                ls.setComment(t, CodeUnit.PRE_COMMENT,
                    merge(head, ls.getComment(CodeUnit.PRE_COMMENT, t)));
                cases++;
            }
            if (def >= 0) {
                Address t = toAddr(def);
                String lbl = labelAt(t);
                map.append(String.format("  case %s   the default, reached by exhausting the "
                          + "search%s%n", t.toString().toUpperCase(),
                          lbl == null ? "" : " -- " + lbl));
                Listing ls = currentProgram.getListing();
                ls.setComment(t, CodeUnit.PRE_COMMENT,
                    merge("default -- the table's last entry, reached by exhausting the search"
                          + (lbl == null ? "" : ", " + lbl),
                          ls.getComment(CodeUnit.PRE_COMMENT, t)));
                cases++;
            }
            if (f != null) {
                String old = f.getComment();
                if (old != null) {
                    /* strip any block this script wrote before, including earlier wordings */
                    int i = old.indexOf("The case labels below are jump target addresses");
                    if (i >= 0) old = old.substring(0, i).replaceAll("\\s+$", "");
                }
                f.setComment((old == null || old.isEmpty() ? "" : old + "\n\n") + map.toString().trim());
                println("  " + f.getName() + ": " + (byTarget.size() + 1) + " cases documented");
            }
        }
        println("cases commented: " + cases + " over " + tables.size() + " tables");
    }
}
