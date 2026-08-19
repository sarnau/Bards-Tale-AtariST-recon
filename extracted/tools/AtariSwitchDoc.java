//Name SWITCH_16BIT_VAL's fields and comment each case target with the keys that reach it.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import java.util.*;

public class AtariSwitchDoc extends GhidraScript {
    ghidra.program.model.data.Enum input;
    String keyName(int v) {
        if (input != null) {
            String[] ns = input.getNames();
            for (int i = 0; i < ns.length; i++)
                if (input.getValue(ns[i]) == v) return ns[i];
        }
        if (v >= 0x21 && v < 0x7F) return "'" + (char) v + "'";
        return String.format("0x%X", v);
    }
    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        Structure sw = null;
        Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) {
            DataType d = it.next();
            if (d.getName().equals("SWITCH_16BIT_VAL") && d instanceof Structure) sw = (Structure) d;
            if (d.getName().equals("BT_INPUT") && d instanceof ghidra.program.model.data.Enum)
                input = (ghidra.program.model.data.Enum) d;
        }
        if (sw != null) {
            DataTypeComponent[] cs = sw.getDefinedComponents();
            for (int i = 0; i < cs.length; i++) {
                if (cs[i].getOffset() == 0) cs[i].setFieldName("nKey");
                if (cs[i].getOffset() == 2) cs[i].setFieldName("pTarget");
            }
            sw.setDescription("One entry of the compiler's linear-search switch table: the case "
                + "value and the address to jump to. The last entry of a table is its default.");
            println("SWITCH_16BIT_VAL fields named");
        }

        int n = 0;
        DataIterator di = currentProgram.getListing().getDefinedData(true);
        List<Data> tables = new ArrayList<>();
        while (di.hasNext()) {
            Data d = di.next();
            if (d.getDataType().getName().startsWith("SWITCH_16BIT_VAL[")) tables.add(d);
        }
        for (Data d : tables) {
            Address a = d.getAddress();
            int cnt = d.getNumComponents();
            Function f = null;
            for (ghidra.program.model.symbol.Reference r :
                 currentProgram.getReferenceManager().getReferencesTo(a)) {
                Function g = getFunctionContaining(r.getFromAddress());
                if (g != null) f = g;
            }
            Map<Long, List<String>> byTarget = new LinkedHashMap<>();
            long defTarget = -1;
            for (int i = 0; i < cnt; i++) {
                int key = getShort(a.add(i * 6L)) & 0xFFFF;
                long dst = getInt(a.add(i * 6L + 2)) & 0xFFFFFFFFL;
                if (i == cnt - 1) { defTarget = dst; continue; }
                byTarget.computeIfAbsent(dst, k -> new ArrayList<>()).add(keyName(key));
            }
            for (Map.Entry<Long, List<String>> e : byTarget.entrySet()) {
                Address t = toAddr(e.getKey());
                String txt = "case " + String.join(", ", e.getValue())
                           + (f == null ? "" : "  (" + f.getName() + ")");
                String old = currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT, t);
                if (old == null || !old.contains("case ")) {
                    currentProgram.getListing().setComment(t, CodeUnit.PRE_COMMENT,
                        old == null ? txt : old + "\n" + txt);
                    n++;
                }
            }
            if (defTarget >= 0) {
                Address t = toAddr(defTarget);
                String old = currentProgram.getListing().getComment(CodeUnit.PRE_COMMENT, t);
                String txt = "default" + (f == null ? "" : "  (" + f.getName() + ")");
                if (old == null || !old.contains("default")) {
                    currentProgram.getListing().setComment(t, CodeUnit.PRE_COMMENT,
                        old == null ? txt : old + "\n" + txt);
                    n++;
                }
            }
        }
        println("case comments written: " + n + " over " + tables.size() + " tables");
    }
}
