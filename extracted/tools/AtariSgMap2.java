//For each distinct target of the spidergod table, the first strings it prints.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.scalar.Scalar;
import java.util.*;

public class AtariSgMap2 extends GhidraScript {
    String str(long a) {
        try {
            StringBuilder sb = new StringBuilder();
            for (int k = 0; k < 70; k++) {
                byte b = getByte(toAddr(a + k));
                if (b == 0) break;
                sb.append((b >= 32 && b < 127) ? (char) b : '.');
            }
            return sb.toString();
        } catch (Exception e) { return ""; }
    }
    public void run() throws Exception {
        LinkedHashMap<Long, List<Integer>> byTarget = new LinkedHashMap<>();
        for (int i = 0; i < 50; i++) {
            long t = getInt(toAddr(0x2b7b8L + i * 4L)) & 0xFFFFFFFFL;
            byTarget.computeIfAbsent(t, k -> new ArrayList<>()).add(i);
        }
        for (Map.Entry<Long, List<Integer>> e : byTarget.entrySet()) {
            Address p = toAddr(e.getKey());
            List<String> found = new ArrayList<>();
            for (int k = 0; k < 70 && found.size() < 4; k++) {
                Instruction ins = getInstructionAt(p);
                if (ins == null) break;
                for (int op = 0; op < ins.getNumOperands(); op++) {
                    Object[] o = ins.getOpObjects(op);
                    for (int q = 0; q < o.length; q++)
                        if (o[q] instanceof Scalar) {
                            long v = ((Scalar) o[q]).getUnsignedValue();
                            if (v > 0x30000L && v < 0x36000L) {
                                String s = str(v);
                                if (s.length() > 5) found.add(s.substring(0, Math.min(46, s.length())));
                            }
                        }
                }
                p = p.add(ins.getLength());
            }
            List<Integer> ix = e.getValue();
            StringBuilder codes = new StringBuilder();
            for (int q = 0; q < ix.size(); q++) codes.append(ix.get(q) + 10).append(q < ix.size()-1 ? "," : "");
            println(String.format("%s  code %-28s %s", toAddr(e.getKey()), codes.toString(), String.join(" // ", found)));
        }
    }
}
