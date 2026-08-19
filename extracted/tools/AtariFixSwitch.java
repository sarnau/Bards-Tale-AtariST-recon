//Teach the decompiler the compiler's linear-search switch tables.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.pcode.JumpTable;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import java.util.*;

public class AtariFixSwitch extends GhidraScript {
    ghidra.program.model.data.Enum input;

    String keyName(int v) {
        if (input != null) {
            String[] ns = input.getNames();
            for (int i = 0; i < ns.length; i++)
                if (input.getValue(ns[i]) == v) return ns[i];
        }
        if (v >= 0x20 && v < 0x7F) return "'" + (char) v + "'";
        return String.format("0x%X", v);
    }

    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        DataType sw = null;
        Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) {
            DataType d = it.next();
            if (d.getName().equals("SWITCH_16BIT_VAL")) sw = d;
            if (d.getName().equals("BT_INPUT") && d instanceof ghidra.program.model.data.Enum)
                input = (ghidra.program.model.data.Enum) d;
        }
        if (sw == null) { println("SWITCH_16BIT_VAL type missing"); return; }

        int found = 0;
        InstructionIterator ii = currentProgram.getListing().getInstructions(true);
        List<Instruction> dbeqs = new ArrayList<>();
        while (ii.hasNext()) {
            Instruction ins = ii.next();
            if (ins.getMnemonicString().equalsIgnoreCase("dbeq")) dbeqs.add(ins);
        }
        println("dbeq instructions: " + dbeqs.size());

        for (Instruction db : dbeqs) {
            /* walk back for  movea.l #table,A0  and  move.w #n,D1 */
            long table = -1; int count = -1;
            Address p = db.getAddress();
            for (int k = 0; k < 8; k++) {
                Instruction pr = getInstructionBefore(p);
                if (pr == null) break;
                p = pr.getAddress();
                String m = pr.getMnemonicString();
                Object[] o0 = pr.getOpObjects(0);
                if (m.startsWith("movea") && o0.length > 0 && o0[0] instanceof Scalar && table < 0)
                    table = ((Scalar) o0[0]).getUnsignedValue();
                if (m.startsWith("move") && !m.startsWith("movea") && o0.length > 0
                    && o0[0] instanceof Scalar && count < 0)
                    count = (int) ((Scalar) o0[0]).getUnsignedValue() + 1;
            }
            if (table < 0 || count < 1) { println("  could not resolve near " + db.getAddress()); continue; }

            /* the jmp that follows */
            Address jmp = null;
            Address q = db.getAddress();
            for (int k = 0; k < 6; k++) {
                Instruction ins = getInstructionAt(q);
                if (ins == null) break;
                if (ins.getMnemonicString().startsWith("jmp")) { jmp = q; break; }
                q = q.add(ins.getLength());
            }
            if (jmp == null) { println("  no jmp after " + db.getAddress()); continue; }

            Function f = getFunctionContaining(jmp);
            Address ta = toAddr(table);
            ArrayDataType arr = new ArrayDataType(sw, count);
            clearListing(ta, ta.add(arr.getLength() - 1));
            createData(ta, arr);
            SymbolTable st = currentProgram.getSymbolTable();
            Symbol[] ss = st.getSymbols(ta);
            for (int i = 0; i < ss.length; i++)
                if (ss[i].getSource() != SourceType.DEFAULT) ss[i].delete();
            String nm = "jt_" + (f == null ? ta.toString() : f.getName());
            st.createLabel(ta, nm, SourceType.USER_DEFINED);

            ArrayList<Address> dests = new ArrayList<>();
            StringBuilder doc = new StringBuilder();
            for (int i = 0; i < count; i++) {
                int key = getShort(ta.add(i * 6L)) & 0xFFFF;
                long dst = getInt(ta.add(i * 6L + 2)) & 0xFFFFFFFFL;
                dests.add(toAddr(dst));
                doc.append(String.format("  %-22s -> %s%s%n", i == count - 1 ? "(default)" : keyName(key),
                          toAddr(dst), i == count - 1 ? "" : ""));
            }
            JumpTable jt = new JumpTable(jmp, dests, true, 0);
            if (f != null) jt.writeOverride(f);

            currentProgram.getListing().setComment(ta, CodeUnit.PLATE_COMMENT,
                "Switch table for " + (f == null ? "?" : f.getName()) + ", searched linearly.\n\n"
              + "The compiler emits {key, target} pairs and walks them with\n"
              + "  cmp.w (A0)+,D0 ; dbeq D1,back ; movea.l (A0),A0 ; jmp (A0)\n"
              + "so a match leaves A0 on that entry's target.  When nothing matches, dbeq runs\n"
              + "the counter past zero and A0 is left on the LAST entry's target -- which makes\n"
              + "the final entry the default.  Its key is a copy of the first entry's and is\n"
              + "never what selects it.\n\n" + doc);
            println("  " + ta + "  " + nm + "  " + count + " entries, jmp at " + jmp
                    + ", in " + (f == null ? "?" : f.getName()));
            found++;
        }
        println("switch tables fixed: " + found);
    }
}
