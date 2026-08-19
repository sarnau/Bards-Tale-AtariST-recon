//Repair g_score_ptrs: it must be 48 pointers, 192 bytes, ending at load_font.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.*;

public class AtariScoreTbl extends GhidraScript {
    public void run() throws Exception {
        Address tbl = toAddr(0x213feL);
        for (long o = 0; o < 200; o += 2) {
            Address a = tbl.add(o);
            Symbol[] ss = currentProgram.getSymbolTable().getSymbols(a);
            Data d = getDataAt(a);
            if (ss.length > 0 || (d != null && o > 0 && o % 4 != 0))
                println("  at +0x" + Long.toHexString(o) + " " + a
                        + (ss.length > 0 ? " sym " + ss[0].getName() : "")
                        + (d != null ? " data " + d.getDataType().getName() : ""));
        }
        Data cur = getDataAt(tbl);
        println("current: " + (cur == null ? "none" : cur.getDataType().getName() + " " + cur.getLength() + " bytes"));

        clearListing(tbl, tbl.add(191));
        DataType bp = currentProgram.getDataTypeManager().getPointer(new ByteDataType());
        ArrayDataType arr = new ArrayDataType(bp, 48);
        println("array len " + arr.getLength() + ", elems " + arr.getNumElements());
        createData(tbl, arr);
        Data now = getDataAt(tbl);
        println("now: " + now.getDataType().getName() + " " + now.getLength() + " bytes");
    }
}
