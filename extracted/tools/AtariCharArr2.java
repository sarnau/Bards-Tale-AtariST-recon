//g_characters is seven entries, not six -- the seventh is the summoned creature's slot.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;

public class AtariCharArr2 extends GhidraScript {
    public void run() throws Exception {
        DataType bc = null;
        java.util.Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext()) { DataType d = it.next(); if (d.getName().equals("BT_CHARACTER")) bc = d; }
        if (bc == null) { println("BT_CHARACTER missing"); return; }
        println("BT_CHARACTER is " + bc.getLength() + " bytes");
        Address a = toAddr(0x374aaL);
        ArrayDataType arr = new ArrayDataType(bc, 7);
        clearListing(a, a.add(arr.getLength() - 1));
        createData(a, arr);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getSource() != SourceType.DEFAULT) ss[i].delete();
        st.createLabel(a, "g_characters", SourceType.USER_DEFINED);
        currentProgram.getListing().setComment(a, CodeUnit.PLATE_COMMENT,
            "Seven character records, not six.  Slots 0..5 are the party; slot 6 is the\n"
          + "summoned creature, which is why g_party_slot_to_char has seven entries and every\n"
          + "party loop runs to 7.\n\n"
          + "It was declared BT_CHARACTER[6] here, which left the seventh record showing as\n"
          + "two loose bytes wherever the decompiler folded a loop's first index to 6.  Seven\n"
          + "records is 700 bytes and runs exactly to g_nTempo.");
        println("g_characters = BT_CHARACTER[7], " + arr.getLength() + " bytes, ends at "
                + a.add(arr.getLength()));
    }
}
