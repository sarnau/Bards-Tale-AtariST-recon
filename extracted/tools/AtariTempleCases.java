//Name get_temple_name's switch targets.  The cases are city map rows, not keys.
//Run AtariCaseComments.java and then AtariFixSwitch.java afterwards.
//Never delete symbols at a case target: the JumpTable override keeps its destinations there.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariTempleCases extends GhidraScript {
    void lab(long addr, String name, String cmt) throws Exception {
        Address a = toAddr(addr);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        boolean have = false;
        for (int i = 0; i < ss.length; i++) if (ss[i].getName().equals(name)) have = true;
        if (!have) st.createLabel(a, name, SourceType.USER_DEFINED);
        if (cmt != null) currentProgram.getListing().setComment(a, CodeUnit.PRE_COMMENT, cmt);
        println("  " + a + "  " + name);
    }
    public void run() throws Exception {
        lab(0x2387eL, "temple_pic_100_blessings", "row 4 -- \"1OO Blessings\"");
        lab(0x23886L, "temple_pic_great_gods",    "row 11 -- \"Great gods\"");
        lab(0x2388eL, "temple_pic_greater_gods",  "row 17 -- \"Greater gods\"");
        lab(0x23896L, "temple_pic_thief_temple",  "row 20 -- \"Thief Temple\"");
        lab(0x2389eL, "temple_pic_kiosk",         "row 26 -- \"Tmpl of Kiosk\"");
        lab(0x238a6L, "temple_pic_greatest_gods",
            "The default -- \"Greatest gods\".  Any temple on a row the table does not list\n"
          + "shows this picture, so it is the sixth temple's name as much as it is a fallback.");
    }
}
