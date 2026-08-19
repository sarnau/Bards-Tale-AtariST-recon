//print_item_price prints nothing; rename it and fix every comment that names it.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.symbol.*;

public class AtariRenamePriceFn extends GhidraScript {
    public void run() throws Exception {
        Function f = getFunctionAt(toAddr(0x22516L));
        if (f != null && f.getName().equals("print_item_price")) {
            f.setName("get_item_price", SourceType.USER_DEFINED);
            println("renamed to get_item_price");
        }
        int n = 0;
        for (Function g : currentProgram.getFunctionManager().getFunctions(true)) {
            String c = g.getComment();
            if (c != null && c.contains("print_item_price")) {
                g.setComment(c.replace("print_item_price", "get_item_price"));
                println("  fixed plate comment on " + g.getName());
                n++;
            }
        }
        /* pre-comments too */
        CodeUnitIterator it = currentProgram.getListing().getCodeUnits(true);
        while (it.hasNext()) {
            CodeUnit cu = it.next();
            String c = cu.getComment(CodeUnit.PRE_COMMENT);
            if (c != null && c.contains("print_item_price")) {
                cu.setComment(CodeUnit.PRE_COMMENT, c.replace("print_item_price", "get_item_price"));
                println("  fixed pre-comment at " + cu.getAddress());
                n++;
            }
        }
        println("comments updated: " + n);
    }
}
