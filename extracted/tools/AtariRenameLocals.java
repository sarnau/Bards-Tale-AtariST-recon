//Rename decompiler locals in draw_wall_side.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.SourceType;
import java.util.*;

public class AtariRenameLocals extends GhidraScript {
    public void run() throws Exception {
        String[] fns = { "0x27ba8", "0x27d10", "0x27a18" };
        Map<String,String> ren = new LinkedHashMap<>();
        ren.put("wh", "dst_dx");     ren.put("offset", "src_dx");
        ren.put("ptxy", "pxy");      ren.put("local_14", "pxy");
        ren.put("sVar1", "sprite");  ren.put("sVar2", "src_dx");
        ren.put("local_18", "dst_dx");
        ren.put("local_1a", "src_dx"); ren.put("local_1c", "dst_dy");

        for (String fnAddr : fns) {
        Function f = getFunctionAt(toAddr(fnAddr));
        println("== " + fnAddr);
        DecompInterface di = new DecompInterface();
        di.openProgram(currentProgram);
        DecompileResults res = di.decompileFunction(f, 60, monitor);
        HighFunction hf = res.getHighFunction();
        int done = 0;
        Iterator<HighSymbol> it = hf.getLocalSymbolMap().getSymbols();
        List<HighSymbol> syms = new ArrayList<>();
        while (it.hasNext()) syms.add(it.next());
        for (HighSymbol hs : syms) {
            String nn = ren.get(hs.getName());
            if (nn == null) continue;
            HighFunctionDBUtil.updateDBVariable(hs, nn, null, SourceType.USER_DEFINED);
            println("  " + hs.getName() + " -> " + nn);
            done++;
        }
        di.dispose();
        println("  renamed " + done);
        }
    }
}
