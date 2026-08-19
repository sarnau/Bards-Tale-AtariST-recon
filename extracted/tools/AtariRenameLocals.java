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
        String[] fns = { "0x2695a" };
        Map<String,String> ren = new LinkedHashMap<>();
        ren.put("local_6", "depth");  ren.put("local_8", "row");
        ren.put("local_a", "col");    ren.put("sVar2", "r");
        ren.put("sVar3", "c");        ren.put("uVar4", "side_wall");
        ren.put("uVar1", "content");  ren.put("BVar5", "face_wall");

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
