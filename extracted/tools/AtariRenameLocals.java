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
        String[] fns = { "0x271dc" };
        Map<String,String> ren = new LinkedHashMap<>();
        ren.put("uVar3", "row");    ren.put("uVar2", "grp");
        ren.put("pbVar8", "src");   ren.put("pbVar6", "dst");
        ren.put("pbVar4", "mir");   ren.put("local_8", "mir2");
        ren.put("puVar9", "clear"); ren.put("bVar1", "bottom");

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
