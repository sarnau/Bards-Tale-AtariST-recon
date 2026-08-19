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
        String[] fns = { "0x2571c" };
        Map<String,String> ren = new LinkedHashMap<>();
        ren.put("bVar1", "show");   ren.put("uVar2", "cell");
        ren.put("sVar3", "tile");   ren.put("local_6", "shape");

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
