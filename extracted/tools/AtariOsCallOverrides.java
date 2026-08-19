// Per-call-site signature overrides for the gemdos/bios/xbios trap wrappers.
//
// All three are variadic: the caller pushes a function number last, so a single
// prototype cannot describe them. This walks every CALL reference to the three
// wrappers, recovers the pushed function number statically, and installs a
// call-site signature override (Ghidra's OVERRIDE namespace) giving that one
// call its real, fully typed argument list.
//
// Requires the GEMDOS_FN / BIOS_FN / XBIOS_FN enums (see AtariGemTypes).
// Verified against 162 call sites in BARD_unpacked.PRG (0 unresolved).
//
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.pcode.HighFunctionDBUtil;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.util.*;

public class AtariOsCallOverrides extends GhidraScript {

    // wrapper name -> (function number -> "ret|name|arg,arg,...")
    private static final Map<String, Map<Integer, String>> SIGS = new HashMap<>();
    static {
        Map<Integer, String> g = new HashMap<>();
        g.put(0x01, "long|Cconin|");
        g.put(0x09, "void|Cconws|char *:str");
        g.put(0x20, "long|Super|void *:stack");
        g.put(0x3D, "long|Fopen|char *:fname,short:mode");
        g.put(0x3E, "long|Fclose|short:handle");
        g.put(0x3F, "long|Fread|short:handle,long:count,void *:buf");
        g.put(0x40, "long|Fwrite|short:handle,long:count,void *:buf");
        g.put(0x42, "long|Fseek|long:offset,short:handle,short:mode");
        g.put(0x48, "void *|Malloc|long:amount");
        g.put(0x4C, "void|Pterm|short:retcode");
        SIGS.put("gemdos", g);

        Map<Integer, String> b = new HashMap<>();
        b.put(0x01, "long|Bconstat|short:dev");
        b.put(0x02, "long|Bconin|short:dev");
        b.put(0x04, "long|Rwabs|short:rwflag,void *:buf,short:count,short:recno,short:dev");
        b.put(0x05, "void *|Setexc|short:number,void *:vec");
        SIGS.put("bios", b);

        Map<Integer, String> x = new HashMap<>();
        x.put(0x02, "void *|Physbase|");
        x.put(0x04, "short|Getrez|");
        x.put(0x07, "short|Setcolor|short:colornum,short:mixture");
        x.put(0x11, "long|Random|");
        x.put(0x19, "void|Ikbdws|short:count,char *:ptr");
        SIGS.put("xbios", x);
    }
    private static final Map<String, String> OPENUM = Map.of(
            "gemdos", "GEMDOS_FN", "bios", "BIOS_FN", "xbios", "XBIOS_FN");

    private DataTypeManager dtm;
    private int done = 0, skipped = 0, failed = 0;

    public void run() throws Exception {
        dtm = currentProgram.getDataTypeManager();
        for (String wrapper : new String[] { "gemdos", "bios", "xbios" }) {
            Function f = firstNamed(wrapper);
            if (f == null) { println("!! wrapper not found: " + wrapper); continue; }
            println("=== " + wrapper + " @ " + f.getEntryPoint());
            ReferenceIterator it = currentProgram.getReferenceManager()
                    .getReferencesTo(f.getEntryPoint());
            List<Address> calls = new ArrayList<>();
            while (it.hasNext()) {
                Reference r = it.next();
                if (r.getReferenceType().isCall()) calls.add(r.getFromAddress());
            }
            Collections.sort(calls);
            for (Address call : calls) apply(wrapper, call);
        }
        println("");
        println("overrides applied: " + done + "   skipped: " + skipped + "   failed: " + failed);
    }

    private Function firstNamed(String name) {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true))
            if (name.equals(f.getName())) return f;
        return null;
    }

    /** Recover the function number pushed immediately before the call. */
    private Integer opAt(Address call) {
        try {
            if ((getShort(call.subtract(4)) & 0xFFFF) == 0x3F3C)          // move.w #imm,-(sp)
                return getShort(call.subtract(2)) & 0xFFFF;
            if ((getShort(call.subtract(2)) & 0xFFFF) == 0x3F00) {        // move.w d0,-(sp)
                for (int k = 4; k <= 24; k += 2) {
                    int w = getShort(call.subtract(k)) & 0xFFFF;
                    if ((w & 0xF100) == 0x7000 && ((w >> 9) & 7) == 0) return w & 0xFF; // moveq #x,d0
                    if (w == 0x303C) return getShort(call.subtract(k - 2)) & 0xFFFF;    // move.w #x,d0
                }
            }
        } catch (Exception e) { /* fall through */ }
        return null;
    }

    private void apply(String wrapper, Address call) {
        Integer op = opAt(call);
        String spec = (op == null) ? null : SIGS.get(wrapper).get(op);
        if (spec == null) {
            println(String.format("  %s  op=%s  UNRESOLVED", call, String.valueOf(op)));
            skipped++;
            return;
        }
        try {
            String[] p = spec.split("\\|", -1);
            FunctionDefinitionDataType sig = new FunctionDefinitionDataType(p[1]);
            sig.setReturnType(dt(p[0]));

            List<ParameterDefinition> args = new ArrayList<>();
            args.add(new ParameterDefinitionImpl("op", dt(OPENUM.get(wrapper)), "function number"));
            if (!p[2].isEmpty()) {
                for (String a : p[2].split(",")) {
                    int c = a.lastIndexOf(':');
                    args.add(new ParameterDefinitionImpl(a.substring(c + 1).trim(),
                            dt(a.substring(0, c).trim()), null));
                }
            }
            sig.setArguments(args.toArray(new ParameterDefinition[0]));

            Function caller = getFunctionContaining(call);
            if (caller == null) { println("  " + call + "  no containing function"); failed++; return; }
            HighFunctionDBUtil.writeOverride(caller, call, sig);
            println(String.format("  %s  %s  %s", call, wrapper, p[1]));
            done++;
        } catch (Exception e) {
            println("  " + call + "  FAILED: " + e.getMessage());
            failed++;
        }
    }

    /** Resolve a type name: primitives, "T *" pointers, or a named enum/struct. */
    private DataType dt(String name) throws Exception {
        String n = name.trim();
        if (n.endsWith("*")) return new PointerDataType(dt(n.substring(0, n.length() - 1)), 4);
        switch (n) {
            case "void":  return VoidDataType.dataType;
            case "char":  return CharDataType.dataType;
            case "short": return ShortDataType.dataType;
            case "long":  return LongDataType.dataType;
        }
        DataType d = dtm.getDataType(new CategoryPath("/AtariGEM"), n);
        if (d == null) {
            ArrayList<DataType> hits = new ArrayList<>();
            dtm.findDataTypes(n, hits);
            if (!hits.isEmpty()) d = hits.get(0);
        }
        if (d == null) throw new Exception("unknown type '" + n + "' (run AtariGemTypes first)");
        return d;
    }
}
