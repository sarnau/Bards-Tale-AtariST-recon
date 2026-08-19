// Export the reverse-engineering results to text files in the repo:
//   bardstale.h      C header: every struct and enum defined for this program
//   functions.txt    address, name and signature for all named functions
//   globals.txt      address, name, type, size and mutability for defined data
//
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.docking.settings.Settings;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import java.io.*;
import java.util.*;

public class AtariExportSymbols extends GhidraScript {

    private static final String OUT =
        "/Users/sarnau/Downloads/Bards Tale/extracted/symbols/";

    public void run() throws Exception {
        new File(OUT).mkdirs();
        int nf = exportFunctions();
        int nd = exportTypes();
        int ng = exportGlobals();
        println("functions: " + nf + "   datatypes: " + nd + "   globals: " + ng);
        println("written to " + OUT);
    }

    private int exportFunctions() throws Exception {
        List<Function> fs = new ArrayList<>();
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) fs.add(f);
        fs.sort((x, y) -> x.getEntryPoint().compareTo(y.getEntryPoint()));
        PrintWriter w = new PrintWriter(new FileWriter(OUT + "functions.txt"));
        w.println("# The Bard's Tale (Atari ST) - BARD_unpacked.PRG");
        w.println("# TEXT base 0x10000. Names marked FUN_ are still unidentified.");
        w.println("#");
        w.printf("%-10s %-34s %s%n", "address", "name", "signature");
        int named = 0;
        for (Function f : fs) {
            if (!f.getName().startsWith("FUN_") && !f.getName().startsWith("thunk_")) named++;
            w.printf("%-10s %-34s %s%n", f.getEntryPoint(), f.getName(),
                     f.getSignature().getPrototypeString());
        }
        w.close();
        println("  functions.txt: " + fs.size() + " total, " + named + " named");
        return named;
    }

    private int exportTypes() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        List<DataType> keep = new ArrayList<>();
        Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) {
            DataType d = it.next();
            String n = d.getName();
            if (d instanceof ghidra.program.model.data.Enum || d instanceof Structure) {
                if (n.startsWith("BT_") || n.startsWith("AES") || n.startsWith("VDI")
                    || n.startsWith("LINEA") || n.equals("MFDB") || n.equals("MFORM")
                    || n.startsWith("GEMDOS") || n.startsWith("BIOS") || n.startsWith("XBIOS")
                    || n.startsWith("WIND_") || n.startsWith("VRO_")
                    || n.equals("HUFF_NODE") || n.equals("RES_READER")
                    || n.equals("BOOL16") || n.equals("INSTRUMENT")
                    || n.equals("SND_CHANNEL") || n.equals("BT_SPELL_NAMES")
                    || n.equals("VDI_RECT") || n.equals("PANEL_DESC")
                    || n.equals("KEY_HANDLER") || n.equals("HOTSPOT") || n.equals("MOUSE_SHAPE") || n.equals("TEXT_ELEMENT") || n.equals("SCENE_ROW") || n.equals("FONT_HDR") || n.equals("CITY_VIEW_ROW")) keep.add(d);
            }
        }
        keep.sort((x, y) -> x.getName().compareTo(y.getName()));
        PrintWriter w = new PrintWriter(new FileWriter(OUT + "bardstale.h"));
        w.println("/* The Bard's Tale (Atari ST) -- recovered type definitions.");
        w.println(" * Generated from the Ghidra database by AtariExportSymbols.java.");
        w.println(" * 68000, big-endian; `int` is 16 bits in the original toolchain. */");
        w.println("#ifndef BARDSTALE_H");
        w.println("#define BARDSTALE_H\n");
        for (DataType d : keep) {
            if (d instanceof ghidra.program.model.data.Enum) {
                final ghidra.program.model.data.Enum e = (ghidra.program.model.data.Enum) d;
                w.printf("/* %d bytes */%nenum %s {%n", e.getLength(), e.getName());
                String[] names = e.getNames();
                Arrays.sort(names, (x, y) -> Long.compare(e.getValue(x), e.getValue(y)));
                for (String nm : names) w.printf("    %-22s = %d,%n", nm, e.getValue(nm));
                w.println("};\n");
            } else {
                Structure s = (Structure) d;
                w.printf("/* %d bytes */%nstruct %s {%n", s.getLength(), s.getName());
                for (DataTypeComponent c : s.getDefinedComponents()) {
                    String cmt = c.getComment();
                    w.printf("    /* +0x%02x */ %-18s %-16s%s%n", c.getOffset(),
                             c.getDataType().getDisplayName(),
                             (c.getFieldName() == null ? "?" : c.getFieldName()) + ";",
                             cmt == null || cmt.isEmpty() ? "" : "  /* " + cmt + " */");
                }
                w.println("};\n");
            }
        }
        w.println("#endif");
        w.close();
        println("  bardstale.h: " + keep.size() + " types");
        return keep.size();
    }

    private int exportGlobals() throws Exception {
        PrintWriter w = new PrintWriter(new FileWriter(OUT + "globals.txt"));
        w.println("# Defined data with a user-supplied label.");
        w.println("# 'const' = never written by any code path (verified by reference scan).");
        w.println("#");
        w.printf("%-10s %-26s %-22s %6s  %s%n", "address", "name", "type", "size", "mutability");
        DataIterator di = currentProgram.getListing().getDefinedData(true);
        int n = 0;
        while (di.hasNext()) {
            Data d = di.next();
            String lab = d.getLabel();
            if (lab == null || lab.startsWith("DAT_") || lab.startsWith("PTR_")
                || lab.startsWith("s_") || lab.startsWith("u_")) continue;
            int mut = MutabilitySettingsDefinition.DEF.getChoice(d);
            String ms = mut == MutabilitySettingsDefinition.CONSTANT ? "const"
                      : mut == MutabilitySettingsDefinition.VOLATILE ? "volatile" : "";
            w.printf("%-10s %-26s %-22s %6d  %s%n", d.getAddress(), lab,
                     d.getDataType().getDisplayName(), d.getLength(), ms);
            n++;
        }
        w.close();
        println("  globals.txt: " + n + " labelled globals");
        return n;
    }
}
