//Widen BT_WALL_TYPE to 2 bytes, reporting every place it is used first.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.Address;

public class AtariWiden extends GhidraScript {
    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        java.util.List<DataType> hits = new java.util.ArrayList<DataType>();
        java.util.Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) {
            DataType d = it.next();
            if (d.getName().startsWith("BT_WALL_TYPE")) hits.add(d);
        }
        for (DataType d : hits)
            println("found " + d.getPathName() + "  " + d.getLength() + " bytes");
        DataType old = null;
        for (DataType d : hits) if (d.getName().equals("BT_WALL_TYPE")) old = d;
        if (old == null) { println("BT_WALL_TYPE not found"); return; }
        if (old.getLength() == 2) { println("already 2 bytes"); }

        println("-- data using it:");
        DataIterator di = currentProgram.getListing().getDefinedData(true);
        while (di.hasNext()) {
            Data d = di.next();
            DataType t = d.getDataType();
            String tn = t.getName();
            if (tn.startsWith("BT_WALL_TYPE")) println("   " + d.getAddress() + "  " + d.getPathName() + " : " + tn);
        }
        println("-- struct fields using it:");
        java.util.Iterator<DataType> i2 = dtm.getAllDataTypes();
        while (i2.hasNext()) {
            DataType d = i2.next();
            if (!(d instanceof Structure)) continue;
            Structure s = (Structure) d;
            DataTypeComponent[] cs = s.getDefinedComponents();
            for (int i = 0; i < cs.length; i++)
                if (cs[i].getDataType().getName().startsWith("BT_WALL_TYPE"))
                    println("   " + s.getName() + "." + cs[i].getFieldName());
        }
        println("-- functions using it:");
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            String sig = f.getSignature().getPrototypeString();
            if (sig.contains("BT_WALL_TYPE")) println("   " + f.getName() + " : " + sig);
        }

        EnumDataType wide = new EnumDataType(old.getCategoryPath(), "BT_WALL_TYPE_W2", 2);
        ghidra.program.model.data.Enum e = (ghidra.program.model.data.Enum) old;
        String[] ns = e.getNames();
        for (int i = 0; i < ns.length; i++) {
            String c = e.getComment(ns[i]);
            if (c != null && !c.isEmpty()) wide.add(ns[i], e.getValue(ns[i]), c);
            else wide.add(ns[i], e.getValue(ns[i]));
        }
        String de = e.getDescription();
        if (de != null && !de.isEmpty()) wide.setDescription(de);
        DataType added = dtm.addDataType(wide, DataTypeConflictHandler.REPLACE_HANDLER);
        dtm.replaceDataType(old, added, false);
        added.setName("BT_WALL_TYPE");
        println("BT_WALL_TYPE is now " + added.getLength() + " bytes, " + ns.length + " values");

        java.util.Iterator<DataType> i3 = dtm.getAllDataTypes();
        while (i3.hasNext()) {
            DataType d = i3.next();
            if (d.getName().startsWith("BT_WALL_TYPE")) println("remaining: " + d.getPathName() + "  " + d.getLength() + " bytes");
        }
    }
}
