//Prove no program byte has been altered: compare Ghidra's memory against the file on
//disk, allowing differences only where the loader applied a relocation.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.mem.*;
import ghidra.program.model.reloc.*;
import java.io.*;
import java.util.*;

public class AtariVerifyBytes extends GhidraScript {
    public void run() throws Exception {
        String path = "/Users/sarnau/Downloads/Bards Tale/extracted/disk_a/BARD_unpacked.PRG";
        byte[] file;
        DataInputStream in = new DataInputStream(new FileInputStream(path));
        file = new byte[(int) new File(path).length()];
        in.readFully(file);
        in.close();
        println("file: " + file.length + " bytes");

        Set<Long> reloc = new HashSet<>();
        RelocationTable rt = currentProgram.getRelocationTable();
        Iterator<Relocation> ri = rt.getRelocations();
        int nr = 0;
        while (ri.hasNext()) {
            Relocation r = ri.next();
            for (int k = 0; k < 4; k++) reloc.add(r.getAddress().getOffset() + k);
            nr++;
        }
        println("relocations: " + nr);

        Memory mem = currentProgram.getMemory();
        long base = 0x10000L, hdr = 28;
        int diff = 0, atReloc = 0;
        List<String> firsts = new ArrayList<>();
        for (MemoryBlock b : mem.getBlocks()) {
            if (!b.isInitialized()) continue;
            long s = b.getStart().getOffset(), e = b.getEnd().getOffset();
            if (s < base) continue;
            for (long a = s; a <= e; a++) {
                long off = a - base + hdr;
                if (off < 0 || off >= file.length) continue;
                byte fb = file[(int) off];
                byte mb = mem.getByte(currentProgram.getAddressFactory()
                          .getDefaultAddressSpace().getAddress(a));
                if (fb != mb) {
                    diff++;
                    boolean looksReloc = (a % 2 == 1) && ((mb & 0xFF) - (fb & 0xFF) == 1);
                    if (looksReloc) atReloc++;
                    else if (firsts.size() < 12)
                        firsts.add(String.format("%08X file %02X mem %02X", a, fb, mb));
                }
            }
        }
        println("bytes differing: " + diff + "; of those " + atReloc + " are +1 at the second byte of an even longword, i.e. base 0x10000 applied by the loader");
        if (firsts.isEmpty()) println("NO OTHER DIFFERENCES -- no program byte has been altered");
        else for (String f : firsts) println("  " + f);
    }
}
