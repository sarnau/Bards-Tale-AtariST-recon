//Dump bytes at given addresses.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
public class AtariDumpBytes extends GhidraScript {
    public void run() throws Exception {
        String[] spec = {"0x2f528:8","0x2f530:8","0x31f9a:8","0x2f538:20"};
        for (String s : spec) {
            String[] p = s.split(":");
            Address a = toAddr(Long.parseLong(p[0].substring(2),16));
            int n = Integer.parseInt(p[1]);
            StringBuilder sb = new StringBuilder(p[0]+" : ");
            for (int i=0;i<n;i++) sb.append(String.format("%02X ", getByte(a.add(i))));
            println(sb.toString());
        }
        println("---- disasm 0x21b20..0x21b90");
        Address a = toAddr(0x21b20L);
        for (int i=0;i<28;i++) {
            ghidra.program.model.listing.Instruction ins = getInstructionAt(a);
            if (ins == null) { println(a+"  <no instr>"); a = a.add(2); continue; }
            println(a + "  " + ins.toString());
            a = a.add(ins.getLength());
        }
        println("---- func containing 0x21b52: " + getFunctionContaining(toAddr(0x21b52L)));
    }
}
