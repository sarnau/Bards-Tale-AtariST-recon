// Recover undisassembled islands inside existing function bodies.
//
// Six xbios Random() call sites sit in holes within FUN_00023a3c and
// FUN_00025e3c -- code unreachable by flow (jump-table cases), so Ghidra
// never disassembled it and getFunctionContaining() returns null, which
// blocks call-site signature overrides.
//
// For each: disassemble the island, measure its contiguous extent, and add
// that range to the enclosing function's body.
//
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;

public class AtariFixMissingFuncs extends GhidraScript {

    private static final long[] TARGETS = {
        0x242f0L, 0x24390L, 0x24446L, 0x2451eL, 0x26274L, 0x26470L
    };

    public void run() throws Exception {
        int fixed = 0, already = 0, failed = 0;
        for (long t : TARGETS) {
            Address a = toAddr(t);
            if (getFunctionContaining(a) != null) {
                println(String.format("  %08x  already covered", t));
                already++;
                continue;
            }
            disassemble(a);
            if (getInstructionAt(a) == null) {
                println(String.format("  %08x  FAILED: will not disassemble", t));
                failed++;
                continue;
            }
            Function host = hostOf(a);
            if (host == null) {
                println(String.format("  %08x  FAILED: no enclosing function range", t));
                failed++;
                continue;
            }
            AddressSetView body = host.getBody();

            Address lo = a;
            for (Instruction p = getInstructionBefore(lo); p != null; p = getInstructionBefore(lo)) {
                if (body.contains(p.getAddress())) break;
                lo = p.getAddress();
            }
            Address hi = getInstructionAt(a).getMaxAddress();
            for (Instruction n = getInstructionAfter(a); n != null; n = getInstructionAfter(n.getAddress())) {
                if (body.contains(n.getAddress())) break;
                hi = n.getMaxAddress();
            }
            try {
                AddressSet s = new AddressSet(body);
                s.add(lo, hi);
                host.setBody(s);
                println(String.format("  %08x  added %s-%s to %s", t, lo, hi, host.getName()));
                fixed++;
            } catch (Exception e) {
                println(String.format("  %08x  FAILED setBody: %s", t, e.getMessage()));
                failed++;
            }
        }
        println("");
        println("islands attached: " + fixed + "   already covered: " + already + "   failed: " + failed);
    }

    private Function hostOf(Address a) {
        for (Function f : currentProgram.getFunctionManager().getFunctions(true)) {
            AddressSetView b = f.getBody();
            if (b.isEmpty()) continue;
            if (b.getMinAddress().compareTo(a) <= 0 && b.getMaxAddress().compareTo(a) >= 0) return f;
        }
        return null;
    }
}
