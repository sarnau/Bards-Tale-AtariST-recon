// Restore the two interrupt trampolines at 0x20482 / 0x2048C.
//
// Each is  move.w #$2500,sr ; jmp $0.l  -- the jmp operand is patched at
// install time with the previous vector, so these chain to the handler that
// was there before the game hooked $120 (MFP Timer A) and $70 (VBL).
// Ghidra had classified them as thunks to a non-existent external and dropped
// one of them entirely during re-analysis.
//
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class AtariFixThunks extends GhidraScript {
    public void run() throws Exception {
        long[] addrs = {0x20482L, 0x2048cL};
        String[] names = {"chain_prev_handler_a", "chain_prev_handler_b"};
        for (int i = 0; i < addrs.length; i++) {
            Address a = toAddr(addrs[i]);
            Function f = getFunctionAt(a);
            if (f == null) {
                disassemble(a);
                f = createFunction(a, names[i]);
            } else {
                f.setName(names[i], ghidra.program.model.symbol.SourceType.USER_DEFINED);
            }
            println(String.format("  %08x  %s", addrs[i],
                    f == null ? "FAILED" : f.getName() + "  " + f.getBody()));
        }
    }
}
