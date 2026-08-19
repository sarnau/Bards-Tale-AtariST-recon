//Mark selected global data as constant (read-only) mutability.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.MutabilitySettingsDefinition;
import ghidra.program.model.listing.Data;

public class AtariSetConst extends GhidraScript {
    public void run() throws Exception {
        String[] addrs = { "0x2c198", "0x2e15e", "0x2e14a", "0x2ddcc", "0x2e2ea", "0x33772", "0x2d450", "0x2d490", "0x2d4e0", "0x2da6c", "0x2dd86", "0x2dd7a", "0x2f744", "0x2cf76", "0x2dc6c", "0x31dc0", "0x31de8", "0x31e40", "0x31e98", "0x31d20", "0x31d48", "0x31d78", "0x31da8", "0x31db4", "0x31eae", "0x31ed6", "0x31f26", "0x31f76", "0x2f186", "0x316d0", "0x31718", "0x31838", "0x318a0", "0x31a40", "0x31a88", "0x31ba8", "0x31c3a", "0x2d64a", "0x2dad6", "0x2dade", "0x2dae6", "0x2daee", "0x2d54a", "0x2db88", "0x2db90", "0x2d5ca", "0x2d6ca", "0x2db98", "0x2dce4", "0x2f4a0", "0x2dbb8", "0x2dc38", "0x3bc10", "0x2b8a6", "0x2d250", "0x2dfc0", "0x2daf6", "0x2e040", "0x2e04a", "0x2e0ca", "0x2db10", "0x2dba0", "0x2dbac", "0x2dcc0", "0x2dcce", "0x2dce0", "0x2dcec", "0x2dd22", "0x2dd24", "0x2dd28", "0x2f530", "0x2f538", "0x20182", "0x337de", "0x337ea", "0x337f6", "0x33802", "0x3380e", "0x3381a", "0x33826" };
        for (String a : addrs) {
            Address ad = toAddr(a);
            Data d = getDataAt(ad);
            if (d == null) { println("no data at " + a); continue; }
            MutabilitySettingsDefinition.DEF.setChoice(d, MutabilitySettingsDefinition.CONSTANT);
            println(a + " " + d.getPathName() + " -> constant="
                    + (MutabilitySettingsDefinition.DEF.getChoice(d)
                       == MutabilitySettingsDefinition.CONSTANT));
        }
    }
}
