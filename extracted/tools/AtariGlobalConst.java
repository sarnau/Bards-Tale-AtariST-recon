// Mark the game's lookup tables as constant (immutable) data.
//
// Each range below was verified by scanning every absolute reference from
// code in BARD_unpacked.PRG: these addresses are read but never written.
// Marking them CONSTANT stops the decompiler treating them as mutable state
// and lets it fold table reads into the expressions that use them.
//
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.docking.settings.Settings;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.MutabilitySettingsDefinition;
import ghidra.program.model.listing.Data;

public class AtariGlobalConst extends GhidraScript {

    // name, address, byte length -- all verified never-written
    private static final Object[][] TABLES = {
        {"g_spell_code_table",  0x2ddccL},
        {"g_xp_thresholds",     0x2df3eL},
        {"g_item_price_packed", 0x3007aL},
        {"g_item_type_by_id",   0x2d2d0L},
        {"g_item_class_mask",   0x2d350L},
        {"g_item_power_by_id",  0x2d3d0L},
        {"g_item_aux_by_id",    0x2d450L},
        {"g_class_item_mask",   0x2d1c6L},
        {"g_trap_is_area",      0x31f92L},
        {"g_trap_damage_dice",  0x31f9aL},
        {"g_trap_name_ptrs",    0x31fa2L},
        {"g_spell_handlers",    0x2c198L},
        {"g_race_attr_min",     0x2c678L},
        {"g_race_name_ptrs",    0x2b88aL},
        {"g_class_name_ptrs",   0x2d19eL},
        {"ctrl_cnts",           0x3383eL},
        {"g_spell_cost",        0x2d490L},
        {"g_spell_param",       0x2da6cL},
        {"g_spell_flags",       0x2d4e0L},
    };

    public void run() throws Exception {
        int done = 0, missing = 0;
        for (Object[] t : TABLES) {
            String name = (String) t[0];
            Address a = toAddr((Long) t[1]);
            Data data = getDataAt(a);
            if (data == null) {
                println(String.format("  %-22s %s  NO DATA DEFINED - skipped", name, a));
                missing++;
                continue;
            }
            MutabilitySettingsDefinition.DEF.setChoice(data,
                    MutabilitySettingsDefinition.CONSTANT);
            // Ghidra does not support the mutability setting on composite data
            // (arrays of structures); setChoice is a silent no-op there.
            boolean took = MutabilitySettingsDefinition.DEF.hasValue(data);
            println(String.format("  %-22s %s  %-20s %s", name, a,
                    data.getDataType().getName(),
                    took ? "-> constant" : "-- NOT SETTABLE (composite data)"));
            if (took) done++; else missing++;
        }
        println("");
        println("marked constant: " + done + "   not settable: " + missing);
    }
}
