//Name the remaining BT_CHARACTER fields.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;

public class AtariCharFields extends GhidraScript {
    static final String[][] F = {
      {"wUnk_4c","wErraticChance",
       "chance per round that the character ignores their orders: combat_choose_actions "
       + "compares it against Random() and skips the action menu when the roll is under it"},
      {"wUnk_4e","wCriticalChance",
       "the Hunter's instant-kill chance. cast_spell rolls Random() & 0xFF against it for a "
       + "CLASS_HUNTER and sets g_monster_special to MATK_DEATH on success"},
      {"wUnk_54","wIsDoppleganger",
       "this character is the doppelganger. DISBELIEVE at full strength overwrites their "
       + "display row with \"DOPPLEGANGER\", which is the only way to tell the copy from the "
       + "original"},
      {"wUnk_56","wIsHostile",
       "the character is not under the player's control -- a doppelganger, or possessed by a "
       + "monster through MATK_POSSESS. party_can_act refuses while one is present, which is "
       + "what removes the Run option; temple_healing and death clear it"},
      {"wUnk_48","wUnused_48","zeroed by create_character and never read"},
      {"wUnk_4a","wUnused_4a","zeroed by create_character and never read"},
      {"wUnk_52","wUnused_52","zeroed by create_character and never read"},
      {"wUnk_5a","wUnused_5a","zeroed by create_character and never read"},
      {"wUnk_5e","wUnused_5e","zeroed by create_character and never read"},
    };
    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        Structure st = null;
        java.util.Iterator<DataType> it = dtm.getAllDataTypes();
        while (it.hasNext()) { DataType c = it.next();
            if (c.getName().equals("BT_CHARACTER") && c instanceof Structure) { st=(Structure)c; break; } }
        if (st == null) { println("BT_CHARACTER not found"); return; }
        int n = 0;
        for (DataTypeComponent dc : st.getDefinedComponents()) {
            for (String[] r : F) {
                if (r[0].equals(dc.getFieldName())) {
                    dc.setFieldName(r[1]); dc.setComment(r[2]);
                    println(String.format("  +0x%02X  %-16s %s", dc.getOffset(), r[1], ""));
                    n++;
                }
            }
        }
        println("renamed " + n + " fields");
    }
}
