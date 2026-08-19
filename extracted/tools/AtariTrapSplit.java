//Two trap systems share g_trap_type.  Give each its own enum.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariTrapSplit extends GhidraScript {
    DataType look(String n) {
        java.util.Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext()) { DataType d = it.next(); if (d.getName().equals(n)) return d; }
        return null;
    }
    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();

        EnumDataType floor = new EnumDataType(new CategoryPath("/atari"), "BT_FLOOR_TRAP", 1);
        String[] fn = {"TRAP_PIT","TRAP_SPIKED_PIT","TRAP_WARSTRIKE","TRAP_GAS_CLOUD",
                       "TRAP_POISON_DARTS","TRAP_STONE_BLOCK","TRAP_CROSSBOWS","TRAP_BASILISK_SNARE"};
        for (int i = 0; i < fn.length; i++) floor.add(fn[i], i);
        floor.setDescription("Dungeon floor traps, from the strings in g_trap_name_ptrs. "
            + "Chosen as Random() & 7 by trap_triggered.  Not the same list as BT_CHEST_TRAP, "
            + "though both are held in g_trap_type.");
        dtm.addDataType(floor, DataTypeConflictHandler.REPLACE_HANDLER);

        DataType old = look("BT_TRAP");
        if (old != null) {
            old.setName("BT_CHEST_TRAP");
            ((ghidra.program.model.data.Enum) old).setDescription(
                "Chest traps, from the strings in g_apszTrap_names -- which is also the answer "
              + "sheet, since chest_encounter strcmps the player's reply against the same string. "
              + "Not the same list as BT_FLOOR_TRAP, though both are held in g_trap_type.");
            println("BT_TRAP renamed BT_CHEST_TRAP");
        }

        Address a = toAddr(0x2cd8aL);
        currentProgram.getListing().setComment(a, CodeUnit.PLATE_COMMENT,
            "One byte, two unrelated trap systems.\n\n"
          + "chest_encounter puts a BT_CHEST_TRAP here -- POISON NEEDLE, BLADES, DARTS, GAS\n"
          + "CLOUD, SHOCKER, CRAZYCLOUD, MINDTRAP -- and indexes g_apszTrap_names,\n"
          + "g_trap_damage, g_trap_effect and g_level_trap with it.\n\n"
          + "trap_triggered puts a BT_FLOOR_TRAP here instead -- pit, spiked pit, timed\n"
          + "Warstrike, poison gas cloud, poison darts, stone block, crossbows, Basilisk\n"
          + "snare -- and indexes g_trap_name_ptrs, g_trap_damage_dice and g_trap_is_area.\n\n"
          + "The two lists share only the value 0, which means \"no trap\" in both, and that\n"
          + "is all award_treasure_and_xp ever tests it for.  The declared type is\n"
          + "BT_CHEST_TRAP because that is the larger share of the uses; inside\n"
          + "trap_triggered the enum names shown by the decompiler are the wrong list.");
        println("g_trap_type documented");
    }
}
