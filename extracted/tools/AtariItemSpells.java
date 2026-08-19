//Add the item-triggered pseudo-spells (79..105) to the BT_SPELL enum.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;

public class AtariItemSpells extends GhidraScript {
    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        DataType dt = dtm.getDataType(new CategoryPath("/"), "BT_SPELL");
        if (dt == null) {
            java.util.Iterator<DataType> it = dtm.getAllDataTypes();
            while (it.hasNext()) { DataType c = it.next();
                if (c.getName().equals("BT_SPELL")) { dt = c; break; } }
        }
        if (!(dt instanceof ghidra.program.model.data.Enum)) { println("BT_SPELL not found"); return; }
        ghidra.program.model.data.Enum e = (ghidra.program.model.data.Enum) dt;
        String[][] v = {
            {"79","SPELL_ITEM_SUMMON_THOR",       "Frost Horn, Dragonshield -> Thor"},
            {"80","SPELL_ITEM_UNUSED_80",         "no item maps to this slot"},
            {"81","SPELL_ITEM_SUMMON_HALF_ORC",   "Flame Horn -> Half orc"},
            {"82","SPELL_ITEM_UNUSED_82",         "no item maps to this slot"},
            {"83","SPELL_ITEM_UNUSED_83",         "no item maps to this slot"},
            {"84","SPELL_ITEM_UNUSED_84",         "no item maps to this slot"},
            {"85","SPELL_ITEM_UNUSED_85",         "no item maps to this slot"},
            {"86","SPELL_ITEM_UNUSED_86",         "no item maps to this slot"},
            {"87","SPELL_ITEM_SUMMON_DEMON_LORD", "Fire Horn -> Demon lord"},
            {"88","SPELL_ITEM_UNUSED_88",         "no item maps to this slot"},
            {"89","SPELL_ITEM_SUMMON_MONGO_WAND", "Dragonwand -> Mongo"},
            {"90","SPELL_ITEM_LIGHT_TORCH",       "Torch -> light, 6 turns"},
            {"91","SPELL_ITEM_LIGHT_LAMP",        "Lamp -> light, 7 turns"},
            {"92","SPELL_ITEM_SUMMON_GREEN_DRAGON","Dragon Fgn -> Green dragon"},
            {"93","SPELL_ITEM_SUMMON_WAR_GIANT",  "Giant Fgn -> War giant"},
            {"94","SPELL_ITEM_SUMMON_OGRE",       "Ogre Fgn -> Ogre"},
            {"95","SPELL_ITEM_SUMMON_MONGO_FGN",  "Mongo Fgn -> Mongo"},
            {"96","SPELL_ITEM_UNUSED_96",         "no item maps to this slot"},
            {"97","SPELL_ITEM_SUMMON_OLD_MAN",    "Old Man Fgn -> Old man"},
            {"98","SPELL_ITEM_UNUSED_98",         "no item maps to this slot"},
            {"99","SPELL_ITEM_SUMMON_THOR_FGN",   "Thor Fgn -> Thor"},
            {"100","SPELL_ITEM_SUMMON_MASTER_WIZARD","Mage Fgn -> Master wizard"},
            {"101","SPELL_ITEM_SUMMON_LICH",      "Lich Fgn -> Lich"},
            {"102","SPELL_ITEM_SUMMON_SAMURAI",   "Samurai Fgn -> Samurai"},
            {"103","SPELL_ITEM_SUMMON_TITAN",     "Titan Fgn -> Titan"},
            {"104","SPELL_ITEM_SUMMON_GOLEM",     "Golem Fgn -> Golem"},
            {"105","SPELL_ITEM_UNUSED_105",       "no item maps to this slot"},
        };
        int added = 0;
        for (String[] r : v) {
            long val = Long.parseLong(r[0]);
            String cur = null;
            try { cur = e.getName(val); } catch (Exception ignore) {}
            if (cur != null) { println("value " + val + " already present as " + cur); continue; }
            e.add(r[1], val, r[2]);
            added++;
        }
        println("added " + added + " values; BT_SPELL now has " + e.getCount()
                + " entries, length " + e.getLength() + " bytes");
    }
}
