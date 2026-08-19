//Name the last unnamed globals; drop the labels that are only folded table interiors.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;

public class AtariNameRest extends GhidraScript {
    DataType findDt(String n) {
        java.util.Iterator<DataType> it = currentProgram.getDataTypeManager().getAllDataTypes();
        while (it.hasNext()) { DataType d = it.next(); if (d.getName().equals(n)) return d; }
        return null;
    }
    void label(Address a, String name) throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getSource() != SourceType.DEFAULT) ss[i].delete();
        st.createLabel(a, name, SourceType.USER_DEFINED);
    }
    void put(long addr, String name, DataType elem, int count, String plate) throws Exception {
        Address a = toAddr(addr);
        DataType dt = (count > 1) ? new ArrayDataType(elem, count) : elem;
        clearListing(a, a.add(dt.getLength() - 1));
        createData(a, dt);
        label(a, name);
        if (plate != null) currentProgram.getListing().setComment(a, CodeUnit.PLATE_COMMENT, plate);
        println("  " + a + "  " + name + "  " + dt.getName());
    }
    void drop(long addr, String why) {
        Address a = toAddr(addr);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getSource() != SourceType.DEFAULT) ss[i].delete();
        println("  dropped label at " + a + " -- " + why);
    }
    public void run() throws Exception {
        DataType cp = currentProgram.getDataTypeManager().getPointer(new CharDataType());
        DataType vp = currentProgram.getDataTypeManager().getPointer(null);
        DataType matk = findDt("BT_MONSTER_ATTACK");
        DataType picset = findDt("BT_PICSET");

        put(0x2b8aaL, "g_apPanel_turns", cp, 5,
            "The turn counter behind each panel, in BT_PANEL order: light, levitation,\n"
          + "compass, detect, armor.  close_panel zeroes *g_apPanel_turns[panel] rather than\n"
          + "switching on the panel, which is why five unrelated counters are reachable\n"
          + "through one table.");

        put(0x2daf6L, "g_class_hit_dice", new ByteDataType(), 26,
            "Two tables sharing one array.  Entries 0..9 are the hit dice for each class,\n"
          + "reached through g_class_row[cls].  Entries 10..25 are the Paladin's own ladder,\n"
          + "indexed by level/2 capped at 15 -- calc_hit_rating writes it as\n"
          + "g_class_hit_dice + level + 10.  Declared byte[16] here until the Paladin path\n"
          + "was read; it runs to g_level_poison, so 26 is the length.");

        put(0x2e0d2L, "g_monster_spell_effect", new ByteDataType(), 32,
            "The spell a monster's attack casts, packed exactly like g_spell_effect: the top\n"
          + "three bits are the damage message and the low five the effect.  cast_spell reads\n"
          + "one or the other into the same local and splits it the same way.");

        put(0x2e0f2L, "g_advance_cost", new ShortDataType(), 8,
            "What the Review Board charges to reach each level, indexed by the level being\n"
          + "bought: 0, 0, 1000, 2000, 4000, 7000, 10000, 20000 gold.\n"
          + "It prints \"level \", the level, \" will cost thee \", this, \" in gold. \".");

        put(0x2e2f8L, "g_temple_price", new ShortDataType(), 8,
            "What the temple charges for each affliction, indexed by the status code:\n"
          + "0 (healthy, unused), 400, 300, 900, 1120, 220, 500, 600 gold.  Death, code 7,\n"
          + "is forced by temple_healing when the status word has bit 7 set.\n"
          + "g_temple_rate, the short immediately after, is the separate per-hit-point rate.");

        put(0x2f144L, "g_anim_seq_light",  new ShortDataType(), 5, null);
        put(0x2f14eL, "g_anim_seq_levit",  new ShortDataType(), 5, null);
        put(0x2f158L, "g_anim_seq_detect", new ShortDataType(), 19,
            "Frame sequences for the three animated panels, ended by -1.  Light and\n"
          + "levitation cycle 0,1,2,3; detect holds frame 0 for thirteen ticks and then\n"
          + "pulses 1,2,3,2,1, so it sits still most of the time and blinks.\n"
          + "next_animation_frame steps them once every twelve calls and only redraws when\n"
          + "the frame number actually changes.");

        put(0x30104L, "g_gate_msg_ptrs", vp, 5,
            "Five messages, not eight -- the array runs to g_hour_phrase.");

        put(0x30118L, "g_hour_phrase", new ByteDataType(), 24,
            "Hour of the day to phrase, indexed by g_hour: 0-1 midnight, 2-5 after midnight,\n"
          + "6-8 early morning, 9-10 mid morning, 11-13 noon, 14-16 afternoon, 17-18 dusk,\n"
          + "19-22 evening, 23 midnight again.  city_main_loop uses it to pick from\n"
          + "g_apszTime_of_day.");

        put(0x30130L, "g_apszTime_of_day", cp, 8,
            "\"midnight.\", \"after midnight.\", \"early morning.\", \"mid morning.\", \"noon.\",\n"
          + "\"afternoon.\", \"dusk.\", \"evening.\" -- selected through g_hour_phrase.");

        put(0x31bd2L, "g_step_row", new ShortDataType(), 1,
            "Where a step would put the party.  dungeon_loop copies g_party_row and\n"
          + "g_party_col here, moves them, wraps at 21 back to 0 and below 0 up to 21, and\n"
          + "only then writes them back -- so the maze wraps at its edges rather than\n"
          + "blocking.");
        put(0x31bd4L, "g_step_col", new ShortDataType(), 1, null);

        put(0x31c32L, "g_picset_level_base", picset != null ? new ByteDataType() : new ByteDataType(), 8,
            "The first LEVS record for each picture set, indexed by BT_PICSET: city 0,\n"
          + "sewers 0, catacombs 1, mad god 4, Harkyn 7, Kylearan 10, Mangar 11.\n"
          + "load_levs adds the level within the dungeon and subtracts one.");

        put(0x31f8aL, "g_floor_trap_effect", matk != null ? matk : new ByteDataType(), 8,
            "What each floor trap does to its victim, indexed by BT_FLOOR_TRAP, as a\n"
          + "BT_MONSTER_ATTACK -- trap_triggered writes it straight into g_monster_special.\n"
          + "Gas cloud and poison darts poison; the Basilisk snare gives MATK_STONE; pit,\n"
          + "spiked pit, Warstrike, stone block and crossbows carry no effect and only do\n"
          + "damage.  The chest traps have their own table, g_trap_effect.");

        put(0x3c15eL, "vdi_handle", new ShortDataType(), 1,
            "The VDI workstation handle, kept by the bindings: v_opnvwk stores what it gets\n"
          + "back, and vq_mouse, vro_cpyfm and v_clsvwk pass it in.");
        put(0x3c160L, "vdi_src_mfdb", vp, 1, "Source MFDB for vro_cpyfm, held between the two binding calls.");
        put(0x3c164L, "vdi_dst_mfdb", vp, 1, "Destination MFDB for vro_cpyfm.");

        /* three city-position variables are longs, not shorts */
        String[] nm = {"g_city_row", "g_city_col", "g_city_facing"};
        long[] ad = {0x2cd3eL, 0x2cd42L, 0x2cd46L};
        for (int i = 0; i < 3; i++) {
            Address a = toAddr(ad[i]);
            clearListing(a, a.add(3));
            createData(a, new LongDataType());
            label(a, nm[i]);
            println("  " + a + "  " + nm[i] + "  long");
        }
        currentProgram.getListing().setComment(toAddr(0x2cd46L), CodeUnit.PLATE_COMMENT,
            "The party's facing in the city, a BT_FACING held in a long.\n\n"
          + "All three of g_city_row, g_city_col and g_city_facing are longs -- 15, 9 and 9\n"
          + "long accesses against a single word access each, at offset 2, which is the low\n"
          + "half.  Those word accesses are the compiler reading a long into a 16-bit int,\n"
          + "not separate variables; the one at 0x2CD48 had been labelled g_compass_facing.");

        drop(0x2cd48L, "the low word of g_city_facing, not a variable");
        drop(0x2cd40L, "low word of g_city_row");
        drop(0x2cd44L, "low word of g_city_col");
        drop(0x2db0fL, "g_class_hit_dice + 25, folded by the Paladin path");
        drop(0x2e0f1L, "g_monster_spell_effect + 31, folded");
        drop(0x2e2feL, "g_temple_price + 3, folded");
        drop(0x37702L, "g_characters[6].status, folded from the loop's first index");
        drop(0x37756L, "g_characters[6].wIsDoppleganger, likewise");
    }
}
