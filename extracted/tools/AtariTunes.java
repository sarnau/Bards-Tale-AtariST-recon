//BT_TUNE: the six bard tunes, from bard_choose_tune's menu.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariTunes extends GhidraScript {
    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        EnumDataType e = new EnumDataType(new CategoryPath("/atari"), "BT_TUNE", 2);
        e.add("TUNE_FALKENS_FURY", 0,
            "bard_song_effect puts g_level_song_spell[level] into g_eff_song_spell at the "
          + "start of a fight; out of combat bard_play_tune_travel adds it instead");
        e.add("TUNE_SEEKERS_BALLAD", 1,
            "the light song -- start_light and close_panel(PANEL_LIGHT) both stop it, since "
          + "a real light source supersedes it. Adds to g_eff_song_misc");
        e.add("TUNE_WAYLANDS_WATCH", 2,
            "adds g_level_song_spell[level] to g_group_song_effect for all four monster groups");
        e.add("TUNE_BADHR_KILNFEST", 3,
            "heals one hit point a tick to every member who is not dead, stoned or paralysed, "
          + "and regenerates the playing bard's spell points (regen_spell_points_tick)");
        e.add("TUNE_TRAVELLER_TUNE", 4, "adds g_level_song_spell[level] to g_eff_party_ac");
        e.add("TUNE_LUCKLARAN", 5,
            "+2 to g_eff_hit_bonus; bard_song_effect also sets it from g_level_song_spell at "
          + "the start of a fight");
        e.setDescription("The six bard tunes, numbered as bard_choose_tune returns them: it "
          + "prints the menu 1..6 and subtracts INPUT_PARTY_1, so option 1 is 0. The names are "
          + "the menu's own spelling. Also the index into g_score_ptrs, g_tune_tempo, "
          + "g_tune_score0..2 and g_tune_instr0..2.");
        dtm.addDataType(e, DataTypeConflictHandler.REPLACE_HANDLER);
        println("BT_TUNE created");

        Address a = toAddr(0x2cd1cL);
        currentProgram.getListing().setComment(a, CodeUnit.PLATE_COMMENT,
            "The tune currently loaded, a BT_TUNE.\n\n"
          + "Left typed byte rather than BT_TUNE: every access is a byte access, and this sits\n"
          + "at an even address with the next global two bytes on, so a 2-byte enum here would\n"
          + "claim a byte that is padding and put the value in the wrong half of the word.\n"
          + "BT_TUNE is two bytes because that is how it is passed.");
        println("g_song_tune documented");
    }
}
