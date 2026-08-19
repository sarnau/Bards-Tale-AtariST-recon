//Mark the scores immutable and flag the parts no tune ever selects.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.docking.settings.Settings;
import ghidra.program.model.data.MutabilitySettingsDefinition;
import ghidra.program.model.symbol.*;

public class AtariScores2 extends GhidraScript {
    public void run() throws Exception {
        /* which part each channel takes, per tune */
        int[] s0 = {0,0,0,0,0,0}, s1 = {1,2,1,2,1,1}, s2 = {2,1,2,3,3,3};
        Address tbl = toAddr(0x213feL);
        int dead = 0, deadBytes = 0;
        for (int i = 0; i < 48; i++) {
            long p = getInt(tbl.add(i * 4L)) & 0xFFFFFFFFL;
            Address a = toAddr(p);
            int tune = i / 8, var = (i % 8) / 4, part = i % 4;
            Data d = getDataAt(a);
            if (d != null) {
                Settings st = d;
                MutabilitySettingsDefinition.DEF.setChoice(st, MutabilitySettingsDefinition.CONSTANT);
                boolean used = (part == s0[tune] || part == s1[tune] || part == s2[tune]);
                if (!used) {
                    dead++;
                    deadBytes += d.getLength();
                    String c = currentProgram.getListing().getComment(CodeUnit.EOL_COMMENT, a);
                    currentProgram.getListing().setComment(a, CodeUnit.EOL_COMMENT,
                        c + " -- NEVER PLAYED: no channel of tune " + tune + " selects part " + part);
                }
            }
        }
        Data t = getDataAt(tbl);
        if (t != null) MutabilitySettingsDefinition.DEF.setChoice(t, MutabilitySettingsDefinition.CONSTANT);
        println("scores marked constant; " + dead + " never played, " + deadBytes + " bytes");

        /* g_song_playing selects the variant, not whether a song is playing */
        Address sp = toAddr(0x2cd7aL);
        SymbolTable stab = currentProgram.getSymbolTable();
        Symbol[] ss = stab.getSymbols(sp);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getSource() != SourceType.DEFAULT) ss[i].delete();
        stab.createLabel(sp, "g_fTune_oneshot", SourceType.USER_DEFINED);
        currentProgram.getListing().setComment(sp, CodeUnit.PLATE_COMMENT,
            "Which of the two score variants play_song_tune loads: FALSE the looping one,\n"
          + "TRUE the one that ends and falls silent.\n\n"
          + "start_bard_song clears it, so a bard's song plays until something stops it;\n"
          + "start_tune sets it, so a jingle plays once.  It was named g_song_playing here,\n"
          + "which it is not -- g_song_active is the flag that says a song is running.");
        println("g_song_playing renamed g_fTune_oneshot");
    }
}
