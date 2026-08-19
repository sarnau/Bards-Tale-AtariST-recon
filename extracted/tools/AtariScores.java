//Define g_score_ptrs and the 48 scores it points at.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.CodeUnit;

public class AtariScores extends GhidraScript {
    void label(Address a, String name) throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        for (int i = 0; i < ss.length; i++)
            if (ss[i].getSource() != SourceType.DEFAULT) ss[i].delete();
        st.createLabel(a, name, SourceType.USER_DEFINED);
    }
    public void run() throws Exception {
        Address tbl = toAddr(0x213feL);
        DataTypeManager dtm = currentProgram.getDataTypeManager();

        long[] p = new long[48];
        for (int i = 0; i < 48; i++) p[i] = getInt(tbl.add(i * 4L)) & 0xFFFFFFFFL;

        int total = 0;
        for (int i = 0; i < 48; i++) {
            Address a = toAddr(p[i]);
            int len = 0;
            while (len < 4000) { int b = getByte(a.add(len)) & 0xFF; len++; if (b == 1 || b == 2) break; }
            int term = getByte(a.add(len - 1)) & 0xFF;
            int tune = i / 8, var = (i % 8) / 4, part = i % 4;
            String name = String.format("g_score_t%d_%s_p%d", tune, var == 0 ? "loop" : "once", part);
            clearListing(a, a.add(len - 1));
            DataType dt = new ArrayDataType(new ByteDataType(), len, 1);
            createData(a, dt);
            label(a, name);
            currentProgram.getListing().setComment(a, CodeUnit.EOL_COMMENT,
                String.format("tune %d, %s, part %d -- %d bytes, ends %02X", tune,
                              var == 0 ? "looping" : "one-shot", part, len, term));
            total += len;
            println(String.format("%s  %s  %4d  term %02X", a, name, len, term));
        }
        println("total score bytes: " + total);

        DataType bp = dtm.getPointer(new ByteDataType());
        clearListing(tbl, tbl.add(191));
        createData(tbl, new ArrayDataType(bp, 48, 4));
        label(tbl, "g_score_ptrs");
        currentProgram.getListing().setComment(tbl, CodeUnit.PLATE_COMMENT,
            "The 48 scores, indexed tune * 8 + variant * 4 + part.\n\n"
          + "Six tunes, two variants each, four parts per variant.  load_song_voices picks\n"
          + "one part for each of the three PSG channels through g_tune_score0..2, so of the\n"
          + "four parts in a variant only three are ever voiced -- twelve of these forty-eight\n"
          + "scores are real music that nothing plays.  Channel 0 always takes part 0.\n\n"
          + "The two variants are not two arrangements but two endings.  Every variant 0\n"
          + "score ends 01 and loops; every variant 1 score ends 02 and stops.  Variant 1 is\n"
          + "also much shorter (10 to 41 bytes against 59 to 273).  start_bard_song selects\n"
          + "variant 0, so a bard's song plays until something stops it; start_tune selects\n"
          + "variant 1, a jingle that plays once.\n\n"
          + "Score bytes, as read by sound_driver_tick:\n"
          + "  0x01           loop -- pScore = pScore_start\n"
          + "  0x02           end  -- pScore = NULL, the channel falls silent\n"
          + "  0x80 | pitch   note, 6-bit pitch; 0 is a rest.  period is\n"
          + "                 g_anNote_periods[pitch % 12] >> (octave_shift + pitch / 12)\n"
          + "  0xC0 | len     set note length to len * g_nTempo for the notes that follow\n"
          + "Any other value below 0x80 is skipped.\n\n"
          + "The 48 scores tile 0x20622 to 0x213FD with no gaps, ending one pad byte before\n"
          + "this table.  In memory each variant 1 part sits immediately before its variant 0\n"
          + "counterpart, and the tunes are stored 0, 3, 1, 2, 4, 5.");
        println("g_score_ptrs defined");
    }
}
