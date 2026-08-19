//Name spidergod_statue_special's case targets: the scripted squares of every dungeon.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.listing.*;
import java.util.*;

public class AtariSpidergodCases extends GhidraScript {
    static final String[][] MAP = {
        {"10","sg_trap","the square is trapped -- straight into trap_triggered"},
        {"16","sg_stairs_to_city","stairs \"which seem to go a long way up\"; on yes it sets the city position to row 28, column 1 and returns 5, which is how the dungeon hands the party back to Skara Brae"},
        {"17","sg_spidergod_statue","the spider statue: Search it, and the spidergod answers"},
        {"18","sg_light_beam","a light beam mirrored down from the surface; the party cannot pass through the burning"},
        {"19","sg_mouth_mad_god","magic mouth -- \"Know this, that a man proclaimed himself a god in Skara Brae a hundred years ago\""},
        {"20","sg_bashar_kavilor","the living chambers of Bashar Kavilor, who attacks"},
        {"21","sg_high_priest_treasure","the High Priest's treasure chamber, guarded by his pet dragon"},
        {"22","sg_witch_king_tomb","the burial chamber of King Aildrek -- the Witch King rises"},
        {"24","sg_barons_throne","the Baron's throne: whoever sits on it hears grating stone, or gets hurt"},
        {"25","sg_guard_captain","the Captain of the Guard, who attacks"},
        {"26","sg_robed_men_fight","six warriors in bright green robes, who attack"},
        {"27","sg_crystal_sword","gives the Crystal sword to whoever has room"},
        {"28","sg_wizened_man_riddle","a wizened man: \"Once man alive, now living death, it drinketh blood\" -- answer or fight"},
        {"29","sg_silver_square","gives the silver square"},
        {"30","sg_mouth_warscapes","magic mouth -- the warscapes riddle, answered by typing a name"},
        {"31","sg_robes_gate","a gate rather than an event: it walks the party looking for item 0x10, the robes, and sets robed_men_encounter on anyone who is not carrying them"},
        {"32","sg_old_statue","the fifteen-foot warrior statue.  Approach it with item 0x77 and eye_statue_teleport fires; without it, \"It appears harmless.\" for as long as you keep trying"},
        {"33","sg_old_man_question","an old man with a question -- answer or fight"},
        {"37","sg_mouth_stone_golem","magic mouth -- \"Name the one of cold, foretold twofold\", answer STONE GOLEM"},
        {"38","sg_mouth_sinister","magic mouth -- \"Name the endless byway\", answer SINISTER"},
        {"39","sg_silver_triangle","gives the silver triangle"},
        {"40","sg_crystal_golem","a crystal statue comes to life and attacks"},
        {"41","sg_kylearan","Kylearan: \"You have passed my tests\", and the way to Mangar's tower"},
        {"43","sg_mouth_perseverence","magic mouth -- \"Perseverence in all things.\""},
        {"44","sg_mouth_circle","magic mouth -- \"Two shapes yours, one's around\", answer CIRCLE"},
        {"45","sg_keymaster","the Keymaster, who sells an item or fights"},
        {"46","sg_mouth_seven_words","magic mouth -- \"Speak the seven of the One God, in Sequence\".  The seven are g_apszSpidergod_words: LIE WITH PASSION AND BE FOREVER DAMNED"},
        {"47","sg_vampire_coffin","a large black coffin; open it and a Vampire Lord rises"},
        {"48","sg_sleeping_dragons","two sleeping dragons.  A bard's song keeps them asleep -- otherwise they wake and talk before they fight"},
        {"49","sg_mouth_odin","magic mouth -- \"Name the greatest son of Odin\"; the reward is a figurine"},
        {"50","sg_illusion_walls","sets g_fWalls_swapped, which makes get_wall_type report solid walls as doors and doors as walls for the rest of the level"},
        {"51","sg_three_shapes","the three etched shapes: it wants the silver square, triangle and circle, items 0x7A, 0x7B and 0x7C"},
        {"52","sg_mouth_spectre_snare","magic mouth -- \"What can bind the mightiest foes?\", answer SPECTRE SNARE.  Skipped entirely if anyone already carries item 0x7F"},
        {"54","sg_boiling_pool","a pool of boiling liquid: dive in, or not"},
        {"55","sg_mangar_treasure","Mangar's treasure trove and its two very hungry dragons"},
        {"56","sg_mouth_mangar_warning","magic mouth -- \"Death to those who would attack the mighty one!\""},
        {"57","sg_possession_ambush","possesses a random front-rank member -- MATK_POSSESS through apply_status_effect -- and then starts a scripted fight"},
        {"58","sg_mangar_fight","Mangar the Dark himself: \"Die, mortals!\", and three groups of his close friends"},
    };
    public void run() throws Exception {
        SymbolTable st = currentProgram.getSymbolTable();
        Listing ls = currentProgram.getListing();
        StringBuilder map = new StringBuilder();
        Set<Long> done = new HashSet<>();
        for (int i = 0; i < MAP.length; i++) {
            int code = Integer.parseInt(MAP[i][0]);
            long t = getInt(toAddr(0x2b7b8L + (code - 10) * 4L)) & 0xFFFFFFFFL;
            Address a = toAddr(t);
            Symbol[] ss = st.getSymbols(a);
            boolean have = false;
            for (int k = 0; k < ss.length; k++) if (ss[k].getName().equals(MAP[i][1])) have = true;
            if (!have) st.createLabel(a, MAP[i][1], SourceType.USER_DEFINED);
            ls.setComment(a, CodeUnit.PRE_COMMENT, "code " + code + " -- " + MAP[i][2]);
            map.append(String.format("  %2d  %-26s %s%n", code, MAP[i][1], a));
            done.add(t);
            println("  " + a + "  " + MAP[i][1]);
        }
        /* the shared do-nothing block */
        long none = getInt(toAddr(0x2b7b8L + (11 - 10) * 4L)) & 0xFFFFFFFFL;
        Address na = toAddr(none);
        Symbol[] ns = st.getSymbols(na);
        boolean have = false;
        for (int k = 0; k < ns.length; k++) if (ns[k].getName().equals("sg_no_special")) have = true;
        if (!have) st.createLabel(na, "sg_no_special", SourceType.USER_DEFINED);
        StringBuilder codes = new StringBuilder();
        for (int c = 10; c <= 58; c++) {
            long t = getInt(toAddr(0x2b7b8L + (c - 10) * 4L)) & 0xFFFFFFFFL;
            if (t == none) codes.append(c).append(" ");
        }
        ls.setComment(na, CodeUnit.PRE_COMMENT,
            "codes " + codes.toString().trim() + " -- nothing here.  Returns 0, the same as an\n"
          + "out-of-range code.  Eleven of the forty-nine slots are holes in the numbering.");
        println("  " + na + "  sg_no_special  (codes " + codes.toString().trim() + ")");

        /* the table is 49 entries, not 50: the bound check is against 0x30 */
        Address ta = toAddr(0x2b7b8L);
        DataType vp = currentProgram.getDataTypeManager().getPointer(null);
        clearListing(ta, ta.add(49 * 4 - 1));
        createData(ta, new ArrayDataType(vp, 49));
        Symbol[] ts = st.getSymbols(ta);
        for (int k = 0; k < ts.length; k++)
            if (ts[k].getSource() != SourceType.DEFAULT) ts[k].delete();
        st.createLabel(ta, "jt_spidergod_statue_special", SourceType.USER_DEFINED);
        ls.setComment(ta, CodeUnit.PLATE_COMMENT,
            "The scripted square handlers, indexed by the square's code minus 10.\n\n"
          + "49 entries, not 50: spidergod_statue_special checks the index against 0x30 before\n"
          + "the jump, so codes 10 to 58 are in range and the 50th longword -- which is zero --\n"
          + "is never read.\n\n" + map.toString());
        println("jt_spidergod_statue_special: 49 entries");
    }
}
