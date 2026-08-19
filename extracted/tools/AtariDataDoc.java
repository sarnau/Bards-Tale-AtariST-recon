//Plate comments on the newly named tables.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariDataDoc extends GhidraScript {
    void doc(long a, String t) {
        Address ad = toAddr(a);
        currentProgram.getListing().setComment(ad, CodeUnit.PLATE_COMMENT, t);
        println("  " + ad);
    }
    public void run() throws Exception {
        doc(0x2db18L, "The verb in a melee message, picked from the attacker's weapon or monster\n"
            + "attack form: \" swings at \", \" gnaws on \", \" gropes at \", \" stares at \".\n"
            + "combat_round and resolve_melee_attack print it between the two names.");
        doc(0x2db58L, "The tail of a melee message, indexed by BT_MONSTER_ATTACK, so the special\n"
            + "effect and the sentence that reports it share one index.\n"
            + "  MATK_NONE    \", killing \"                  MATK_POSSESS \" and possesses \"\n"
            + "  MATK_POISON  \" and poisons \"               MATK_STONE   \" and stones \"\n"
            + "  MATK_DRAIN   \" and drains a level from \"   MATK_DEATH   \" and critically hits \"\n"
            + "  MATK_INSANE  \" and inflicts insanity on \"  MATK_AGE     \" and withers \"");
        doc(0x2db78L, "How a fight is announced: the plain \"Before you, you see \", the ambush\n"
            + "\"The sudden scream of battle...\", the temple assault, and \"You face death\n"
            + "itself in the form of \".");
        doc(0x2dcd0L, "Compass names for SCRYSITE, without punctuation.");
        doc(0x30068L, "Compass names for the city status line, with the sentence's full stop\n"
            + "already attached -- indexed by BT_FACING, the same order as g_apszCompass_names.");
        doc(0x2f1a6L, "Which disk the player is told to insert: \"Program\" or \"Picture\".");
        doc(0x2f558L, "Trap names, and the answer sheet for disarming one.\n"
            + "chest_encounter prints the name when the trap is identified, then compares the\n"
            + "player's typed reply against this same string -- so disarming a chest means\n"
            + "typing back the name the game just showed you.  Entry 0 is the empty trap.");
        doc(0x2f528L, "What each trap does to its victim, indexed by BT_TRAP, as a BT_MONSTER_ATTACK.\n"
            + "  POISON NEEDLE -> MATK_POISON    CRAZYCLOUD -> MATK_INSANE\n"
            + "  GAS CLOUD     -> MATK_POISON    MINDTRAP   -> MATK_POSSESS\n"
            + "BLADES, DARTS and SHOCKER carry no effect and do damage only.");
        doc(0x30018L, "The twenty street names of Skara Brae, indexed by the value in g_city_map2.\n"
            + "city_main_loop prints \"<name> Street, facing <direction>\" from this and\n"
            + "g_apszFacing_names.");
        doc(0x3019eL, "What the barkeep says when a drink is bought -- six hints, one per drink.\n"
            + "Three are real (the Review Board on Trumpet Street, the gates cannot be scaled,\n"
            + "the Stone Golem spoken of twofold); the rest are colour.");
        doc(0x30392L, "The credit lines shown by show_title, NULL terminated.");
        doc(0x3303eL, "\"LIE WITH PASSION AND BE FOREVER DAMNED\" -- one word per entry, printed a\n"
            + "word at a time by spidergod_statue_special.");
        doc(0x2b4e8L, "Switch table for the slider messages in prompt_cancel_only:\n"
            + "-1 page up (-9), -2 page down (+9), -3 line up (-1), -4 line down (+1).");
    }
}
