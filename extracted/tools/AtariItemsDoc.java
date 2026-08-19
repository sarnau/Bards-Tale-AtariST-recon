//Document g_saved_items.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CodeUnit;
public class AtariItemsDoc extends GhidraScript {
    public void run() throws Exception {
        currentProgram.getListing().setComment(toAddr(0x3bdd8L), CodeUnit.PLATE_COMMENT,
            "Garth's stock: how many of each item id the shop holds, and the contents of the\n"
          + "ITEMS file.\n\n"
          + "garth_cmd_sell adds to it, saturating at 0xFF; buy_item takes from it.\n"
          + "adventurers_guild_menu reads the file into here on the first visit and writes it\n"
          + "back on later ones, obfuscated: each byte XOR-ed with a trailing key byte and\n"
          + "with its own index, the key being the XOR of all 128 decoded bytes.  A mismatch\n"
          + "raises g_fTamper_detected, which is never reported but makes encounters fire on\n"
          + "every tick and quietly stops characters saving.\n\n"
          + "So this one array is both the shop's inventory across sessions and the thing the\n"
          + "second protection layer is guarding.");
        println("g_saved_items documented");
    }
}
