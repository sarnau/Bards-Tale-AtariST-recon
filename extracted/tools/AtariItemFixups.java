//Drop the stale g_party_item label and document what it really holds.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.CodeUnit;

public class AtariItemFixups extends GhidraScript {
    public void run() throws Exception {
        Address a = toAddr(0x3bbf8L);
        SymbolTable st = currentProgram.getSymbolTable();
        Symbol[] ss = st.getSymbols(a);
        for (int i = 0; i < ss.length; i++) {
            println("  at " + a + ": " + ss[i].getName() + (ss[i].isPrimary() ? " (primary)" : ""));
            if (ss[i].getName().equals("g_party_item")) { ss[i].delete(); println("    deleted"); }
        }
        for (Symbol s : st.getSymbols(a)) if (s.getName().equals("g_party_item_slot")) s.setPrimary();
        currentProgram.getListing().setComment(a, CodeUnit.PLATE_COMMENT,
            "Which inventory slot each party member is using this round -- 0 to 7, not an item\n"
          + "id.  use_item stores the slot number it found, and combat_round reads it back.\n\n"
          + "It was called g_party_item, which read as an item id and is not one.  The id is\n"
          + "still in the character's own pItems at that slot, packed with its flags.");
        println("done");
    }
}
