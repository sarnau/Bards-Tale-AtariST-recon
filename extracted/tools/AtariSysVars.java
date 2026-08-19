//Label the standard Atari ST exception vectors and TOS system variables below 0x800.
//@category Atari
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.program.model.symbol.*;

public class AtariSysVars extends GhidraScript {
    // name, address, size in bytes (4 = pointer/long, 2 = word, 1 = byte, n = array)
    static final Object[][] V = {
      {"reset_ssp",0x000,4},{"reset_pc",0x004,4},{"bus_error",0x008,4},{"address_error",0x00C,4},
      {"illegal_instruction",0x010,4},{"zero_divide",0x014,4},{"chk_instruction",0x018,4},
      {"trapv_instruction",0x01C,4},{"privilege_violation",0x020,4},{"trace",0x024,4},
      {"line_a_emulator",0x028,4},{"line_f_emulator",0x02C,4},{"spurious_interrupt",0x060,4},
      {"autovec_level1",0x064,4},{"autovec_hbl",0x068,4},{"autovec_level3",0x06C,4},
      {"autovec_vbl",0x070,4},{"autovec_level5",0x074,4},{"autovec_mfp",0x078,4},
      {"autovec_level7",0x07C,4},
      {"trap_0",0x080,4},{"trap_gemdos",0x084,4},{"trap_gem",0x088,4},{"trap_bios",0x0B4,4},
      {"trap_xbios",0x0B8,4},
      {"mfp_parallel",0x100,4},{"mfp_rs232_dcd",0x104,4},{"mfp_rs232_cts",0x108,4},
      {"mfp_blitter",0x10C,4},{"mfp_timer_d",0x110,4},{"mfp_timer_c",0x114,4},
      {"mfp_acia",0x118,4},{"mfp_fdc",0x11C,4},{"mfp_timer_b",0x120,4},
      {"mfp_rs232_snderr",0x124,4},{"mfp_rs232_sndemp",0x128,4},{"mfp_rs232_rcverr",0x12C,4},
      {"mfp_rs232_rcvful",0x130,4},{"mfp_timer_a",0x134,4},{"mfp_rs232_ri",0x138,4},
      {"mfp_mono_detect",0x13C,4},
      {"etv_timer",0x400,4},{"etv_critic",0x404,4},{"etv_term",0x408,4},{"etv_xtra",0x40C,20},
      {"memvalid",0x420,4},{"memcntlr",0x424,2},{"resvalid",0x426,4},{"resvector",0x42A,4},
      {"phystop",0x42E,4},{"_membot",0x432,4},{"_memtop",0x436,4},{"memval2",0x43A,4},
      {"flock",0x43E,2},{"seekrate",0x440,2},{"_timr_ms",0x442,2},{"_fverify",0x444,2},
      {"_bootdev",0x446,2},{"palmode",0x448,2},{"defshiftmd",0x44A,1},{"sshiftmd",0x44C,2},
      {"_v_bas_ad",0x44E,4},{"vblsem",0x452,2},{"nvbls",0x454,2},{"_vblqueue",0x456,4},
      {"colorptr",0x45A,4},{"screenpt",0x45E,4},{"_vbclock",0x462,4},{"_frclock",0x466,4},
      {"hdv_init",0x46A,4},{"swv_vec",0x46E,4},{"hdv_bpb",0x472,4},{"hdv_rw",0x476,4},
      {"hdv_boot",0x47A,4},{"hdv_mediach",0x47E,4},{"_cmdload",0x482,2},{"conterm",0x484,1},
      {"trp14ret",0x486,4},{"criticret",0x48A,4},{"themd",0x48E,16},{"_md",0x49E,4},
      {"savptr",0x4A2,4},{"_nflops",0x4A6,2},{"con_state",0x4A8,4},{"save_row",0x4AC,2},
      {"sav_context",0x4AE,4},{"_bufl",0x4B2,8},{"_hz_200",0x4BA,4},{"the_env",0x4BE,4},
      {"_drvbits",0x4C2,4},{"_dskbufp",0x4C6,4},{"_autopath",0x4CA,4},{"_vbl_list",0x4CE,32},
      {"_prt_cnt",0x4EE,2},{"_prtabt",0x4F0,2},{"_sysbase",0x4F2,4},{"_shell_p",0x4F6,4},
      {"end_os",0x4FA,4},{"exec_os",0x4FE,4},{"scr_dump",0x502,4},{"prv_lsto",0x506,4},
      {"prv_lst",0x50A,4},{"prv_auxo",0x50E,4},{"prv_aux",0x512,4},{"pun_ptr",0x516,4},
      {"memval3",0x51A,4},{"bconstat_vec",0x51E,32},{"bconin_vec",0x53E,32},
      {"bcostat_vec",0x55E,32},{"bconout_vec",0x57E,32},
    };
    public void run() throws Exception {
        DataTypeManager dtm = currentProgram.getDataTypeManager();
        SymbolTable st = currentProgram.getSymbolTable();
        int named = 0, typed = 0;
        for (Object[] r : V) {
            String nm = (String) r[0];
            Address a = toAddr(((Integer) r[1]).longValue());
            int sz = (Integer) r[2];
            try { clearListing(a, a.add(sz - 1)); } catch (Exception e) {}
            DataType dt;
            if (sz == 4) dt = new PointerDataType();
            else if (sz == 2) dt = ShortDataType.dataType;
            else if (sz == 1) dt = ByteDataType.dataType;
            else dt = new ArrayDataType(ByteDataType.dataType, sz, 1);
            try { createData(a, dt); typed++; } catch (Exception e) {}
            try {
                for (Symbol s : st.getSymbols(a)) if (s.getSource() != SourceType.DEFAULT) s.delete();
                st.createLabel(a, nm, SourceType.USER_DEFINED);
                named++;
            } catch (Exception e) { println("label " + nm + ": " + e.getMessage()); }
        }
        println("labelled " + named + " of " + V.length + ", typed " + typed);
    }
}
