#!/usr/bin/env python3
"""Play the game under hatari and photograph what happens.

Input goes in at the level of the device, not the program: the program is never
patched and the emulator's own keyboard is never touched.

    play.py <prg> <shots-dir> KEY [KEY ...]

A key is one character, or RETURN, ESC, SPACE, an arrow, or `click:<row>` for
one of the rows in a list window.

How the keys get in
-------------------
The program reads the keyboard with Bconstat and Bconin through its own trap
stub.  Stopping just after the stub's `trap #13` leaves the call's result in D0,
where it can be replaced: Bconstat is told a key is waiting, and the Bconin the
program then makes is given the key.  While the game is idle the only BIOS call
it makes is that poll, so "the next call" is never ambiguous.

Stopping *after* the trap rather than on it matters.  hatari's `n` does not step
synchronously -- it arms an internal breakpoint and returns to emulation, so the
rest of the command file runs before the step happens and D0 is written too
early, then overwritten by the call itself.  Worse, when the step finally lands
the debugger is entered with no command file to read and the run stops dead.  So
there is a symbol at the instruction after the trap and no stepping at all.

That symbol, and the game's own, are loaded from a file rather than from the
program: `symbols <file> TEXT` adds the runtime text address to every entry,
which is the only way to name an address hatari has no symbol for -- its
expressions do no arithmetic, so `bios + 8` is not something that can be asked
for directly.

How the clicks get in
---------------------
The list windows take no keys at all: prompt_cancel_only only accepts the
INPUT_MENU codes that come from a click.  So poll_mouse_buttons is stopped at
its return, the pointer is put on the row, and the answer is replaced with
MOUSE_LEFT_DOWN.  The rows are the rectangles in g_hotspot_recs -- x 173..292,
y 17..24 for the first, eight pixels apart -- and find_menu_hotspot biases y by
two.
"""
import os, re, shutil, subprocess, sys, pathlib

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOS = os.environ.get("TOS", str(pathlib.Path.home() / "Desktop/TOS104US.ROM"))
CMD = pathlib.Path("/tmp/bt_play")
ELF = ROOT / "obj" / "bt.elf"

ROW_X, ROW_Y0, ROW_H = 200, 19, 8

# What Bconin hands back: the scancode in the top word, the ASCII byte at the
# bottom.  wait_for_input takes the low word, and where that is zero -- the
# arrows, the function keys -- it uses the scancode with 0x1000 set instead, so
# an arrow has to arrive as its scancode shifted up.
NAMED = {"RETURN": 0x1C000D, "ESC": 0x01001B, "BACKSPACE": 0x0E0008,
         "SPACE": 0x390020, "UP": 0x480000, "DOWN": 0x500000,
         "LEFT": 0x4B0000, "RIGHT": 0x4D0000,
         "F1": 0x3B0000, "F2": 0x3C0000, "F3": 0x3D0000}


def keycode(word):
    if word in NAMED:
        return NAMED[word]
    if len(word) == 1:
        return ord(word)
    raise SystemExit("unknown key %r" % word)


def nm():
    out = subprocess.run(["m68k-elf-nm", str(ELF)], capture_output=True, text=True)
    syms = {}
    for line in out.stdout.splitlines():
        parts = line.split()
        if len(parts) == 3:
            syms[parts[2]] = (int(parts[0], 16), parts[1])
    return syms


def return_of(addr):
    """The rts that ends the routine at `addr`."""
    out = subprocess.run(["m68k-elf-objdump", "-d",
                          "--start-address=0x%x" % addr,
                          "--stop-address=0x%x" % (addr + 0x200), str(ELF)],
                         capture_output=True, text=True,
        # After a :once breakpoint is consumed hatari re-enters the debugger
        # with nothing left to read, and blocks there.  A standing supply of
        # "continue" on stdin means any such stop just resumes.
        input="c\n" * 4000).stdout
    for line in out.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+4e75\s", line)
        if m:
            return int(m.group(1), 16)
    raise SystemExit("no rts after %x" % addr)


def bios_calls(syms):
    """Where wait_for_input's two BIOS calls return to.

    It polls with Bconstat and reads with Bconin, one after the other, and both
    come back through the same instruction in the stub -- so the only thing that
    tells them apart afterwards is the return address the stub saved.
    """
    start = syms["wait_for_input"][0]
    out = subprocess.run(["m68k-elf-objdump", "-d",
                          "--start-address=0x%x" % start,
                          "--stop-address=0x%x" % (start + 0x1000), str(ELF)],
                         capture_output=True, text=True).stdout
    hits = []
    for line in out.splitlines():
        m = re.match(r"^\s*([0-9a-f]+):\s+4eb9 ([0-9a-f]{4}) ([0-9a-f]{4})", line)
        if m and int(m.group(2) + m.group(3), 16) == syms["bios"][0]:
            hits.append(int(m.group(1), 16) + 6)
    if len(hits) < 2:
        raise SystemExit("expected two bios calls in wait_for_input")
    return hits[0], hits[1]


def symbol_file_original(path):
    """The same addresses, worked out for the original program instead.

    Its listings are the ones cached from the database, and its addresses are
    absolute with the text base already in them, so they come back out again --
    hatari adds the runtime base itself.
    """
    import re as _re
    root = ROOT.parent / "extracted" / "symbols"
    cache = ROOT / ".cache_asm"
    fn = {}
    for line in (root / "functions.txt").read_text().splitlines():
        f = line.split(None, 2)
        if len(f) == 3 and len(f[0]) == 8:
            try:
                fn[f[1]] = int(f[0], 16)
            except ValueError:
                pass
    gl = {}
    for line in (root / "globals.txt").read_text().splitlines():
        f = line.split()
        if len(f) >= 2 and len(f[0]) == 8:
            try:
                gl.setdefault(f[1], int(f[0], 16))
            except ValueError:
                pass

    def rows(addr):
        out = []
        for line in (cache / ("%08x.s" % addr)).read_text().splitlines():
            if ": " in line:
                at, ins = line.split(": ", 1)
                out.append((int(at, 16), ins.strip()))
        return out

    calls = [a + 6 for a, ins in rows(fn["wait_for_input"])
             if ins.startswith("jsr") and "%08x" % fn["bios"] in ins.replace("0x", "")]
    if len(calls) < 2:
        calls = [a + 6 for a, ins in rows(fn["wait_for_input"])
                 if ins.startswith("jsr") and ("%x" % fn["bios"]) in ins]
    statret, inret = calls[0], calls[1]
    pollret = [a for a, ins in rows(fn["poll_mouse_buttons"]) if ins == "rts"][0]

    base = 0x10000
    out = ["%08x T statstore" % (statret + 2 - base),
           "%08x T incall" % (inret - 6 - base),
           "%08x T inret" % (inret - base),
           "%08x T pollret" % (pollret - base)]
    for n in ("g_nMouse_x", "g_nMouse_y"):
        out.append("%08x D %s" % (gl[n] - base, n))
    path.write_text("\n".join(out) + "\n")


def symbol_file(path):
    """An nm-format file with the addresses hatari cannot name itself."""
    syms = nm()
    statret, inret = bios_calls(syms)
    # Bconstat only reports whether a key is waiting, so its result can simply
    # be replaced where the caller keeps it, two bytes past the return.
    #
    # Bconin cannot be treated that way: it *blocks* until a key arrives, and
    # with the keyboard untouched that never happens -- the emulator sits inside
    # TOS and nothing downstream is ever reached.  So it is not called at all:
    # execution is stopped on the jsr and resumed at the instruction after it,
    # with the key already in D0.
    extra = {"pollret": return_of(syms["poll_mouse_buttons"][0]),
             "statstore": statret + 2,
             "incall": inret - 6, "inret": inret}
    lines = ["%08x T %s" % (a, n) for n, a in extra.items()]
    lines.append("%08x D bios_saveret" % syms["bios_saveret"][0])
    for name in ("g_nMouse_x", "g_nMouse_y"):
        lines.append("%08x D %s" % (syms[name][0], name))
    path.write_text("\n".join(lines) + "\n")


def build(keys, shots):
    if CMD.exists():
        shutil.rmtree(CMD)
    CMD.mkdir(parents=True)
    if os.environ.get("ORIGINAL"):
        symbol_file_original(CMD / "syms.txt")
    else:
        symbol_file(CMD / "syms.txt")

    # Two stops per key, at the two instructions in wait_for_input that keep a
    # BIOS result: the Bconstat poll is told a key is waiting, and the Bconin
    # that follows is given it.
    #
    # Setting D0 at the stub's return instead does not survive -- and arming the
    # next stop there matches again immediately, on the call that has already
    # finished.  These two addresses are distinct and inside the caller, so
    # neither happens.
    def at_return(f, where):
        return "b pc = %s :once :file %s/%s" % (where, CMD, f)

    # skip the blocking Bconin: land on the instruction after its jsr
    skip_call = "r pc=inret\n"

    def after(where, f):
        return "b pc = %s :once :file %s/%s" % (where, CMD, f)

    # with PEEK set, every stop records which call site it caught
    peek = "m bios_saveret 4\n" if os.environ.get("PEEK") else ""
    check = "r\n" if os.environ.get("PEEK") else ""

    steps = list(keys)
    for i, name in enumerate(steps):
        shot = "%s/%02d_%s.png" % (shots, i + 1, name.replace(":", ""))
        nxt = ""
        if i + 1 < len(steps):
            nxt = (after("pollret", "stat%d.cmd" % (i + 1))
                   if steps[i + 1].startswith("click:")
                   else at_return("stat%d.cmd" % (i + 1), "statstore"))
        (CMD / ("shot%d.cmd" % i)).write_text(
            "screenshot %s\n%s\nc\n" % (shot, nxt))


        # after a click the game goes round its loop again and polls the mouse
        # before it polls the keyboard, so that is where the next stop belongs
        if name.startswith("click:"):
            (CMD / ("shot%d.cmd" % i)).write_text(
                "screenshot %s\n%s\nc\n" % (shot, nxt))
            row = int(name.split(":")[1])
            (CMD / ("stat%d.cmd" % i)).write_text(
                "w w g_nMouse_x $%x\nw w g_nMouse_y $%x\nr d0=0x68\n%s\nc\n"
                % (ROW_X, ROW_Y0 + row * ROW_H,
                   at_return("shot%d.cmd" % i, "pollret")))
        else:
            code = keycode(name)
            (CMD / ("stat%d.cmd" % i)).write_text(          # the Bconstat poll
                "%sr d0=0x%x\n%s%s\nc\n"
                % (peek, code, check, at_return("key%d.cmd" % i, "incall")))
            (CMD / ("key%d.cmd" % i)).write_text(           # the Bconin, not made
                "%sr d0=0x%x\n%s%s\nc\n"
                % (peek, code, skip_call,
                   at_return("shot%d.cmd" % i, "pollret")))

    # Two stops before any of that.  The first is only there because hatari
    # reads the program's symbols when the debugger is entered, which happens
    # after a breakpoint's commands have run -- and TEXT is not known until it
    # has.  The second loads the symbol file and starts the sequence.
    guild = int(os.environ.get("GUILD_VBL", "13000"))
    first = (after("pollret", "stat0.cmd")
             if steps and steps[0].startswith("click:")
             else at_return("stat0.cmd", "statstore"))
    (CMD / "first.cmd").write_text(
        "symbols autoload off\nsymbols %s/syms.txt TEXT\n%s\nc\n" % (CMD, first))
    (CMD / "warm.cmd").write_text(
        "b VBL > %d :once :file %s/first.cmd\nc\n" % (guild, CMD))
    (CMD / "start.cmd").write_text(
        "b VBL > %d :once :file %s/warm.cmd\nc\n" % (guild - 200, CMD))


def main():
    prg, shots, keys = sys.argv[1], sys.argv[2], sys.argv[3:]
    out = pathlib.Path(shots)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.glob("*.png"):
        old.unlink()
    build(keys, shots)

    drive = pathlib.Path(os.environ.get("DRIVE", "/tmp/btdrive"))
    shutil.copy(prg, drive / "BARD.PRG")
    run = subprocess.run(
        ["hatari", "--tos", TOS, "--machine", "st", "--monitor", "rgb",
         "--harddrive", str(drive), "--drive-b", "off", "--auto", "C:\\BARD.PRG",
         "--tos-res", "low", "--sound", "off", "--window", "--zoom", "1",
         "--fast-forward", "1", "--log-level", "fatal",
         "--run-vbls", os.environ.get("VBLS", "25000"),
         "--screenshot-format", "png", "--parse", str(CMD / "start.cmd")],
        capture_output=True, text=True,
        # After a :once breakpoint is consumed hatari re-enters the debugger
        # with nothing left to read, and blocks there.  A standing supply of
        # "continue" on stdin means any such stop just resumes.
        input="c\n" * 4000)
    # The debugger's own account of the run: when a key does not land, this is
    # the only place that says why.  Both streams -- hatari puts its own
    # messages on stderr and the debugger's replies on stdout.
    (out / "hatari.log").write_text((run.stdout or "") + (run.stderr or ""))
    made = sorted(p.name for p in out.glob("*.png"))
    print("%d of %d screenshots: %s" % (len(made), len(keys), " ".join(made)))


if __name__ == "__main__":
    main()
