#!/usr/bin/env python3
"""Play the game under hatari and photograph it.

The program reads the keyboard through Bconstat and Bconin on device 2, so a
keystroke can be handed to it without touching either the program or the
emulator's own input: hatari breaks on the BIOS trap, steps over it, and puts
the answer in D0.  Bconstat is told a key is waiting; the Bconin that follows is
given the key.  Every key arms the breakpoint for the next one, so the sequence
walks itself forward and the game runs normally in between.

    play.py <prg> <shots-dir> KEY [KEY ...]

A key is one character, or RETURN, ESC, SPACE, or `wait:<n>` for n more frames
before the next one.  A screenshot is taken after every key.

The machine is a plain ST with TOS 1.04 and one floppy drive.  Not EmuTOS: its
Line-A is not complete enough to draw this game's text.  And one drive rather
than two, because with two the program prefixes its filenames with `B:` and the
media-change poke it makes before every open invalidates the handle it already
has open on that drive.  With one, everything comes off the current drive.
"""
import sys, os, subprocess, pathlib, shutil

ROOT = pathlib.Path(__file__).resolve().parents[1]
TOS = os.environ.get("TOS", str(pathlib.Path.home() / "Desktop/TOS104US.ROM"))
CMD = pathlib.Path("/tmp/bt_play")

# What Bconin hands back: the scancode in the top word, the ASCII byte at the
# bottom.  wait_for_input takes the low word, and where that is zero -- the
# arrows, the function keys -- it uses the scancode with 0x1000 set instead.  So
# an arrow has to arrive as its scancode shifted up, not as the 0x1048 the game
# ends up comparing against.
NAMED = {"RETURN": 0x1C000D, "ESC": 0x01001B, "BACKSPACE": 0x0E0008,
         "SPACE": 0x390020,
         "UP": 0x480000, "DOWN": 0x500000, "LEFT": 0x4B0000, "RIGHT": 0x4D0000,
         "F1": 0x3B0000, "F2": 0x3C0000, "F3": 0x3D0000}

# The list windows -- choosing a character to add, picking an item -- take no
# keys at all: prompt_cancel_only only accepts the INPUT_MENU codes that come
# from a click.  So a click has to be simulated too, and at the same level as
# the keys: poll_mouse_buttons is let run and then told a button went down,
# with the pointer put where the row is.  The rows are the rectangles in
# g_hotspot_recs: x 173..292, y 17..24 for the first, eight pixels apart, and
# find_menu_hotspot biases y by two.
ROW_X, ROW_Y0, ROW_H = 200, 19, 8


def keycode(word):
    if word in NAMED:
        return NAMED[word]
    if len(word) == 1:
        return ord(word)
    raise SystemExit("unknown key %r" % word)


def click_files(cmd, i, row, nxt):
    """Break in poll_mouse_buttons, put the pointer on the row, report a press."""
    # `n rts` runs the routine to its return, stepping over the vq_mouse call
    # inside it, so the answer can be replaced without having to know where the
    # routine ends.
    return ("w w g_nMouse_x $%x\nw w g_nMouse_y $%x\nn rts\nr d0=0x68\n%s\nc\n"
            % (ROW_X, ROW_Y0 + row * ROW_H, nxt))


def build(keys, shots):
    """One command file per step, each arming the next.

    No frame counters: the program polls Bconstat only when it is idle, so the
    poll itself is the cue.  A key goes in on one poll and the screen is
    photographed on the next, by which time the program has drawn whatever the
    key asked for.  Waiting on VBL counts instead would mean a condition
    evaluated on every instruction for thousands of frames, which is slow enough
    to matter.
    """
    if CMD.exists():
        shutil.rmtree(CMD)
    CMD.mkdir(parents=True)

    # Stop on the trap itself.  hatari's BiosOpcode condition catches the
    # instruction that makes the call, so one step runs the whole call and lands
    # with its result in D0, ready to be replaced.  Breaking on the program's
    # own bios stub instead and stepping twice does not work: the steps report
    # nothing and the value never reaches the caller.
    #
    # Bconstat is told a key is waiting; the Bconin the program then makes is
    # given the key.
    poll = ("b BiosOpcode = 1 && OsCallParam = 2 && pc < $400000 :once :file %s/%%s"
            % CMD)
    read = ("b BiosOpcode = 2 && OsCallParam = 2 && pc < $400000 :once :file %s/%%s"
            % CMD)
    STEP = "n\n"

    mouse = "b pc = poll_mouse_buttons :once :file %s/%%s" % CMD

    steps = list(keys)
    for i, name in enumerate(steps):
        shot = "%s/%02d_%s.png" % (shots, i + 1, name.replace(":", ""))
        nxt = ((mouse if steps[i + 1].startswith("click:") else poll)
               % ("stat%d.cmd" % (i + 1))) if i + 1 < len(steps) else ""
        (CMD / ("shot%d.cmd" % i)).write_text(
            "screenshot %s\n%s\nc\n" % (shot, nxt))
        if name.startswith("click:"):
            (CMD / ("stat%d.cmd" % i)).write_text(
                click_files(CMD, i, int(name.split(":")[1]),
                            poll % ("shot%d.cmd" % i)))
        else:
            (CMD / ("stat%d.cmd" % i)).write_text(
                "%sr d0=0xffffffff\n%s\nc\n" % (STEP, read % ("key%d.cmd" % i)))
            (CMD / ("key%d.cmd" % i)).write_text(
                "%sr d0=0x%x\n%s\nc\n"
                % (STEP, keycode(name), poll % ("shot%d.cmd" % i)))

    # Waiting for the guild.  Not on the first Bconstat -- something polls the
    # console while the game is still loading, around VBL 2000, and a key handed
    # over there goes nowhere.  Not on a pc breakpoint either: that condition is
    # evaluated on every instruction, and the loading takes twelve thousand
    # frames.  A frame count costs nothing and the guild is up and settled well
    # before this one; the symbol names are available by then too, which they
    # are not when the program's first instruction is caught.
    first = (mouse if steps and steps[0].startswith("click:") else poll) % "stat0.cmd"
    (CMD / "first.cmd").write_text("%s\nc\n" % first)
    # Two stops, not one: hatari reads the program's symbol table when the
    # debugger is entered, and that happens *after* the breakpoint's commands
    # have run.  So the first stop is only there to make the names exist; the
    # second one, a few frames later, is where they get used.
    guild = int(os.environ.get("GUILD_VBL", "13000"))
    (CMD / "warm.cmd").write_text(
        "b VBL > %d :once :file %s/first.cmd\nc\n" % (guild, CMD))
    (CMD / "start.cmd").write_text(
        "b VBL > %d :once :file %s/warm.cmd\nc\n" % (guild - 200, CMD))



def main():
    prg, shots, keys = sys.argv[1], sys.argv[2], sys.argv[3:]
    pathlib.Path(shots).mkdir(parents=True, exist_ok=True)
    for old in pathlib.Path(shots).glob("*.png"):
        old.unlink()
    build(keys, shots)

    drive = pathlib.Path(os.environ.get("DRIVE", "/tmp/btdrive"))
    shutil.copy(prg, drive / "BARD.PRG")
    log = pathlib.Path(shots) / "hatari.log"
    run = subprocess.run(
        ["hatari", "--tos", TOS, "--machine", "st", "--monitor", "rgb",
         "--harddrive", str(drive), "--drive-b", "off", "--auto", "C:\\BARD.PRG",
         "--tos-res", "low", "--sound", "off", "--window", "--zoom", "1",
         "--fast-forward", "1", "--log-level", "fatal",
         "--run-vbls", os.environ.get("VBLS", "20000"),
         "--screenshot-format", "png", "--parse", str(CMD / "start.cmd")],
        capture_output=True, text=True)
    # keep the debugger's own account of the run: when a key does not land,
    # this is the only place that says why
    log.write_text(run.stdout or "")
    made = sorted(p.name for p in pathlib.Path(shots).glob("*.png"))
    print("%d of %d screenshots: %s" % (len(made), len(keys), " ".join(made)))


if __name__ == "__main__":
    main()
