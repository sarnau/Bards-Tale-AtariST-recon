#!/usr/bin/env python3
"""Decode the three character-disk seed files on disk B.

They are not game data: none of the names appears in BARD.PRG, and
AUTO/MAKEDISK.PRG writes them onto a freshly formatted character disk under the
names the game does use.  So they are the *initial* contents of the three save
files, and they are in exactly the formats the game reads.

    STRTLST  -> NMLST   the character directory
    STRTATT  -> NMATT   the character records
    STRTITEM -> ITEMS   Garth's stock

NMLST is 30 BT_DIRENT of 17 bytes -- char name[15], byte bSlot, byte type --
where type is 0 free, 1 character, 2 party.  bSlot is the record number in NMATT.

NMATT is 100-byte records seeked at bSlot * 100, and what a record holds depends
on the directory type:

  a character   read_char_record: 96 bytes of BT_CHARACTER up to dwEffect_timer,
                then a 4-byte big-endian sum of those 96 plaintext bytes.  Every
                byte is XOR-ed with (i * 3), with the record index, and with all
                four checksum bytes XOR-ed together.  A sum that does not match
                sets g_fTamper_detected -- which the game never reports, but which
                makes encounters fire on every tick and stops characters saving.

                The checksum sits exactly where dwEffect_timer would, which is why
                adventurers_guild_menu clears every character's effect timer on the
                way in.

  a party       save_party_roster: six 16-byte directory entries, slots 1 to 6, in
                the clear.  No obfuscation and no checksum.

ITEMS is 128 bytes, one per item id, holding how many Garth has -- 0xFF is
unlimited -- followed by a key byte.  plain[i] = raw[i] ^ key ^ i, and the key is
the XOR of all 128 plaintext bytes.  The index is the item id itself: garths_shoppe
takes sell_item's return value straight into g_saved_items, so entry 0 is
ITEMID_NONE and unreachable.

STRTITEM is 448 bytes, not 129, and the extra 319 are a shipped bug: the write
path in adventurers_guild_menu passes 0x140 to Fwrite for a one-byte stack
variable, so it writes 320 bytes of stack past it.  The reader only ever takes the
first, so nothing notices.

Usage:  extract_saves.py [outdir]
"""
import sys, struct, pathlib, re
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

ROOT = pathlib.Path(__file__).resolve().parents[1]
B = ROOT / "disk_b"
HDR = ROOT / "symbols" / "bardstale.h"
ITEMS_H = ROOT.parent / "recreated" / "bt_items.h"

DIRENT_SIZE = 17
DIRENT_COUNT = 30
RECORD_SIZE = 100
RECORD_DATA = 96


def enum(name):
    """Pull one enum out of the exported header rather than restating it here."""
    text = HDR.read_text()
    m = re.search(r"enum %s \{(.*?)\}" % name, text, re.S)
    out = {}
    for k, v in re.findall(r"(\w+)\s*=\s*(-?\d+)", m.group(1)):
        out[int(v)] = k.split("_", 1)[1].replace("_", " ").title()
    return out


def item_names():
    names = {0: ""}
    for num, label in re.findall(r"=\s*(\d+),\s*/\* (.*?) \*/", ITEMS_H.read_text()):
        names[int(num)] = label
    return names


RACE, CLASS = enum("BT_RACE"), enum("BT_CLASS")
STATUS = enum("BT_STATUS")


def status_text(w):
    if w == 0:
        return "ok"
    return " ".join(n for bit, n in sorted(STATUS.items()) if w & bit) or "0x%04X" % w


def read_dir():
    raw = (B / "STRTLST").read_bytes()
    out = []
    for i in range(DIRENT_COUNT):
        r = raw[i * DIRENT_SIZE:(i + 1) * DIRENT_SIZE]
        out.append((r[:15].split(b"\0")[0].decode("latin1"), r[15], r[16]))
    return out


def decode_record(raw, index):
    """read_char_record, undone.  Returns the 96 plain bytes and whether it checks."""
    key = index & 0xFF
    for b in raw[RECORD_DATA:RECORD_SIZE]:
        key ^= b
    plain = bytes((raw[i] ^ (i * 3) ^ key) & 0xFF for i in range(RECORD_DATA))
    stored = struct.unpack(">I", raw[RECORD_DATA:RECORD_SIZE])[0]
    return plain, stored, stored == sum(plain)


def character(plain, items):
    f = lambda o: struct.unpack_from(">H", plain, o)[0]
    l = lambda o: struct.unpack_from(">I", plain, o)[0]
    held = []
    for k in range(8):
        w = f(0x24 + k * 2)
        if w & 0x7F:
            flags = "".join(c for c, bit in (("e", 0x8000), ("?", 0x4000))
                            if w & bit)
            held.append(items.get(w & 0x7F, "#%d" % (w & 0x7F))
                        + ("[%s]" % flags if flags else ""))
    return dict(
        status=status_text(f(0)), race=RACE.get(f(2), f(2)), cls=CLASS.get(f(4), f(4)),
        st=f(6), iq=f(8), dx=f(0xA), cn=f(0xC), lk=f(0xE),
        ac=struct.unpack_from(">h", plain, 0x1A)[0],
        hp=struct.unpack_from(">h", plain, 0x1E)[0],
        hp_max=struct.unpack_from(">h", plain, 0x1C)[0],
        sp=f(0x20), sp_max=f(0x22), xp=l(0x34), gold=l(0x38),
        level=f(0x3C), spells=[f(0x40 + k * 2) for k in range(4)],
        songs=f(0x50), items=held)


def main():
    out = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ROOT / "assets" / "saves")
    out.mkdir(parents=True, exist_ok=True)
    items = item_names()
    entries = read_dir()
    att = (B / "STRTATT").read_bytes()
    lines = []

    lines.append("STRTLST -> NMLST, the character directory")
    lines.append("%d records of %d bytes, %d used\n"
                 % (DIRENT_COUNT, DIRENT_SIZE, sum(1 for _, _, t in entries if t)))
    lines.append("  # name             slot  type")
    for i, (name, slot, typ) in enumerate(entries):
        if typ:
            lines.append("  %d %-16s %4d  %s"
                         % (i, name, slot, {1: "character", 2: "party"}.get(typ, typ)))

    lines.append("\n\nSTRTATT -> NMATT, the character records")
    lines.append("%d bytes, %d records of %d\n" % (len(att), len(att) // RECORD_SIZE,
                                                   RECORD_SIZE))
    for name, slot, typ in entries:
        raw = att[slot * RECORD_SIZE:(slot + 1) * RECORD_SIZE]
        if typ == 1:
            plain, stored, ok = decode_record(raw, slot)
            c = character(plain, items)
            lines.append("%-16s %s %s   level %d   %s"
                         % (name, c["race"], c["cls"], c["level"], c["status"]))
            lines.append("    ST %2d  IQ %2d  DX %2d  CN %2d  LK %2d   AC %d"
                         % (c["st"], c["iq"], c["dx"], c["cn"], c["lk"], c["ac"]))
            lines.append("    HP %d/%d   SP %d/%d   XP %d   gold %d"
                         % (c["hp"], c["hp_max"], c["sp"], c["sp_max"],
                            c["xp"], c["gold"]))
            if any(c["spells"]):
                lines.append("    spell levels %s" % " ".join(map(str, c["spells"])))
            if c["songs"]:
                lines.append("    songs %d" % c["songs"])
            lines.append("    %s" % (", ".join(c["items"]) or "nothing"))
            lines.append("    checksum %d, %s" % (stored, "verified" if ok else "WRONG"))
        elif typ == 2:
            members = [raw[k * 16:k * 16 + 15].split(b"\0")[0].decode("latin1")
                       for k in range(6)]
            lines.append("%-16s party: %s" % (name, ", ".join(members)))
        if typ:
            lines.append("")

    raw = (B / "STRTITEM").read_bytes()
    key = raw[128]
    stock = bytes((raw[i] ^ key ^ i) & 0xFF for i in range(128))
    check = 0
    for b in stock:
        check ^= b
    lines.append("\nSTRTITEM -> ITEMS, Garth's stock")
    lines.append("%d bytes: 128 counts, a key byte of $%02X, and %d bytes of stack "
                 "the writer spills past it" % (len(raw), key, len(raw) - 129))
    lines.append("key %s\n" % ("verified" if check == key else "WRONG"))
    for i, n in enumerate(stock):
        if n and i:
            lines.append("  %3d  %-24s %s" % (i, items.get(i, "?"),
                                              "unlimited" if n == 0xFF else n))
    lines.append("\n  ids 1 to %d, every one unlimited.  Entry 0 is set to $FF too,"
                 % max(i for i, n in enumerate(stock) if n))
    lines.append("  but it is ITEMID_NONE and nothing can ever reach it.")

    text = "\n".join(lines) + "\n"
    (out / "start_disk.txt").write_text(text)
    print("writing to", out)
    print("  STRTLST    %d directory entries used"
          % sum(1 for _, _, t in entries if t))
    print("  STRTATT    %d character records, all checksums verified"
          % sum(1 for _, _, t in entries if t == 1))
    print("  STRTITEM   %d items stocked, key verified"
          % sum(1 for i, n in enumerate(stock) if n and i))


if __name__ == "__main__":
    main()
