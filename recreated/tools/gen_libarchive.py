#!/usr/bin/env python3
"""Split mwc/library.s into the archive members MWC's linker actually pulls.

gen_mwc.py writes the game's 19 own library routines (the ones no shipped
archive supplies) as one file, mwc/library.s.  The program itself was not
linked that way: sorting all 42 routines in this address range -- our 19 plus
the 23 gen_c.FROM_ARCHIVE already matches to LIBC/LIBVDI/LIBAES members -- by
where they actually land shows strcmp and _cleanup arriving on their own,
between LIBVDI's and LIBC's members, which only happens when a linker pulls
each from its OWN archive member on demand.  linea_*, the ten long-math
routines and the two MFDB setters each land as one contiguous run, so those
three are one member apiece.  Five members, not one object:

    STRCMP.O    strcmp
    CLEANUP.O   _cleanup
    LINEA.O     linea_init, linea_fill_rect, linea_text_blt,
                linea_show_mouse, linea_hide_mouse
    LONGMATH.O  _ldiv_p, _ldiv, _lmul_p, _lmul, _lrem_p, _lrem,
                _udiv_core, _umul_core, _ulmul_p, _ulmul
    MFDB.O      vdi_set_src_mfdb, vdi_set_dst_mfdb

No local label in any routine is referenced from outside its own group (the
long-math jumps between _ldiv_p/_ldiv/_lmul_p/etc. and the .L labels inside
_udiv_core/_umul_core all stay within LONGMATH; linea_init's own labels stay
within LINEA), so the split is a straight partition of the text -- nothing to
re-resolve.
"""
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MWC = ROOT / "mwc"
OUT = ROOT / "mwc" / "libmine"

GROUPS = [
    ("strcmp.s", ["strcmp_"]),
    ("cleanup.s", ["_cleanup_"]),
    ("linea.s", ["linea_init_", "linea_fill_rect_", "linea_text_blt_",
                 "linea_show_mouse_", "linea_hide_mouse_"]),
    ("longmath.s", ["_ldiv_p_", "_ldiv_", "_lmul_p_", "_lmul_", "_lrem_p_",
                     "_lrem_", "_udiv_core_", "_umul_core_", "_ulmul_p_",
                     "_ulmul_"]),
    ("mfdb.s", ["vdi_set_src_mfdb_", "vdi_set_dst_mfdb_"]),
]


def blocks(text):
    """{routine name: its lines, .globl through the blank line after it}."""
    out, cur, name = {}, [], None
    for line in text.splitlines():
        m = re.match(r"^\t\.globl\t(\S+)$", line)
        if m:
            if name:
                out[name] = cur
            name, cur = m.group(1), []
        if name is not None:
            cur.append(line)
    if name:
        out[name] = cur
    return out


def main():
    src = (MWC / "library.s").read_text()
    header = "\n".join(src.splitlines()[:8])  # the comment block gen_mwc.py carries over verbatim
    routines = blocks(src)
    seen = set()
    OUT.mkdir(exist_ok=True)
    for filename, names in GROUPS:
        missing = [n for n in names if n not in routines]
        if missing:
            raise SystemExit("gen_libarchive: %s missing from mwc/library.s: %s"
                              % (filename, missing))
        seen.update(names)
        body = "\n\n".join("\n".join(routines[n]) for n in names)
        (OUT / filename).write_text(header + "\n\n" + body + "\n")
        print("  %-14s %2d routine(s): %s" % (filename, len(names),
              ", ".join(n.rstrip("_") for n in names)))
    left = set(routines) - seen
    if left:
        raise SystemExit("gen_libarchive: mwc/library.s has routines no group "
                          "claims: %s -- add them to GROUPS" % sorted(left))
    return 0


if __name__ == "__main__":
    sys.exit(main())
