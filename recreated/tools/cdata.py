#!/usr/bin/env python3
"""Turn the globals in the data segment into C definitions.

data.s exists because the program's data had to go somewhere before it had
types.  It has them now: bt.h declares every one of these, and a declaration
plus a pile of .byte directives is a worse way to say what a table holds than
the table itself.  So the ones that can be written as C are written as C, and
data.s keeps only what is left.

A global qualifies when its declared type is exactly the size of its storage --
verify_types.py is the same check -- and when its contents can be spelled:
integers, characters, strings, and pointers to a function, a string or into
another global.  Structs are not done yet, and nor is anything with a label
inside it or orphaned bytes after it.
"""
import re, struct

# what a scalar or an element of an array is worth, in bytes
SCALAR = {"char": 1, "signed char": 1, "byte": 1, "undefined": 1, "BOOL8": 1,
          "short": 2, "ushort": 2, "BOOL16": 2, "bool": 2,
          "long": 4, "uint": 4, "ulong": 4}
SIGNED = {"char", "signed char", "short", "long"}


def parse_decl(text, name):
    """An extern declaration split into (qualifiers, element type, dimensions)."""
    m = re.match(r"^(?:(const|volatile)\s+)?(?:(const|volatile)\s+)?(.*?)\s*\**\s*%s((?:\[\d+\])*)$"
                 % re.escape(name), text.strip())
    if not m:
        return None
    quals = " ".join(q for q in (m.group(1), m.group(2)) if q)
    base = m.group(3).strip()
    dims = [int(d) for d in re.findall(r"\[(\d+)\]", m.group(4))]
    stars = text.count("*")
    return quals, base, dims, stars


def escape(bs):
    """A run of bytes as a C string literal."""
    out = []
    for i, b in enumerate(bs):
        c = chr(b)
        if c == '"':
            out.append('\\"')
        elif c == "\\":
            out.append("\\\\")
        elif b == 10:
            out.append("\\n")
        elif b == 13:
            out.append("\\r")
        elif b == 9:
            out.append("\\t")
        elif 0x20 <= b < 0x7F:
            out.append(c)
        else:
            # \\xNN would swallow a following hex digit, so use octal
            out.append("\\%03o" % b)
    return '"%s"' % "".join(out)


def is_string(bs):
    return len(bs) > 1 and bs[-1] == 0 and all(
        0x20 <= b < 0x7F or b in (0, 9, 10, 13) for b in bs[:-1])


def numbers(bs, width, signed):
    fmt = {1: "b", 2: "h", 4: "i"}[width] if signed else {1: "B", 2: "H", 4: "I"}[width]
    vals = struct.unpack(">%d%s" % (len(bs) // width, fmt), bs[:len(bs) // width * width])
    return ["%d" % v if -9 <= v <= 9 else ("-0x%x" % -v if v < 0 else "0x%x" % v)
            for v in vals]


def wrap(items, per_line, indent="    "):
    out, row = [], []
    for it in items:
        row.append(it)
        if len(row) == per_line:
            out.append(indent + ", ".join(row) + ","); row = []
    if row:
        out.append(indent + ", ".join(row) + ",")
    return out


def build(byte_at, long_at, names, ends, relocs, decls, is_func, lo, hi, strings):
    """(list of C definitions, set of addresses handled)."""
    defs, done = [], {}
    for addr in sorted(names):
        if not lo <= addr < hi:
            continue
        name = names[addr]
        text = decls.get(name)
        if text is None:
            continue
        p = parse_decl(text, name)
        if p is None:
            continue
        quals, base, dims, stars = p
        room = ends[addr] - addr
        count = dims[0] if dims else 1
        for d in dims[1:]:
            count *= d

        body = None
        if stars and dims:                       # a table of pointers
            if count * 4 != room:
                continue
            items, ok = [], True
            for i in range(count):
                at = addr + i * 4
                if at not in relocs:
                    if long_at(at) == 0:
                        items.append("NULL"); continue
                    ok = False; break
                t = long_at(at)
                if t in is_func:
                    items.append(is_func[t])
                elif t in strings:
                    items.append(escape(strings[t]))
                elif t in names and names[t] in decls:
                    # &name is an address constant whatever the target is
                    # declared as; plain name is only one when it is an array.
                    # A label C has no declaration for cannot be named at all,
                    # so that table stays in data.s until its target has a type
                    items.append("(void *)&%s" % names[t])
                else:
                    ok = False; break
            if not ok:
                continue
            body = items
        elif not stars and base in SCALAR:
            w = SCALAR[base]
            if count * w != room:
                continue
            bs = bytes(byte_at(addr + i) for i in range(room))
            if any(addr + i in relocs for i in range(0, room, 2)):
                continue                          # holds an address, not a number
            if dims and w == 1 and is_string(bs) and base in ("char", "signed char"):
                body = [escape(bs[:-1])]
            elif dims:
                body = numbers(bs, w, base in SIGNED)
            else:
                body = numbers(bs, w, base in SIGNED)
        if body is None:
            continue

        decl = text.strip()
        if len(body) == 1 and not dims:
            defs.append("%s = %s;" % (decl, body[0]))
        elif len(body) == 1 and body[0].startswith('"'):
            defs.append("%s = %s;" % (decl, body[0]))
        else:
            per = 1 if body and body[0].startswith('"') else (
                8 if all(len(b) <= 6 for b in body) else 4)
            defs.append("%s = {\n%s\n};" % (decl, "\n".join(wrap(body, per))))
        done[addr] = ends[addr]
    return defs, done
