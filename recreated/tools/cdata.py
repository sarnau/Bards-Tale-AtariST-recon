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
          "unsigned char": 1,
          "short": 2, "ushort": 2, "BOOL16": 2, "bool": 2, "unsigned short": 2,
          "long": 4, "uint": 4, "ulong": 4, "unsigned long": 4}
SIGNED = {"char", "signed char", "short", "long"}

# Structs whose fields are positions and sizes on the screen.  0x19 is a poor
# way to write 25 rows.
DECIMAL = {"VDI_RECT", "HOTSPOT", "PANEL_DESC", "MFDB"}


def parse_decl(text, name):
    """An extern declaration split into (qualifiers, element type, dimensions).

    A POINTER TO A FUNCTION is a pointer, and it is spelled with the name inside
    the parentheses -- `void (*g_pfnRead_record)()` -- so the pattern below,
    which expects the name last, does not see it at all.  It used to return None
    for those, which reads downstream as "no size" and takes the global out of
    every check that needs one.  Answer for it here: four bytes, like any other
    pointer, whatever it points at.
    """
    m = re.match(r"^(?:(const|volatile)\s+)?(?:(const|volatile)\s+)?"
                 r"(.*?)\s*\(\s*\*\s*%s\s*\)\s*\(.*\)$" % re.escape(name),
                 text.strip())
    if m:
        quals = " ".join(q for q in (m.group(1), m.group(2)) if q)
        return quals, m.group(3).strip(), [], 1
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


class Ctx:
    """What Types.value needs to read the program and name what it points at."""

    def __init__(self, byte_at, long_at, relocs, is_func, strings, names, decls,
                 spans=()):
        self.byte_at, self.long_at = byte_at, long_at
        self.relocs, self.is_func = relocs, is_func
        self.strings, self.names, self.decls = strings, names, decls
        # every string this writes out as a literal: the C carries those bytes
        # now, so the copy in data.s is a duplicate and can be left out
        self.inlined = set()
        # (start, end, name) for each declared global, so a pointer landing in
        # the middle of one is written as an offset into it rather than as a
        # second copy of the text
        self.spans = sorted(spans)

    def bytes(self, at, n):
        return bytes(self.byte_at(at + i) for i in range(n))

    def pointer(self, at):
        if at not in self.relocs:
            return "NULL" if self.long_at(at) == 0 else None
        t = self.long_at(at)
        if t in self.is_func:
            return self.is_func[t]
        # A named global that is not itself text keeps its name: g_apPanel_turns
        # points at the turn counters, and those are numbers.
        nm = self.names.get(t)
        if nm and nm in self.decls and not self.is_text(nm):
            return self.address_of(nm)
        # Inside a buffer the game writes into, an offset into that buffer --
        # never a literal, which would be read-only and shared.
        for lo, hi, nm2, elem in self.spans:
            if lo < t < hi and not self.is_text(nm2):
                if elem and (t - lo) % elem == 0:
                    return "&%s[%d]" % (nm2, (t - lo) // elem)
                return "(char *)&%s + %d" % (nm2, t - lo)
        # Otherwise a string is written as a string.  These tables are arrays of
        # C strings; saying so is the whole point of having types.
        lit = self.text_at(t)
        if lit is not None:
            self.inlined.add(t)
            return escape(lit)
        for lo, hi, nm2, elem in self.spans:
            if not lo < t < hi:
                continue
            if elem and (t - lo) % elem == 0:
                # the subscript counts elements, not bytes: &g_hotspot_recs[1]
                # is twenty bytes in, not one
                return "&%s[%d]" % (nm2, (t - lo) // elem)
            # part way into an element -- a field of a struct, say
            return "(char *)&%s + %d" % (nm2, t - lo)
        if nm and nm in self.decls:
            return self.address_of(nm)
        return None

    def address_of(self, name):
        """How to write a pointer to this global.

        An array is already a pointer to its first element; taking its address
        gives a pointer to the whole array, which is a different type.
        """
        d = self.decls.get(name, "")
        return name if re.search(r"\[\d+\]\s*$", d.strip()) else "&" + name

    def is_text(self, name):
        """Is this global characters?  Array or not.

        g_item_name_strings is declared as a single char and is the head of a
        run of item names, so a table entry aiming at it means "Torch", not the
        address of a global that happens to sit there.
        """
        # const char is text the program only reads, and writing it inline is
        # right.  A plain char array is a buffer the game writes into -- the
        # cast-list rows -- and inlining that would point it at a literal.
        d = self.decls.get(name, "")
        return re.match(r"^const\s+char\s+\w+\s*(\[|$)", d.strip()) is not None

    def text_at(self, a, limit=250):
        out = []
        for i in range(limit):
            try:
                b = self.byte_at(a + i)
            except IndexError:
                return None           # points outside the image; not text

            if b == 0:
                return bytes(out) if out else None
            if not (0x20 <= b < 0x7F or b in (9, 10, 13)):
                return None
            out.append(b)
        return None


def build(byte_at, long_at, names, ends, relocs, decls, is_func, lo, hi, strings,
          types=None, spans=()):
    """([(address, C definition)], addresses handled, strings inlined)."""
    defs, done, inlined = [], {}, set()
    ctx = Ctx(byte_at, long_at, relocs, is_func, strings, names, decls, spans)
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
        # a struct, or an array of them: walk the fields and write each value
        if types is not None and not stars and types.base(base) in types.structs:
            w = types.width(base)
            if w and count * w <= room:
                v = types.value(base, "", dims or [], addr, ctx)
                if v is not None:
                    inlined |= ctx.inlined
                if v is not None:
                    defs.append((addr, "%s = %s;" % (text.strip(),
                                                     v if dims else v)))
                    done[addr] = addr + count * w
                    continue
        if stars and dims:                       # a table of pointers
            if count * 4 > room:
                continue
            items = [ctx.pointer(addr + i * 4) for i in range(count)]
            if any(v is None for v in items):
                continue
            body = items
        elif stars and not dims:                 # a lone pointer
            if room < 4:
                continue
            v = ctx.pointer(addr)
            if v is None:
                continue
            defs.append((addr, "%s = %s;" % (text.strip(), v)))
            done[addr] = addr + 4
            continue
        elif not stars and (types.base(base) if types else base) in SCALAR:
            # BT_SPELL and friends are typedefs of byte or short
            base = types.base(base) if types else base
            w = SCALAR[base]
            if count * w > room:
                continue
            room = count * w
            bs = bytes(byte_at(addr + i) for i in range(room))
            if any(addr + i in relocs for i in range(0, room, 2)):
                continue                          # holds an address, not a number
            if dims and len(dims) > 1 and w == 1 and base in ("char", "signed char"):
                # one literal per row: a two-dimensional char array cannot be
                # initialised from a single flat string
                rowlen = 1
                for k in dims[1:]:
                    rowlen *= k
                body = [escape(bs[i * rowlen:(i + 1) * rowlen].rstrip(b"\0"))
                        for i in range(dims[0])]
            elif dims and len(dims) > 1:
                # rows braced.  A flat initialiser fits a [4][5] declaration in
                # C, but writing the rows out is what says the shape is real --
                # and the shape is what the program's col * 10 + depth * 2 is.
                rowlen = w
                for k in dims[1:]:
                    rowlen *= k
                body = ["{ %s }" % ", ".join(numbers(bs[i * rowlen:(i + 1) * rowlen],
                                                     w, base in SIGNED))
                        for i in range(dims[0])]
            elif dims and w == 1 and is_string(bs) and base in ("char", "signed char"):
                body = [escape(bs[:-1])]
            elif dims:
                body = numbers(bs, w, base in SIGNED)
            else:
                body = numbers(bs, w, base in SIGNED)
        if body is None:
            continue

        decl = text.strip()
        if len(body) == 1 and not dims:
            defs.append((addr, "%s = %s;" % (decl, body[0])))
        elif len(body) == 1 and body[0].startswith('"'):
            defs.append((addr, "%s = %s;" % (decl, body[0])))
        else:
            per = 1 if body and body[0][:1] in '"{' else (
                8 if all(len(b) <= 6 for b in body) else 4)
            defs.append((addr, "%s = {\n%s\n};" % (decl, "\n".join(wrap(body, per)))))
        done[addr] = addr + (count * 4 if stars and dims else room)
    return defs, done, inlined | ctx.inlined


FIELD = re.compile(
    r"^\s*/\* \+0x([0-9a-fA-F]+) \*/\s+([A-Za-z_][\w ]*?)\s+(\**)\s*(\w+)((?:\[\d+\])*)\s*;")


def parse_structs(hdr):
    """struct name -> [(offset, type, stars, field, dims)], in declaration order."""
    out = {}
    for m in re.finditer(r"^struct (\w+) \{(.*?)^\};", hdr, re.M | re.S):
        fields = []
        for line in m.group(2).splitlines():
            if not line.strip() or line.lstrip().startswith("/*") and ";" not in line:
                continue
            f = FIELD.match(line)
            if not f:
                # A field this cannot read would be dropped, and the fields
                # after it would take its place in the initialiser.  Refuse the
                # struct instead: PANEL_DESC's void **pPapFrames was doing
                # exactly that, silently.
                fields = None
                break
            fields.append((int(f.group(1), 16), f.group(2).strip(), f.group(3),
                           f.group(4), [int(d) for d in re.findall(r"\[(\d+)\]", f.group(5))]))
        if fields:
            out[m.group(1)] = fields
    return out


def parse_typedefs(hdr):
    return {m.group(2): m.group(1).strip() for m in
            re.finditer(r"^typedef\s+([A-Za-z_][\w ]*?)\s+(\w+);", hdr, re.M)}


class Types:
    """Enough of bt.h to say how wide a thing is and how to write its value."""

    def __init__(self, hdr):
        self.structs = parse_structs(hdr)
        self.typedefs = parse_typedefs(hdr)

    def base(self, t, depth=0):
        t = t.strip()
        if t in SCALAR or t in self.structs or depth > 8:
            return t
        if t in self.typedefs:
            return self.base(self.typedefs[t], depth + 1)
        return t

    def width(self, t, stars=""):
        if stars:
            return 4
        b = self.base(t)
        if b in SCALAR:
            return SCALAR[b]
        if b in self.structs:
            return max(off + self.width(ft, st) * prod(dims)
                       for off, ft, st, _, dims in self.structs[b])
        return None

    def value(self, t, stars, dims, at, ctx, depth=0, dec=False):
        """The C initialiser for one object of this type at this address."""
        if dims:
            n, rest = dims[0], dims[1:]
            w = self.width(t, stars) * prod(rest)
            if w is None:
                return None
            items = [self.value(t, stars, rest, at + i * w, ctx, depth + 1, dec)
                     for i in range(n)]
            if any(v is None for v in items):
                return None
            return "{ %s }" % ", ".join(items)
        if stars:
            return ctx.pointer(at)
        b = self.base(t)
        if b in self.structs:
            items = []
            for off, ft, st, _, fd in self.structs[b]:
                v = self.value(ft, st, fd, at + off, ctx, depth + 1,
                               dec or b in DECIMAL)
                if v is None:
                    return None
                items.append(v)
            return "{ %s }" % ", ".join(items)
        if b in SCALAR:
            w = SCALAR[b]
            if any(at - (at % 4) + k in ctx.relocs for k in (0,)) and w == 4 and at in ctx.relocs:
                return None                   # a number field holding an address
            v = int.from_bytes(ctx.bytes(at, w), "big", signed=b in SIGNED)
            if dec or -9 <= v <= 9:
                return "%d" % v
            return "-0x%x" % -v if v < 0 else "0x%x" % v
        return None


def prod(dims):
    n = 1
    for d in dims:
        n *= d
    return n
