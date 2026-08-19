# Extracted assets

Produced from my own disks by the scripts in `../tools/`. EA's artwork, music and
maps — here to study the formats, not to redistribute.

    python3 ../tools/extract_pics.py
    python3 ../tools/extract_maps.py
    python3 ../tools/extract_music.py

Everything runs from the files already in this repo and needs only Python 3 —
`bt_image.py` writes PNG with nothing but `zlib`.

## Compression

Every resource except `INSTRUMS` is Huffman-coded with the game's own scheme,
reimplemented in `bt_huffman.py` from `build_huffman_tree`, `huffman_read_bit`
and `huffman_decompress`.

An 8-byte header, of which the first longword is the uncompressed size, then the
code tree written into the front of the bit stream:

    bit 0   internal node: build left, READ AND DISCARD ONE BIT, build right
    bit 1   leaf: the next 8 bits are the byte value

The discarded bit is real — `build_huffman_tree` calls `huffman_read_bit` and
never looks at the result, so the encoder emits a spare bit there. Every file
decodes to exactly the length its header claims, which is the check that the
reimplementation is right.

`BPICS` is the exception and the interesting one: its 63 entries carry no tree of
their own. `load_citytree` builds one tree from `CITYTREE` and reuses it for every
picture, so a `BPICS` entry is a bare code stream starting at its directory
offset with no header at all.

## What comes out

| | |
|---|---|
| `cover.png`, `bardscr.png` | full 320×200 screens, 16-colour palette |
| `bpics/` | 63 portraits and scenes, 112×88, 10 colours |
| `citypics/` | 22 city view tiles |
| `dpics1/`, `dpics2/`, `dpics3/` | the three dungeon tilesets |
| `city_map.png` | Skara Brae, 30×30, one cell per square |
| `levels/` | the 16 maze levels, walls and doors drawn |
| `music/` | the instruments, all 48 scores, and 12 MIDI files |

## Palettes

A picture supplies ten colour words and they do **not** land in registers 0 to 9.
`vbl_isr` scatters them:

    HW[1]      <- colours[0]
    HW[7..14]  <- colours[1..8]
    HW[6]      <- colours[9]      (the sky, set through Setcolor)

The registers a picture does not own keep whatever the interface put there, which
is why the pictures use indices 0, 2, 3 and 15 without supplying them -- and why
they never use 4 or 5, the two `g_raster_palette` rewrites every frame.

So a picture can only be rendered against the interface palette, which these tools
take from `BARDSCR`, the frame the game keeps on screen. Rendering the ten words
as registers 0 to 9 is wrong and looks it: skin comes out magenta and steel comes
out purple.

`CITYPICS` carries no palette at all. Its tiles are drawn with whatever
`apply_time_of_day_color` last set, so they are rendered here against
`set_default_dungeon_palette` -- the daylight colours.

## Map colours

    white   solid wall          red     a scripted square
    green   door                blue    stairs
    yellow  secret door         violet  a trap square

On the city map each colour is a group of `BT_BUILDING` codes: blue the towers and
temples, green the shops and guilds, white the gates, red the statues and
oddities, grey open street.

## Incomplete

The tile extraction is partial, and the numbers say so: `CITYPICS` accounts for
58,008 of its 88,728 bytes and each `DPICS` file for 19,512 of 22,484. The blocks
that come out are correct — their sizes are computed from the same rectangle
tables the game uses at load time — but there are more groups in those files than
the two I have walked. The rest needs the remaining source-rectangle tables read
out of the program the same way.

The MIDI is a transcription. It carries pitch and duration; it does not carry the
envelope, the vibrato or the noise channel, which is most of what the ST actually
sounds like. `music.txt` has the raw events and the instrument parameters if you
want the real thing.
