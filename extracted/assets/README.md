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

## Maps

Every map carries its own legend, so the colours do not have to be looked up here.
The dungeon levels are titled with their LEVS block number, the picture name
stored in the block, and the dungeon level.

Skara Brae is drawn the same way as a dungeon level rather than as coloured
blocks, because it is the same kind of thing: `sample_city_view` treats a square
of zero as open street and anything else as solid, so the walls on the city map
are the boundaries between the two. The markers are the `BT_BUILDING` code in the
top five bits, which only matters once the party walks into the square.

The legend font is my own, not the game's. `FONT.BIN` is a GEM 8x8 strike and
could be used instead, but the legends belong to these tools rather than to the
game.

## Completeness

The tile extraction is exact, and the totals are the check:

    CITYPICS   31 tiles, 88,728 of 88,728 bytes
    DPICS1/2/3 18 blocks each, 22,464 of 22,464 (the other 20 are the palette)

Both files are accounted for byte for byte, because the sizes are not guessed --
they are computed from the same rectangle tables the game reads at load time,
`g_city_tile_src`, `g_city_thru_src` and `g_city_ahead_src` for the city, and
`g_side_wall_src`, `g_feature_src` and `g_ahead_wall_src` with their `_dx`
companions for the dungeons.

Only 18 of the dungeon set's 27 descriptors own pixels. `load_dungeon_pics`
allocates for the first 4 of `g_pic_mfdb`, all 6 of `g_pic_mfdb2` and the first 8
of `g_pic_mfdb3`; the remaining nine point back at those. The four side-wall
blocks are the four depths of the centre column, and the side columns draw the
same pixels into a different rectangle.

The dungeon body also begins 2,520 bytes in, after the backdrop.

## Still a transcription

The MIDI carries pitch and duration; it does not carry the envelope, the vibrato
or the noise channel, which is most of what the ST actually sounds like.
`music/music.txt` has the raw events and the instrument parameters for anyone who
wants to do it properly.
