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
| `bpics_anim/` | the animation frames — 49 of the 63 move |
| `citypics/` | 22 city view tiles |
| `dpics1/`, `dpics2/`, `dpics3/` | the three dungeon tilesets |
| `city_map.png` | Skara Brae, 30×30, one cell per square |
| `levels/` | the 16 maze levels, walls and doors drawn |
| `music/` | the instruments, all 48 scores, and 12 MIDI files |
| `sounds/` | the two digitised samples as WAV |
| `cursors/` | the five mouse forms, hot spot marked |
| `*_sheet.png` | contact sheets: every piece of a set on one labelled image |

## The pictures animate

49 of the 63 `BPICS` entries carry animation, appended after the image and read by
`draw_icon_row` as a run of length-prefixed blocks. `step_icon_anim` plays them.

A block is a frame-delay word, then triples of *(screen offset, word, word)* until
the offset stops being positive, then a word that ends the animation when negative
and otherwise starts the next frame. The two words are four bytes, XOR-ed into the
screen at +0, +2, +4 and +6 — the four bitplanes of one 16-pixel group. So a frame
is a list of 16-pixel groups to flip, which is why a whole animation fits in a few
hundred bytes.

The offsets are screen addresses, not picture ones: the picture is blitted at
`0x968` with a 160-byte stride, and the deltas land inside that window. The
extractor rebuilds that layout, applies each frame in turn and writes the result as
a strip.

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
take from `BARDSCR`, the frame the game keeps on screen — with registers 4 and 5
replaced from `g_raster_palette`, because `vbl_isr` rewrites those two every frame
and `BARDSCR`'s values for them are never what is on screen. The dungeon tiles use
all sixteen registers, so for them the difference is visible. Rendering the ten words
as registers 0 to 9 is wrong and looks it: skin comes out magenta and steel comes
out purple.

`CITYPICS` carries no palette at all. Its tiles are drawn with whatever
`apply_time_of_day_color` last set, so they are rendered here against
`set_default_dungeon_palette` -- the daylight colours.

## Maps

Every map carries its own legend and coordinate labels, so nothing has to be
looked up here. Dungeon levels are titled with their LEVS block number, the
picture name stored in the block, and the dungeon level.

### What a square holds

The contents byte is a **bit field**, `BT_MAZE_CELL`, not a code:

    bits 0-1  stairs        bit 4  trap
    bit 2     special       bit 5  pit, descend
    bit 3     darkness      bit 6  ceiling opening, ascend
                            bit 7  fixed encounter

Darkness is drawn as a darker floor rather than a letter because it covers whole
regions — two cells in three on the upper Tower levels — and lettering it would
bury the map.

### Trigger squares

Most of what makes a level interesting is not in the contents byte at all. Ten
lists of `(row, column)` pairs live at `0x400 + offset` in the block, with their
payload at `0x410 + offset`; `find_maze_trigger` walks them and `dungeon_move`
decides what each list means:

| offset | count | square |
|---|---|---|
| 0x20 | 8 | special — the code runs a scripted square |
| 0x40 | 16 | anti-magic — cancels levitation and the compass |
| 0x60 | 8 | teleport — destination in the payload |
| 0x80 | 8 | spinner |
| 0x90 | 8 | smoke — cuts the light to one square |
| 0xA0 | 16 | damage by dungeon level |
| 0xC0 | 8 | spell point regeneration |
| 0xD0 | 8 | no move — apport and stepping forward fail |
| 0xE0 | 8 | message |
| 0xF0 | 8 | fixed encounter — monster type and count in the payload |

### The walls are complete

Each wall is stored twice, once on each side. That is checkable, and it checks
out: across a level, the north bits of row *r* equal the south bits of row *r+1*
in every one of 462 cases, and the same for east against west. Nothing is being
dropped in the drawing.

There is no outer boundary because the maze wraps — `dungeon_cmd_forward` takes
row 22 to 0 and row -1 to 21.

## The digitised samples

`YOU` and `STCHANT` are Huffman-coded like everything else, to 16,383 and 27,000
bytes. The ST has no sample hardware, so `digi_output_byte` plays them through the
YM2149's three volume registers: a byte indexes three 256-entry tables of 4-bit
volumes, the tones are silenced first, and what reaches the speaker is the three
channels summed.

The byte is not a sample value, and that is worth checking rather than assuming:

    mean |delta| / range    raw bytes        0.249
                            through the DAC  0.043
                            shuffled bytes   0.337

Played as PCM the bytes are almost as jagged as shuffling them. Reconstructed as
`amp(vol_a) + amp(vol_b) + amp(vol_c)` with the YM2149's logarithmic volume curve
they are six times smoother and nothing like noise, so that is the reconstruction
the extractor writes.

The rates are estimates. Neither player uses a timer — both busy-loop, so the rate
is whatever the instruction timing gives. `digi_output_byte` is about 228 cycles,
`play_you_sample` adds a near-empty inner loop and `play_chant_sample` a
19-iteration one, which at 8 MHz is roughly 30 kHz and 13 kHz. PSG accesses carry
wait states that this does not model, so the true rates are somewhat lower; pass
`--rate-you` or `--rate-chant` to override.

## What is left

Four files on disk A are still undecoded, and one group belongs to another
program entirely.

| file | state |
|---|---|
| `CONTROLP` | decompresses cleanly to 7,456 bytes — a 0x20 header and a 0x1D00 bitmap, per `main` — but I have not found its width, so it is not rendered yet |
| `ICONS` | decompresses cleanly to 7,420 bytes into `g_icons_data`; same problem |
| `FONT.BIN` | a GEM monospaced 8x8 strike, 224 characters, form 176 bytes wide. The header parses; the offset table does not sit where a stock GEM font puts it, so the glyphs come out sheared |
| `STRTLST`, `STRTATT`, `STRTITEM` | not game data. None of those names appears in `BARD.PRG`; `AUTO/MAKEDISK.PRG` references `strtlst`, so they seed a fresh character disk. `STRTLST` is 30 records of 17 bytes, the same shape as `NMLST`, and holds the pre-made starting party |

The animated panel icons are not in `ICONS` at all: `draw_icon_row` reads them from
the end of each `BPICS` entry as a run of length-prefixed blocks, which is why a
`BPICS` picture is followed by more data than its 112x88 image needs.

## Still a transcription

The MIDI carries pitch and duration; it does not carry the envelope, the vibrato
or the noise channel, which is most of what the ST actually sounds like.
`music/music.txt` has the raw events and the instrument parameters for anyone who
wants to do it properly.
