# Extracted assets

Produced from my own disks by the scripts in `../tools/`. EA's artwork, music and
maps — here to study the formats, not to redistribute.

    python3 ../tools/extract_pics.py
    python3 ../tools/extract_maps.py
    python3 ../tools/extract_music.py
    python3 ../tools/extract_sounds.py
    python3 ../tools/extract_ui.py
    python3 ../tools/extract_saves.py

Everything runs from the files already in this repo and needs only Python 3 —
`bt_image.py` writes PNG with nothing but `zlib`, and `bt_gif.py` writes animated
GIF with no dependencies at all.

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
| `bpics_anim/` | looping GIFs of the 49 pictures that move, at the game's own timing |
| `citypics/` | 22 city view tiles |
| `dpics1/`, `dpics2/`, `dpics3/` | the three dungeon tilesets |
| `city_map.png` | Skara Brae, 30×30, one cell per square |
| `levels/` | the 16 maze levels, walls and doors drawn |
| `music/` | the instruments, all 48 scores, and 12 MIDI files |
| `sounds/` | the two digitised samples as WAV |
| `cursors/` | the five mouse forms, hot spot marked |
| `controlp.png` | the command bar, 256×58 |
| `icons/`, `icons_sheet.png` | the five status panels, 17 frames in all |
| `font.png` | the game's own 8×8 proportional font, ADE 32–255 |
| `saves/start_disk.txt` | the six starting characters, their party and Garth's stock |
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
extractor rebuilds that layout and applies each frame in turn.

Because the sequence rewinds to its own start, the natural shape for it is a
looping GIF rather than a strip, and that is what comes out. The timing is the
game's: `step_icon_anim` holds a frame for the block's delay word in ticks of its
own, and it runs on one call in seven of a caller at frame rate, so a tick is
about 140 ms.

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

## The interface files

None of the three says how wide it is. The drawing code does, and in each case the
width it implies multiplies back out to the exact file length, which is the check.

### CONTROLP — the command bar

`draw_status_strip` copies 58 rows of 0x20 longwords to screen offset `0x5330`,
stepping 8 longwords further each row to make up the 160-byte line. 128 bytes a row
is 256 pixels across four planes, and 128 × 58 is `0x1D00` exactly.

The `0x20` that `main` reads first is a straight sixteen-register palette — the game
then decompresses the bitmap over the top of it, so it throws it away and draws the
bar in whatever palette is already up. It agrees with `BARDSCR` everywhere except
registers 4 and 5, the two `vbl_isr` rewrites every frame.

### ICONS — the five status panels

Not one picture: five animated panel icons, whose offsets are in the frame tables
at `0x2F09A` and up and whose heights are in `g_panel_desc`.

| panel | frames | rows | bytes each |
|---|---|---|---|
| light | 4 | 25 | 500 |
| levitation | 4 | 21 | 420 |
| detect | 4 | 15 | 300 |
| compass | 4 | 27 | 540 |
| armor | 1 | 19 | 380 |

That totals 7,420, the decompressed size, with nothing over.

Every row is 20 bytes and every icon is **40 pixels wide**, which is not the
obvious reading of 20 bytes. `draw_panel` copies the first eight words whole — two
16-pixel groups, 32 pixels — and then moves the last four bytes one at a time into
the *high* byte of each plane of a third group, leaving the low bytes alone. So the
third group carries only its left eight pixels. Reading the 20 bytes as 32 pixels
instead clips the right-hand edge off every icon.

### FONT.BIN — the game's own font

A GEM font, but not laid out the way a stock one is. `load_font` reads it in three
goes:

    Fread(0x58,  &g_game_font)     header
    Fread(0x580, g_font_data)      the form      <- data first
    Fread(0x1c0, g_font_offsets)   the offsets   <- offsets last

88 + 1408 + 448 is 1,944, the file size. Reading it the usual way round — offsets
where a stock GEM font keeps them — is what shears the glyphs.

The form is 176 bytes by 8 rows, the offset table is 224 shorts for ADE 32 to 255,
and a glyph is the slice of the form between its own offset and the next one, so
the characters are proportional and not the fixed 8×8 they look like. `$80` to
`$9F` are undefined; `$A0` up is the Atari extended set.

## The starting character disk

`STRTLST`, `STRTATT` and `STRTITEM` are not game data — none of those names appears
in `BARD.PRG`. `AUTO/MAKEDISK.PRG` writes them onto a freshly formatted character
disk under the names the game does use, so they are the *initial* contents of the
three save files, in exactly the formats the game reads.

| seed | becomes | holds |
|---|---|---|
| `STRTLST` | `NMLST` | the character directory |
| `STRTATT` | `NMATT` | the character records |
| `STRTITEM` | `ITEMS` | Garth's stock |

`NMLST` is 30 `BT_DIRENT` of 17 bytes — `char name[15]`, `byte bSlot`, `byte type`
(0 free, 1 character, 2 party). `bSlot` is the record number in `NMATT`.

`NMATT` is 100-byte records seeked at `bSlot * 100`, and what a record holds depends
on the directory type. A **party** record is six 16-byte directory entries for slots
1 to 6, in the clear. A **character** record is obfuscated:

    plain[i] = raw[i] ^ (i * 3) ^ index ^ c0 ^ c1 ^ c2 ^ c3

for the 96 bytes of `BT_CHARACTER` up to `dwEffect_timer`, where `c0..c3` are the
four bytes that follow — a big-endian sum of the 96 plaintext bytes. A sum that does
not match sets `g_fTamper_detected`, which the game never reports but which makes
encounters fire on every tick and quietly stops characters saving. All six records
here verify.

The checksum sits exactly where `dwEffect_timer` would, which is why
`adventurers_guild_menu` clears every character's effect timer on the way in.

`ITEMS` is 128 counts, one per item id, then a key byte:
`plain[i] = raw[i] ^ key ^ i`, and the key is the XOR of all 128 plaintext bytes.
`0xFF` is unlimited. The index is the item id itself — `garths_shoppe` takes
`sell_item`'s return value straight into `g_saved_items` — so Garth starts with ids
1 to 22 unlimited, Torch through Flute, and entry 0 is `ITEMID_NONE` and unreachable.

`STRTITEM` is 448 bytes rather than 129, and the extra 319 are a shipped bug: the
write path in `adventurers_guild_menu` passes `0x140` to `Fwrite` for a one-byte
stack variable, so it writes 320 bytes of stack past it every time it saves. The
reader only ever takes the first byte, so nothing ever notices.

## Nothing left

Every file on both disks is now accounted for: pictures, tiles, cursors, font,
control bar, panel icons, city and maze maps, instruments and scores, the two
digitised samples, and the three starting-disk seeds. What remains on the disks is
`BARD.PRG` and `AUTO/MAKEDISK.PRG`, which are code, and `DESKTOP.INF`, which is
TOS's.

One thing worth keeping straight: the `BPICS` animations are a separate mechanism
from the panel icons in `ICONS`. `draw_icon_row` reads them from the end of each
`BPICS` entry as a run of length-prefixed blocks, which is why a `BPICS` picture is
followed by more data than its 112×88 image needs.

## Still a transcription

The MIDI carries pitch and duration; it does not carry the envelope, the vibrato
or the noise channel, which is most of what the ST actually sounds like.
`music/music.txt` has the raw events and the instrument parameters for anyone who
wants to do it properly.
