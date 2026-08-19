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
| `city_map.txt`, `city_map.png` | Skara Brae, 30×30 |
| `levels/` | the 16 maze blocks as text maps |
| `music/` | the instruments, all 48 scores, and 12 MIDI files |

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
