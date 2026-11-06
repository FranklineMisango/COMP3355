#!/usr/bin/env python3
"""Generate structure-aware GIF seeds for the giflib lab target.

Why this exists
---------------
`dgif_target` only calls DGifOpen + DGifSlurp + DGifSavedExtensionToGCB, so the
branches that matter live in dgif_lib.c (block parsing, LZW expansion) and
gifalloc.c (colour maps, saved images). A libFuzzer campaign started from the
shipped seeds plateaus at ~257 edges because almost no random mutation of a
600-byte GIF stays *decodable*: one flipped bit in the LZW stream and the
decoder bails at the first error. Everything interesting behind that point
(interlaced passes, local colour tables, multi-frame saved images, extension
blocks) needs input that is still a valid GIF.

This generator emits valid GIF87a/GIF89a files crossing the structural matrix:

    screen/global colour table   present, absent
    image descriptor             inside screen, larger than screen, zero-sized
    local colour table           absent, present
    interlace flag               on, off
    LZW minimum code size        2..8 (2 exercises code-width growth from the
                                 bottom; 8 the 12-bit ceiling)
    frames                       1, 2, 20 (SavedImage array growth)
    extensions                   graphics control (4 disposal modes, transparent
                                 index in and out of range), comment, plain
                                 text, application/NETSCAPE loop
    damage                       truncated at header / descriptor / LZW
                                 sub-block, missing trailer, bytes after it

Files are named `<label>.gif` so `./tools/seed_coverage.sh giflib <dir>
--per-seed` stays readable.

    python3 tools/seedgen_giflib.py --out work/giflib/gen
    python3 tools/seedgen_giflib.py --out work/giflib/gen --no-damage
"""

from __future__ import annotations

import argparse
from pathlib import Path


# ---------------------------------------------------------------------------
# LZW encoder (the part a fuzzer cannot synthesise by mutation)
# ---------------------------------------------------------------------------
class BitWriter:
    """LSB-first bit packer, as GIF's LZW stream requires."""

    def __init__(self) -> None:
        self._bits = 0
        self._nbits = 0
        self._out = bytearray()

    def write(self, code: int, width: int) -> None:
        self._bits |= code << self._nbits
        self._nbits += width
        while self._nbits >= 8:
            self._out.append(self._bits & 0xFF)
            self._bits >>= 8
            self._nbits -= 8

    def finish(self) -> bytes:
        if self._nbits:
            self._out.append(self._bits & 0xFF)
        return bytes(self._out)


def lzw_encode(pixels: bytes, min_code_size: int) -> bytes:
    """Compress `pixels` the way GIF expects (clear code, growing code width)."""
    clear = 1 << min_code_size
    eoi = clear + 1
    table = {bytes([i]): i for i in range(clear)}
    next_code = eoi + 1
    width = min_code_size + 1
    w = BitWriter()
    w.write(clear, width)

    cur = b""
    for byte in pixels:
        piece = bytes([byte])
        if cur + piece in table:
            cur += piece
            continue
        w.write(table[cur], width)
        table[cur + piece] = next_code
        next_code += 1
        if next_code > (1 << width) and width < 12:
            width += 1
        if next_code >= 4096:          # table full: restart with a clear code
            w.write(clear, width)
            table = {bytes([i]): i for i in range(clear)}
            next_code = eoi + 1
            width = min_code_size + 1
        cur = piece
    if cur:
        w.write(table[cur], width)
    w.write(eoi, width)
    return w.finish()


def sub_blocks(data: bytes) -> bytes:
    """Wrap payload in GIF data sub-blocks (<=255 bytes) plus terminator."""
    out = bytearray()
    for i in range(0, len(data), 255):
        chunk = data[i:i + 255]
        out.append(len(chunk))
        out += chunk
    out.append(0)
    return bytes(out)


# ---------------------------------------------------------------------------
# GIF assembly
# ---------------------------------------------------------------------------
def colour_table(colours: list[tuple[int, int, int]], size_bits: int) -> bytes:
    """Pad/truncate a palette to exactly 2**(size_bits+1) entries."""
    entries = 1 << (size_bits + 1)
    out = bytearray()
    for i in range(entries):
        r, g, b = colours[i % len(colours)]
        out += bytes((r, g, b))
    return bytes(out)


def gradient(width: int, height: int, modulo: int) -> bytes:
    """Deterministic pixel data that compresses poorly enough to grow codes."""
    return bytes(((x * 7 + y * 13) % modulo)
                 for y in range(height) for x in range(width))


def gce(disposal: int = 0, transparent: int | None = None,
        delay: int = 0) -> bytes:
    packed = (disposal & 0x07) << 2
    if transparent is not None:
        packed |= 0x01
    return (b"\x21\xf9\x04" + bytes((packed,)) + delay.to_bytes(2, "little") +
            bytes((transparent or 0, 0x00)))


def comment(text: bytes) -> bytes:
    return b"\x21\xfe" + sub_blocks(text)


def application(ident: bytes, payload: bytes) -> bytes:
    return b"\x21\xff" + bytes((len(ident),)) + ident + sub_blocks(payload)


def plain_text() -> bytes:
    # 12-byte header: grid position, grid size, cell size, fg/bg index.
    header = bytes((4, 0, 4, 0, 8, 8, 4, 4, 1, 0))
    return b"\x21\x01" + bytes((len(header),)) + header + sub_blocks(b"plain text")


def image(
    width: int,
    height: int,
    colours: list[tuple[int, int, int]],
    *,
    left: int = 0,
    top: int = 0,
    interlace: bool = False,
    local_table: int | None = None,     # size_bits for a local colour table
    min_code_size: int = 2,
) -> bytes:
    packed = 0x40 if interlace else 0x00
    out = bytearray(b"\x2c")
    out += left.to_bytes(2, "little") + top.to_bytes(2, "little")
    out += width.to_bytes(2, "little") + height.to_bytes(2, "little")
    if local_table is not None:
        packed |= 0x80 | (local_table & 0x07)
    out.append(packed)
    if local_table is not None:
        out += colour_table(colours, local_table)
    out.append(min_code_size)
    out += sub_blocks(lzw_encode(gradient(width, height, 1 << min_code_size),
                                 min_code_size))
    return bytes(out)


def gif(
    screen_w: int,
    screen_h: int,
    *,
    version: bytes = b"89a",
    global_table: int | None = 1,       # size_bits, or None for "no GCT"
    colours: list[tuple[int, int, int]] | None = None,
    background: int = 0,
    frames: list[bytes] | None = None,
    pre: bytes = b"",
) -> bytes:
    colours = colours or [(0, 0, 0), (255, 0, 0), (0, 255, 0), (0, 0, 255)]
    packed = 0x70 if global_table is None else 0x80 | 0x70 | (global_table & 0x07)
    out = bytearray(b"GIF" + version)
    out += screen_w.to_bytes(2, "little") + screen_h.to_bytes(2, "little")
    out.append(packed)
    out.append(background & 0xFF)
    out.append(0)                        # pixel aspect ratio
    if global_table is not None:
        out += colour_table(colours, global_table)
    out += pre
    for frame in frames or []:
        out += frame
    out += b"\x3b"                       # trailer
    return bytes(out)


# ---------------------------------------------------------------------------
# The matrix
# ---------------------------------------------------------------------------
def pseudo_random(width: int, height: int, seed: int = 1) -> bytes:
    """Noisy pixels: keeps LZW emitting new codes so the 4096-entry table fills."""
    out = bytearray()
    state = seed
    for _ in range(width * height):
        state = (state * 1103515245 + 12345) & 0x7FFFFFFF
        out.append((state >> 12) & 0xFF)
    return bytes(out)


def noise_image(width: int, height: int, min_code_size: int = 8) -> bytes:
    """Full-size noisy frame, to walk the LZW code table up to LZ_MAX_CODE."""
    out = bytearray(b"\x2c")
    out += (0).to_bytes(2, "little") * 2
    out += width.to_bytes(2, "little") + height.to_bytes(2, "little")
    out.append(0x00)
    out.append(min_code_size)
    out += sub_blocks(lzw_encode(pseudo_random(width, height), min_code_size))
    return bytes(out)


def build_variants() -> dict[str, bytes]:
    small = [(0, 0, 0), (255, 0, 0), (0, 255, 0), (0, 0, 255)]
    v: dict[str, bytes] = {}

    v["minimal-1x1"] = gif(1, 1, frames=[image(1, 1, small)])
    v["no-gct"] = gif(8, 8, global_table=None,
                      frames=[image(8, 8, small, local_table=1)])
    v["gct-2bit"] = gif(8, 8, global_table=1, frames=[image(8, 8, small)])
    v["gct-8bit"] = gif(64, 64, global_table=7,
                        frames=[image(64, 64, small, min_code_size=8)])
    v["interlaced"] = gif(16, 16, frames=[image(16, 16, small, interlace=True)])
    v["local-table"] = gif(16, 16, frames=[
        image(16, 16, small, local_table=1),
        image(16, 16, small, local_table=3, min_code_size=4),
    ])
    v["frames-3"] = gif(16, 16, frames=[image(16, 16, small, left=0, top=0),
                                        image(8, 8, small, left=4, top=4),
                                        image(4, 4, small, left=12, top=12)])
    v["frames-20"] = gif(32, 32, frames=[
        image(32, 32, small, min_code_size=3) for _ in range(20)
    ])
    v["frame-oversized"] = gif(8, 8,
                               frames=[image(64, 64, small, min_code_size=6)])
    v["frame-zero"] = gif(8, 8, frames=[image(0, 0, small)])
    v["gce-disposal"] = gif(8, 8, pre=b"".join(gce(disposal=d)
                                               for d in range(4)),
                            frames=[image(8, 8, small)])
    v["gce-transparent"] = gif(8, 8, pre=gce(transparent=2),
                               frames=[image(8, 8, small)])
    v["gce-transparent-oob"] = gif(8, 8, pre=gce(transparent=250),
                                   frames=[image(8, 8, small)])
    v["gce-delay"] = gif(8, 8, pre=gce(delay=65535),
                         frames=[image(8, 8, small)])
    v["comment"] = gif(8, 8, pre=comment(b"giflib seed"),
                       frames=[image(8, 8, small)])
    v["comment-long"] = gif(8, 8, pre=comment(b"A" * 600),
                            frames=[image(8, 8, small)])
    v["netscape-loop"] = gif(8, 8, pre=application(b"NETSCAPE2.0",
                                                   b"\x01\x00\x00"),
                             frames=[image(8, 8, small),
                                     image(8, 8, small, left=2, top=2)])
    v["plaintext"] = gif(8, 8, pre=plain_text(), frames=[image(8, 8, small)])
    v["all-extensions"] = gif(
        32, 32,
        pre=(gce(disposal=2, transparent=1, delay=7) + comment(b"hi") +
             plain_text() + application(b"NETSCAPE2.0", b"\x01\x00\x00")),
        frames=[image(32, 32, small, interlace=True),
                image(16, 16, small, local_table=1)])
    for mcs in range(2, 9):
        v[f"code-size-{mcs}"] = gif(16, 16, frames=[
            image(16, 16, small, local_table=3, min_code_size=mcs)
        ])
    v["gif87a"] = gif(8, 8, version=b"87a", frames=[image(8, 8, small)])
    v["background-oob"] = gif(8, 8, background=200,
                              frames=[image(8, 8, small)])

    # Targeted at the branch arms the fuzz campaign never reaches:
    #   DGifSlurp's switch default  -> a record type byte that is none of
    #                                  0x2c (image), 0x21 (extension), 0x3b (end)
    #   DGifSavedExtensionToGCB out-of-range
    #                               -> zero frames but a global colour map, so
    #                                  the harness asks for extension 0 of none
    #   unknown extension label     -> 0x21 followed by an unused label byte
    #   GifFreeSavedImages(NULL)    -> image descriptor without raster data
    v["junk-record"] = gif(8, 8, pre=b"\x99", frames=[image(8, 8, small)])
    v["no-frames"] = gif(8, 8, frames=[])
    v["unknown-extension"] = gif(8, 8, pre=b"\x21\x42\x03abc\x00",
                                 frames=[image(8, 8, small)])
    v["desc-no-data"] = gif(8, 8, pre=image(8, 8, small)[:10] + b"\x02\x00\x00\x00",
                            frames=[])
    # 256x256 of noise pushes the LZW table past LZ_MAX_CODE.
    v["lzw-table-full"] = gif(256, 256, global_table=7,
                              frames=[noise_image(256, 256)])
    return v


def damage_variants(base: dict[str, bytes]) -> dict[str, bytes]:
    """Truncations of a rich file: each cut lands in a different parser state."""
    rich = base["all-extensions"]
    out: dict[str, bytes] = {}
    for cut in (6, 13, 30, 60, 90, 120, len(rich) // 2, len(rich) - 40):
        if 0 < cut < len(rich):
            out[f"trunc-{cut}"] = rich[:cut]
    out["no-trailer"] = rich[:-1]
    out["after-trailer"] = rich + b"\x00\x01\x02"
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path,
                        help="directory to write the .gif seeds into")
    parser.add_argument("--no-damage", action="store_true",
                        help="skip the truncated / damaged variants")
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    variants = build_variants()
    if not args.no_damage:
        variants.update(damage_variants(variants))
    for name, data in variants.items():
        (args.out / f"{name}.gif").write_bytes(data)

    total = sum(len(d) for d in variants.values())
    print(f"wrote {len(variants)} seed(s) into {args.out} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
