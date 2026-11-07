#!/usr/bin/env python3
"""Generate image-reader seeds for the libjpeg-turbo lab target.

Why this exists
---------------
`cjpeg_fuzzer` runs cjpeg four times over the same bytes: twice with `-targa`
forced, twice with format auto-detection.  So every seed is read by the Targa
reader *and* by whichever of BMP/GIF/PNM its magic selects, and the branches that
matter are the ones in `rdtarga.c`, `rdbmp.c`, `rdgif.c` and `rdppm.c` - the
encoder side is pinned by the harness (fixed quality lists, fixed sampling).
A corpus of one BMP shape therefore leaves whole readers dark: no RLE4/RLE8, no
palette depths other than 8, no interlaced GIF, no 15/16-bit Targa, no 16-bit
PNM.  Those are what this generator writes.

    python3 tools/seedgen_jpeg.py --out work/libjpeg-turbo/gen

Every writer emits a *small but structurally complete* image: the point is to
reach the parse paths and their error arms, not to be photographically useful.
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path


def _rows(width: int, height: int, row_fn) -> bytes:
    """Assemble `height` rows produced by row_fn(y)."""
    return b"".join(row_fn(y) for y in range(height))


def bmp(width: int, height: int, bpp: int, *, palette: bytes = b"",
        compression: int = 0, topdown: bool = False, os2: bool = False,
        masks: bytes = b"", extra_header: int = 0, pixels: bytes | None = None,
        palette_entries: int = 0) -> bytes:
    """A BMP file: 1/2/4/8/16/24/32 bpp, BI_RGB or BI_RLE4/8/BITFIELDS."""
    stride = ((width * bpp + 31) // 32) * 4
    if pixels is None:
        pixels = _rows(width, height,
                       lambda y: bytes((x * 7 + y * 13) & 0xFF
                                       for x in range(stride)))
    if os2:
        info = struct.pack("<IHHHH", 12, width, height, 1, bpp)
        file_header = 14
    else:
        if compression in (3, 6):
            bpp_masks = masks or (b"\x00\xf8\x00\x00\xe0\x07\x00\x00\x1f\x00"
                                  b"\x00\x00" if bpp == 16 else
                                  b"\x00\x00\xff\x00\x00\xff\x00\x00\xff\x00"
                                  b"\x00\x00")
        else:
            bpp_masks = b""
        info = struct.pack("<IiiHHIIiiII", 40 + extra_header, width,
                           -height if topdown else height, 1, bpp, compression,
                           len(pixels), 2835, 2835, palette_entries, 0)
        info += bpp_masks
        if extra_header:
            info += b"\x00" * extra_header
        file_header = 14
    if palette_entries == 0 and palette:
        palette_entries = len(palette) // 4 if not os2 else len(palette) // 3
    offset = file_header + len(info) + len(palette)
    body = info + palette + pixels
    header = (b"BM" + struct.pack("<IHHI", offset + len(body), 0, 0, offset))
    return header + body


def bmp_palette(bits: int, seed: int = 0) -> bytes:
    """BGRA palette for a paletted BMP."""
    count = 1 << bits
    return b"".join(struct.pack("<BBBB", (i * 17 + seed) & 0xFF,
                                (i * 31 + seed) & 0xFF,
                                (i * 47 + seed) & 0xFF, 0)
                    for i in range(count))


class BitWriter:
    """LSB-first bit accumulator, as GIF's LZW stream wants."""

    def __init__(self) -> None:
        self.bits = 0
        self.count = 0
        self.out = bytearray()

    def write(self, value: int, width: int) -> None:
        self.bits |= value << self.count
        self.count += width
        while self.count >= 8:
            self.out.append(self.bits & 0xFF)
            self.bits >>= 8
            self.count -= 8

    def flush(self) -> bytes:
        if self.count:
            self.out.append(self.bits & 0xFF)
        return bytes(self.out)


def gif_lzw(indices: bytes, min_code_size: int) -> bytes:
    """LZW-compress palette indices, then sub-block them the way GIF does."""
    clear = 1 << min_code_size
    end = clear + 1
    code_size = min_code_size + 1
    table: dict[tuple[int, int], int] = {}
    next_code = end + 1
    writer = BitWriter()
    writer.write(clear, code_size)
    prefix = indices[0]
    for value in indices[1:]:
        key = (prefix, value)
        if key in table:
            prefix = table[key]
            continue
        writer.write(prefix, code_size)
        if next_code < 4096:
            table[key] = next_code
            next_code += 1
            if next_code > (1 << code_size) and code_size < 12:
                code_size += 1
        else:
            writer.write(clear, code_size)
            table.clear()
            next_code = end + 1
            code_size = min_code_size + 1
        prefix = value
    writer.write(prefix, code_size)
    writer.write(end, code_size)
    payload = writer.flush()
    blocks = bytearray()
    for start in range(0, len(payload), 255):
        chunk = payload[start:start + 255]
        blocks.append(len(chunk))
        blocks += chunk
    blocks.append(0)
    return bytes(blocks)


def gif(width: int, height: int, *, version: bytes = b"89a", bits: int = 8,
        interlace: bool = False, local_table: bool = False,
        transparency: int | None = None, extensions: bytes = b"",
        frames: int = 1, truncate: int = 0) -> bytes:
    """A GIF: global/local colour tables, interlace, extensions, frames."""
    table_size = 1 << bits
    table = bytes(((i * 29) & 0xFF) for i in range(table_size * 3))
    header = b"GIF" + version
    lsd = struct.pack("<HHBBB", width, height,
                      0x80 | (bits - 1), 0, 0) + table
    body = bytearray()
    for frame in range(frames):
        if transparency is not None or frames > 1:
            body += (b"\x21\xf9\x04"
                     + bytes([(1 if transparency is not None else 0) << 0, 0, 0,
                              transparency or 0]) + b"\x00")
        body += extensions
        flags = (0x40 if interlace else 0)
        table_bytes = b""
        if local_table:
            flags |= 0x80 | (bits - 1)
            table_bytes = table
        body += b"\x2c" + struct.pack("<HHHHB", 0, 0, width, height,
                                      flags) + table_bytes
        rows = []
        order = ([0] if not interlace else
                 list(range(0, height, 8)) + list(range(4, height, 8))
                 + list(range(2, height, 4)) + list(range(1, height, 2)))
        for y in order:
            rows.append(bytes(((x + y + frame) % table_size) for x in range(width)))
        indices = b"".join(rows)
        body += bytes([bits]) + gif_lzw(indices, bits)
    data = header + lsd + bytes(body)
    if truncate:
        data = data[:-truncate]
    return data


def tga(width: int, height: int, *, image_type: int = 2, bpp: int = 24,
        cmap_type: int = 0, cmap_bits: int = 24, cmap_len: int = 256,
        topdown: bool = False, rle: bool = False, id_len: int = 0,
        interleave: int = 0, alpha_bits: int = 0,
        pixels: bytes | None = None) -> bytes:
    """A Targa file: types 1/2/3 (+9/10/11), 8..32 bpp, RLE packets."""
    descriptor = ((0x20 if topdown else 0) | ((interleave & 0x3) << 6)
                  | (alpha_bits & 0xF))
    header = struct.pack("<BBBHHBHHHHBB", id_len, cmap_type if cmap_len else 0,
                         image_type, 0, cmap_len, cmap_bits, 0, 0,
                         width, height, bpp, descriptor)
    header += b"ID" * (id_len // 2) + b"\x00" * (id_len % 2)
    colour_map = b""
    if cmap_len:
        entry_bytes = (cmap_bits + 7) // 8
        colour_map = bytes(((i * 7 + c) & 0xFF) for i in range(cmap_len)
                           for c in range(entry_bytes))
    if pixels is None:
        if image_type == 3:
            pixels = bytes(((x * 3 + y * 5) & 0xFF)
                           for y in range(height) for x in range(width))
        else:
            stride = (bpp + 7) // 8
            pixels = bytes(((x * 5 + y * 11 + c * 40) & 0xFF)
                           for y in range(height) for x in range(width)
                           for c in range(stride))
    if rle:
        # Raw packets only: a run packet would need repeated pixels.
        out = bytearray()
        for start in range(0, len(pixels), 128):
            chunk = pixels[start:start + 128]
            out.append(len(chunk) - 1)
            out += chunk
        pixels = bytes(out)
    return header + colour_map + pixels


def pnm(width: int, height: int, *, kind: str = "P5", maxval: int = 255,
        comment: bool = False) -> bytes:
    """A PNM file in any of P1..P6, including the 16-bit sample path."""
    channels = {"P1": 1, "P2": 1, "P3": 3, "P4": 1, "P5": 1, "P6": 3}[kind]
    ascii_mode = kind in ("P1", "P2", "P3")
    body = bytearray()
    header = f"{kind}\n".encode()
    if comment:
        header += b"# generated by seedgen_jpeg\n"
    header += f"{width} {height}\n".encode()
    if kind not in ("P1", "P4"):
        header += f"{maxval}\n".encode()
    for y in range(height):
        row = [(x * 7 + y * 13) % (maxval + 1)
               for x in range(width) for _ in range(channels)]
        if ascii_mode:
            body += (" ".join(str(v) for v in row) + "\n").encode()
        elif kind == "P4":
            for x in range(0, width, 8):
                byte = 0
                for bit in range(8):
                    byte = (byte << 1) | ((x + bit + y) % 2)
                body.append(byte)
        elif maxval > 255:
            for value in row:
                body += struct.pack(">H", value)
        else:
            body += bytes(value & 0xFF for value in row)
    return header + bytes(body)


def seeds() -> dict[str, bytes]:
    """The reader matrix: every container, depth and packing variant."""
    out: dict[str, bytes] = {}

    # --- BMP: palette depths, RLE, bitfields, header flavours ---
    for bits in (1, 4, 8):
        for width in (1, 3, 17, 33):
            out[f"bmp-{bits}bpp-w{width}"] = bmp(
                width, 5, bits, palette=bmp_palette(bits))
    out["bmp-8bpp-2entries"] = bmp(8, 4, 8, palette=bmp_palette(8)[:8],
                                   palette_entries=2)
    out["bmp-rle8"] = bmp(13, 5, 8, palette=bmp_palette(8), compression=1)
    out["bmp-rle4"] = bmp(13, 5, 4, palette=bmp_palette(4), compression=2)
    out["bmp-16bpp-555"] = bmp(9, 4, 16)
    out["bmp-16bpp-bitfields"] = bmp(9, 4, 16, compression=3)
    out["bmp-24bpp"] = bmp(11, 3, 24)
    out["bmp-32bpp"] = bmp(7, 7, 32, compression=3)
    out["bmp-topdown"] = bmp(10, 6, 24, topdown=True)
    out["bmp-os2-8bpp"] = bmp(9, 5, 8, palette=bytes(3 * 256), os2=True)
    out["bmp-v4header"] = bmp(9, 5, 24, extra_header=68)
    out["bmp-v5header"] = bmp(9, 5, 32, extra_header=84)
    out["bmp-truncated"] = bmp(16, 8, 24)[:-40]
    out["bmp-tiny"] = bmp(1, 1, 1, palette=bmp_palette(1))

    # --- GIF: table placement, interlace, extensions, frames, truncation ---
    for bits in (1, 2, 4, 8):
        out[f"gif-{bits}bit"] = gif(9, 7, bits=bits)
    out["gif-interlaced"] = gif(15, 21, interlace=True)
    out["gif-local-table"] = gif(11, 9, local_table=True)
    out["gif-local-interlaced"] = gif(11, 9, local_table=True, interlace=True)
    out["gif-transparency"] = gif(9, 9, transparency=3)
    out["gif-87a"] = gif(13, 5, version=b"87a")
    out["gif-comment"] = gif(9, 9, extensions=b"\x21\xfe\x05hello\x00")
    out["gif-plaintext"] = gif(
        9, 9, extensions=b"\x21\x01\x0c" + bytes(12) + b"\x05hello\x00")
    out["gif-application"] = gif(
        9, 9, extensions=b"\x21\xff\x0bNETSCAPE2.0\x03\x01\x00\x00\x00")
    out["gif-two-frames"] = gif(9, 9, frames=2)
    out["gif-truncated"] = gif(16, 16, truncate=9)
    out["gif-tiny"] = gif(1, 1, bits=2)

    # --- TGA: the reader `-targa` forces on every run ---
    for bits in (15, 16, 24, 32):
        out[f"tga-truecolor-{bits}bpp"] = tga(7, 5, image_type=2, bpp=bits)
    out["tga-gray-8bpp"] = tga(7, 5, image_type=3, bpp=8)
    out["tga-colormapped-24"] = tga(7, 5, image_type=1, bpp=8, cmap_type=1)
    out["tga-colormapped-16"] = tga(7, 5, image_type=1, bpp=8, cmap_type=1,
                                    cmap_bits=16)
    out["tga-colormapped-32"] = tga(7, 5, image_type=1, bpp=8, cmap_type=1,
                                    cmap_bits=32)
    out["tga-rle-truecolor"] = tga(11, 9, image_type=10, bpp=24, rle=True)
    out["tga-rle-colormap"] = tga(11, 9, image_type=9, bpp=8, cmap_type=1,
                                  rle=True)
    out["tga-rle-gray"] = tga(11, 9, image_type=11, bpp=8, rle=True)
    out["tga-topdown"] = tga(9, 6, bpp=32, topdown=True, alpha_bits=8)
    out["tga-id-field"] = tga(9, 6, bpp=24, id_len=32)
    out["tga-bad-type"] = tga(5, 5, image_type=4)
    out["tga-tiny"] = tga(1, 1, bpp=24)

    # --- PNM: every member, plus the 16-bit sample path ---
    for kind in ("P1", "P2", "P3", "P4", "P5", "P6"):
        out[f"pnm-{kind}"] = pnm(9, 5, kind=kind)
    out["pnm-P5-16bit"] = pnm(9, 5, kind="P5", maxval=65535)
    out["pnm-P6-16bit"] = pnm(9, 5, kind="P6", maxval=65535)
    out["pnm-P5-comment"] = pnm(9, 5, kind="P5", comment=True)
    out["pnm-P2-maxval1"] = pnm(9, 5, kind="P2", maxval=1)

    # --- junk and boundary shapes ---
    out["junk-empty"] = b""
    out["junk-one-byte"] = b"B"
    out["junk-random"] = bytes((i * 37) & 0xFF for i in range(256))
    out["junk-bmp-header-only"] = bmp(8, 8, 24)[:54]
    out["junk-gif-header-only"] = gif(8, 8)[:13]
    out["junk-tga-header-only"] = tga(8, 8)[:18]
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path,
                        help="directory to write the image seeds into")
    args = parser.parse_args()

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    written = 0
    total = 0
    for name, data in seeds().items():
        path = out_dir / name
        path.write_bytes(data)
        written += 1
        total += len(data)
    print(f"wrote {written} seed(s) into {out_dir} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
