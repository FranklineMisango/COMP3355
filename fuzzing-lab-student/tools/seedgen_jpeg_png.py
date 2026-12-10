#!/usr/bin/env python3
"""Generate PNG, ICC, zlib, and extended BMP coverage seeds for libjpeg-turbo.

Targets the exact uncovered files in `work/coverage-maps/libjpeg-turbo.md`:
  - `rdpng.c` (gap 88 lines)
  - `jcicc.c` (gap 33 lines: single + multi-APP2 ICC profile embedding)
  - `spng/spng.c` (gap 364 lines + 1,642 class-uncovered ancillary/filter lines)
  - `spng/zlib/{inffast.c,inflate.c,inftrees.c,adler32.c}` (stored/fixed/dyn blocks)
  - `rdbmp.c` (gap 31 lines: real BI_RLE8/BI_RLE4 escape streams, OS/2, V4/V5)

    python3 tools/seedgen_jpeg_png.py --out work/libjpeg-turbo/gen_png
"""
from __future__ import annotations

import argparse
import struct
import zlib
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"
ADAM7 = [
    (0, 0, 8, 8),
    (4, 0, 8, 8),
    (0, 4, 4, 8),
    (2, 0, 4, 4),
    (0, 2, 2, 4),
    (1, 0, 2, 2),
    (0, 1, 1, 2),
]
CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}


def png_chunk(ctype: bytes, data: bytes) -> bytes:
    """Wrap a PNG chunk with big-endian length and CRC-32."""
    crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)


def _paeth(a: int, b: int, c: int) -> int:
    p = a + b - c
    pa = abs(p - a)
    pb = abs(p - b)
    pc = abs(p - c)
    if pa <= pb and pa <= pc:
        return a
    if pb <= pc:
        return b
    return c


def _filter_rows(rows: list[bytes], bpp: int, filters: tuple[int, ...]) -> bytes:
    """Apply PNG scanline filters (0..4) across raw packed scanlines."""
    out = bytearray()
    prev = bytes(len(rows[0])) if rows else b""
    for idx, row in enumerate(rows):
        ftype = filters[idx % len(filters)]
        out.append(ftype)
        if ftype == 0:
            out.extend(row)
        elif ftype == 1:
            out.extend((row[i] - (row[i - bpp] if i >= bpp else 0)) & 0xFF
                       for i in range(len(row)))
        elif ftype == 2:
            out.extend((row[i] - prev[i]) & 0xFF for i in range(len(row)))
        elif ftype == 3:
            out.extend((row[i] - (((row[i - bpp] if i >= bpp else 0) + prev[i]) >> 1)) & 0xFF
                       for i in range(len(row)))
        elif ftype == 4:
            out.extend((row[i] - _paeth(row[i - bpp] if i >= bpp else 0,
                                        prev[i],
                                        prev[i - bpp] if i >= bpp else 0)) & 0xFF
                       for i in range(len(row)))
        else:
            out.extend(row)
        prev = row
    return bytes(out)


def _pack_row(x_coords: list[int], y: int, bit_depth: int, color_type: int,
              pixel_fn) -> bytes:
    """Pack one scanline of samples into big-endian bytes."""
    ch = CHANNELS[color_type]
    if bit_depth == 16:
        buf = bytearray()
        for x in x_coords:
            for c in pixel_fn(x, y, ch):
                buf.extend(struct.pack(">H", c & 0xFFFF))
        return bytes(buf)
    if bit_depth == 8:
        buf = bytearray()
        for x in x_coords:
            for c in pixel_fn(x, y, ch):
                buf.append(c & 0xFF)
        return bytes(buf)
    # Packed sub-byte grayscale or indexed samples (bit_depth in 1, 2, 4).
    mask = (1 << bit_depth) - 1
    out = bytearray()
    cur = 0
    bits = 0
    for x in x_coords:
        val = pixel_fn(x, y, ch)[0] & mask
        cur = (cur << bit_depth) | val
        bits += bit_depth
        if bits == 8:
            out.append(cur)
            cur = 0
            bits = 0
    if bits:
        out.append(cur << (8 - bits))
    return bytes(out)


def _default_pixel(x: int, y: int, ch: int, bit_depth: int, color_type: int) -> tuple[int, ...]:
    if bit_depth == 16:
        base = [(x * 4099 + y * 8191 + c * 16381) & 0xFFFF for c in range(ch)]
        return tuple(base)
    if color_type == 3:
        return ((x * 7 + y * 13) & ((1 << bit_depth) - 1),)
    if bit_depth < 8:
        return ((x * 3 + y * 5) & ((1 << bit_depth) - 1),)
    return tuple((x * 19 + y * 37 + c * 53) & 0xFF for c in range(ch))


def make_png(w: int, h: int, bit_depth: int, color_type: int, *,
             interlace: int = 0, filters: tuple[int, ...] = (0,),
             plte: bytes | None = None, extra_chunks: list[tuple[bytes, bytes]] = (),
             zlib_level: int = 6, split_idat: int = 0, empty_idat: bool = False,
             pixel_fn=None) -> bytes:
    """Build a complete, valid PNG stream with optional ancillary chunks and Adam7 interlace."""
    fn = pixel_fn or (lambda x, y, ch: _default_pixel(x, y, ch, bit_depth, color_type))
    ch = CHANNELS[color_type]
    bpp = max(1, (ch * bit_depth + 7) // 8)

    if interlace == 0:
        rows = [_pack_row(list(range(w)), y, bit_depth, color_type, fn) for y in range(h)]
        raw = _filter_rows(rows, bpp, filters)
    else:
        raw_parts = bytearray()
        for x0, y0, xs, ys in ADAM7:
            xs_coords = list(range(x0, w, xs))
            ys_coords = list(range(y0, h, ys))
            if not xs_coords or not ys_coords:
                continue
            pass_rows = [_pack_row(xs_coords, y, bit_depth, color_type, fn) for y in ys_coords]
            raw_parts.extend(_filter_rows(pass_rows, bpp, filters))
        raw = bytes(raw_parts)

    ihdr = struct.pack(">IIBBBBB", w, h, bit_depth, color_type, 0, 0, interlace)
    chunks = [png_chunk(b"IHDR", ihdr)]

    if color_type == 3 and plte is None:
        n_entries = 1 << bit_depth
        plte = b"".join(bytes([(i * 17) & 0xFF, (i * 53) & 0xFF, (i * 97) & 0xFF])
                        for i in range(n_entries))
    if plte is not None:
        chunks.append(png_chunk(b"PLTE", plte))

    for ctype, cdata in extra_chunks:
        chunks.append(png_chunk(ctype, cdata))

    compressed = zlib.compress(raw, level=zlib_level)
    if empty_idat:
        chunks.append(png_chunk(b"IDAT", b""))
    if split_idat > 0:
        for i in range(0, len(compressed), split_idat):
            chunks.append(png_chunk(b"IDAT", compressed[i:i + split_idat]))
    else:
        chunks.append(png_chunk(b"IDAT", compressed))

    chunks.append(png_chunk(b"IEND", b""))
    return PNG_SIG + b"".join(chunks)


def icc_profile(size: int) -> bytes:
    """Create a synthetically structured ICC profile blob of `size` bytes."""
    hdr = bytearray(max(128, size))
    struct.pack_into(">I", hdr, 0, len(hdr))
    hdr[4:8] = b"lcms"
    hdr[8:12] = b"\x04\x20\x00\x00"  # v4.2
    hdr[12:16] = b"mntr"
    hdr[16:20] = b"RGB "
    hdr[20:24] = b"XYZ "
    hdr[36:40] = b"acsp"
    hdr[40:44] = b"APPL"
    for i in range(128, len(hdr)):
        hdr[i] = (i * 13 + 7) & 0xFF
    return bytes(hdr[:size])


def iccp_chunk(name: bytes, profile: bytes, level: int = 9) -> tuple[bytes, bytes]:
    return (b"iCCP", name + b"\x00\x00" + zlib.compress(profile, level=level))


def _bmp_wrap(info: bytes, palette: bytes, pixels: bytes, bpp: int) -> bytes:
    offset = 14 + len(info) + len(palette)
    body = info + palette + pixels
    return b"BM" + struct.pack("<IHHI", offset + len(body), 0, 0, offset)


def _bmp_palette(n: int) -> bytes:
    return b"".join(struct.pack("<BBBB", (i * 19) & 0xFF, (i * 41) & 0xFF,
                                (i * 73) & 0xFF, 0) for i in range(n))


def rle8_payload(w: int, h: int) -> bytes:
    """Valid BI_RLE8 stream using encoded runs, absolute runs, delta, EOL, EOB."""
    out = bytearray()
    for y in range(h):
        if y == 1:
            # Delta escape: move right 1, down 1 (stays inside image)
            out.extend(b"\x00\x02\x01\x01")
            continue
        if y % 2 == 0:
            # Encoded run of w pixels of colour (y + 3)
            out.extend(bytes([w, (y + 3) & 0xFF]))
        else:
            # Absolute run of w pixels (padded to 2-byte boundary if w is odd)
            assert w >= 3
            out.extend(bytes([0, w]))
            out.extend(bytes((x * 11 + y) & 0xFF for x in range(w)))
            if w & 1:
                out.append(0)
        if y < h - 1:
            out.extend(b"\x00\x00")  # EOL
    out.extend(b"\x00\x01")  # EOB
    return bytes(out)


def rle4_payload(w: int, h: int) -> bytes:
    """Valid BI_RLE4 stream using encoded runs, absolute runs, delta, EOL, EOB."""
    out = bytearray()
    for y in range(h):
        if y == 1:
            out.extend(b"\x00\x02\x02\x00")  # delta right 2, down 0
            out.extend(bytes([w - 2, 0x3A]))
        elif y % 2 == 0:
            out.extend(bytes([w, ((y & 0xF) << 4) | ((y + 5) & 0xF)]))
        else:
            n_bytes = (w + 1) // 2
            out.extend(bytes([0, w]))
            out.extend(bytes((x * 29 + y) & 0xFF for x in range(n_bytes)))
            if n_bytes & 1:
                out.append(0)
        if y < h - 1:
            out.extend(b"\x00\x00")
    out.extend(b"\x00\x01")
    return bytes(out)


def _bmp_file(w: int, h: int, bpp: int, *, compression: int = 0, palette: bytes = b"",
              pixels: bytes = b"", extra_hdr: int = 0, masks: bytes = b"",
              topdown: bool = False, os2: bool = False, clr_used: int = 0) -> bytes:
    if os2:
        info = struct.pack("<IHHHH", 12, w, h, 1, bpp)
    else:
        hdr_size = 40 + extra_hdr
        info = struct.pack("<IiiHHIIiiII", hdr_size, w, -h if topdown else h, 1,
                           bpp, compression, len(pixels), 2835, 2835, clr_used, 0)
        info += masks
        if extra_hdr:
            # Pad V4/V5 fields cleanly after any inline bitmasks
            pad = max(0, hdr_size - len(info))
            info += b"\x00" * pad
    offset = 14 + len(info) + len(palette)
    return (b"BM" + struct.pack("<IHHI", offset + len(pixels), 0, 0, offset)
            + info + palette + pixels)


def seeds() -> dict[str, bytes]:
    out: dict[str, bytes] = {}

    # 1. Complete PNG color_type x bit_depth x interlace matrix
    specs = [
        (0, (1, 2, 4, 8, 16)),
        (2, (8, 16)),
        (3, (1, 2, 4, 8)),
        (4, (8, 16)),
        (6, (8, 16)),
    ]
    for ctype, depths in specs:
        for depth in depths:
            for interlace in (0, 1):
                w, h = (17, 13) if interlace else (19, 9)
                out[f"png-ct{ctype}-d{depth}-i{interlace}.png"] = make_png(
                    w, h, depth, ctype, interlace=interlace, filters=(0, 1, 2, 3, 4)
                )

    # 2. Each filter isolated + edge widths (1x1, 1x17, 17x1, 33x19)
    for f in range(5):
        out[f"png-filter{f}-rgb.png"] = make_png(16, 16, 8, 2, filters=(f,))
        out[f"png-filter{f}-rgba16.png"] = make_png(12, 12, 16, 6, filters=(f,))
    for w, h in ((1, 1), (1, 17), (17, 1), (33, 19)):
        out[f"png-dim-{w}x{h}.png"] = make_png(w, h, 8, 2, filters=(1, 4))

    # 3. ICC profile chunks (jcicc.c single APP2 and multi-APP2 >65519B)
    out["png-iccp-small-rgb.png"] = make_png(
        16, 12, 8, 2, extra_chunks=[iccp_chunk(b"sRGB_test", icc_profile(512))]
    )
    out["png-iccp-large-multi-app2.png"] = make_png(
        12, 12, 8, 2, extra_chunks=[iccp_chunk(b"LargeICC", icc_profile(72000))]
    )
    out["png-iccp-140k-three-app2.png"] = make_png(
        8, 8, 8, 2, extra_chunks=[iccp_chunk(b"HugeICC", icc_profile(140000))]
    )
    out["png-iccp-gray.png"] = make_png(
        16, 12, 8, 0, extra_chunks=[iccp_chunk(b"GrayICC", icc_profile(512))]
    )

    # 4. tRNS & bKGD on types 0, 2, 3
    out["png-gray-trns-bkgd.png"] = make_png(
        12, 10, 8, 0, extra_chunks=[(b"tRNS", struct.pack(">H", 0x0040)),
                                    (b"bKGD", struct.pack(">H", 0x0080))]
    )
    out["png-rgb-trns-bkgd.png"] = make_png(
        12, 10, 8, 2, extra_chunks=[(b"tRNS", struct.pack(">HHH", 19, 37, 53)),
                                    (b"bKGD", struct.pack(">HHH", 0, 0, 0))]
    )
    out["png-idx-trns-partial.png"] = make_png(
        12, 10, 4, 3, extra_chunks=[(b"tRNS", b"\x00\x40\x80\xff"),
                                    (b"bKGD", b"\x02")]
    )
    # Indexed image converted to grayscale via rdpng when all palette entries have R==G==B
    gray_plte = b"".join(bytes([i * 17, i * 17, i * 17]) for i in range(16))
    out["png-idx-allgray.png"] = make_png(
        12, 10, 4, 3, plte=gray_plte, extra_chunks=[(b"tRNS", b"\x00\xff")]
    )

    # 5. Colorimetry, physical, time, text, sPLT, hIST, eXIf, offsets, modern HDR chunks
    chrm_data = struct.pack(">8I", 31270, 32900, 64000, 33000, 30000, 60000, 15000, 6000)
    phys_m = struct.pack(">IIB", 2835, 2835, 1)
    phys_u = struct.pack(">IIB", 100, 200, 0)
    time_chunk = struct.pack(">HBBBBB", 2026, 12, 8, 15, 30, 45)
    splt8 = b"medcut\x00\x08" + b"".join(struct.pack(">BBBBH", i * 40, i * 20, i * 10, 255, 100 - i) for i in range(4))
    splt16 = b"hi16\x00\x10" + b"".join(struct.pack(">HHHHH", i * 8000, i * 4000, i * 2000, 65535, 50) for i in range(3))
    hist_data = struct.pack(">4H", 10, 20, 30, 40)
    exif_tiff = b"II*\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00"
    itxt_comp = b"Description\x00\x01\x00en\x00Desc\x00" + zlib.compress(b"compressed utf8 text \xc3\xa9")
    itxt_raw = b"Author\x00\x00\x00en\x00Author\x00plain utf8"
    ztxt_data = b"Software\x00\x00" + zlib.compress(b"seedgen_jpeg_png")
    offs_data = struct.pack(">iiB", -12, 34, 1)
    pcal_data = b"calib\x00" + struct.pack(">iiBB", 0, 1000, 1, 2) + b"units\x001.0\x000.5\x00"
    scal_data = b"\x011.5\x002.5\x00"
    cicp_data = bytes([9, 16, 0, 1])
    mdcv_data = struct.pack(">6H2HII", 34000, 16000, 13250, 34500, 7500, 3000, 15635, 16450, 10000000, 50)
    clli_data = struct.pack(">II", 1000, 400)

    for intent in range(4):
        out[f"png-srgb-intent{intent}.png"] = make_png(
            10, 10, 8, 2, extra_chunks=[(b"sRGB", bytes([intent])), (b"gAMA", struct.pack(">I", 45455)),
                                        (b"cHRM", chrm_data)]
        )
    out["png-ancillary-rich.png"] = make_png(
        16, 16, 8, 6, extra_chunks=[
            (b"gAMA", struct.pack(">I", 45455)),
            (b"cHRM", chrm_data),
            (b"sBIT", bytes([8, 8, 8, 8])),
            (b"pHYs", phys_m),
            (b"tIME", time_chunk),
            (b"tEXt", b"Comment\x00hello world"),
            (b"zTXt", ztxt_data),
            (b"iTXt", itxt_raw),
            (b"iTXt", itxt_comp),
            (b"sPLT", splt8),
            (b"sPLT", splt16),
            (b"eXIf", exif_tiff),
            (b"oFFs", offs_data),
            (b"pCAL", pcal_data),
            (b"sCAL", scal_data),
            (b"cICP", cicp_data),
            (b"mDCv", mdcv_data),
            (b"cLLI", clli_data),
        ],
    )
    out["png-indexed-hist-sbit-phys0.png"] = make_png(
        12, 12, 2, 3,
        plte=b"".join(bytes([i * 60, i * 40, i * 20]) for i in range(4)),
        extra_chunks=[(b"hIST", hist_data), (b"sBIT", bytes([8, 8, 8])), (b"pHYs", phys_u)],
    )
    out["png-16bit-sbit.png"] = make_png(
        12, 10, 16, 4, extra_chunks=[(b"sBIT", bytes([12, 12]))]
    )

    # 6. zlib coverage: levels 0, 1, 9, multi-IDAT, empty IDAT, large 128x128 for NMAX=5552
    for lvl in (0, 1, 9):
        out[f"png-zlib-lvl{lvl}.png"] = make_png(24, 24, 8, 2, zlib_level=lvl)
    out["png-split-idat-4b.png"] = make_png(12, 12, 8, 2, split_idat=4, empty_idat=True)
    out["png-large-128x128-zlib.png"] = make_png(
        128, 128, 8, 2, filters=(0, 1, 2, 3, 4), zlib_level=6,
        pixel_fn=lambda x, y, ch: ((x * 3 + y * 5) & 0xFF, (x ^ y) & 0xFF, (x + y * 2) & 0xFF)
    )

    # 7. PNG structural error / rejection arms in spng.c
    valid = make_png(8, 8, 8, 2)
    out["png-err-truncated-mid.png"] = valid[:len(valid) // 2]
    out["png-err-bad-crc.png"] = valid[:-8] + b"\xde\xad\xbe\xef" + valid[-4:]
    out["png-err-unknown-ancillary.png"] = make_png(8, 8, 8, 2, extra_chunks=[(b"fOOb", b"12345")])
    out["png-err-unknown-critical.png"] = make_png(8, 8, 8, 2, extra_chunks=[(b"FOOB", b"12345")])
    out["png-err-no-plte-ct3.png"] = (
        PNG_SIG + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 4, 8, 3, 0, 0, 0))
        + png_chunk(b"IDAT", zlib.compress(b"\x00\x00\x01\x02\x03" * 4))
        + png_chunk(b"IEND", b"")
    )
    out["png-err-bad-filter.png"] = (
        PNG_SIG + png_chunk(b"IHDR", struct.pack(">IIBBBBB", 4, 2, 8, 0, 0, 0, 0))
        + png_chunk(b"IDAT", zlib.compress(b"\x07\x01\x02\x03\x04\x00\x01\x02\x03\x04"))
        + png_chunk(b"IEND", b"")
    )
    out["png-err-bad-depth-ct.png"] = PNG_SIG + png_chunk(
        b"IHDR", struct.pack(">IIBBBBB", 4, 4, 2, 2, 0, 0, 0)
    ) + png_chunk(b"IEND", b"")
    out["png-err-zero-dim.png"] = PNG_SIG + png_chunk(
        b"IHDR", struct.pack(">IIBBBBB", 0, 4, 8, 2, 0, 0, 0)
    ) + png_chunk(b"IEND", b"")

    # 8. Extended BMP coverage for rdbmp.c (real RLE8/RLE4 escapes, OS/2, V4/V5 bitfields)
    rle8 = rle8_payload(12, 8)
    out["bmp-rle8-escapes.bmp"] = _bmp_file(12, 8, 8, compression=1,
                                            palette=_bmp_palette(256), pixels=rle8)
    rle4 = rle4_payload(12, 8)
    out["bmp-rle4-escapes.bmp"] = _bmp_file(12, 8, 4, compression=2,
                                            palette=_bmp_palette(16), pixels=rle4)
    # 16-bit and 32-bit V4/V5 BITFIELDS with custom RGB masks + alpha mask
    masks16 = struct.pack("<III", 0xF800, 0x07E0, 0x001F)
    px16 = bytes(((x * 9 + y * 5) & 0xFF) for y in range(6) for x in range(((8 * 2 + 3) // 4) * 4))
    out["bmp-v4-16bit-565.bmp"] = _bmp_file(8, 6, 16, compression=3, masks=masks16,
                                            extra_hdr=68, pixels=px16)
    masks32 = struct.pack("<IIII", 0x00FF0000, 0x0000FF00, 0x000000FF, 0xFF000000)
    px32 = bytes(((x * 13 + y * 7) & 0xFF) for y in range(6) for x in range(8 * 4))
    out["bmp-v5-32bit-bitfields.bmp"] = _bmp_file(8, 6, 32, compression=3, masks=masks32,
                                                  extra_hdr=84, pixels=px32)
    out["bmp-16bit-topdown.bmp"] = _bmp_file(8, 6, 16, compression=0, topdown=True, pixels=px16)
    out["bmp-32bit-topdown.bmp"] = _bmp_file(8, 6, 32, compression=0, topdown=True, pixels=px32)
    for bpp in (1, 4, 24):
        stride = ((8 * bpp + 31) // 32) * 4
        pal = bytes((i * 11) & 0xFF for i in range(3 * (1 << bpp))) if bpp <= 8 else b""
        px = bytes(((x * 7 + y * 17) & 0xFF) for y in range(6) for x in range(stride))
        out[f"bmp-os2-{bpp}bpp.bmp"] = _bmp_file(8, 6, bpp, os2=True, palette=pal, pixels=px)
    gray_bmp_pal = b"".join(struct.pack("<BBBB", i, i, i, 0) for i in range(256))
    px8 = bytes((x * 17 + y * 23) & 0xFF for y in range(6) for x in range(8))
    out["bmp-8bpp-graypal-topdown.bmp"] = _bmp_file(8, 6, 8, palette=gray_bmp_pal,
                                                    pixels=px8, topdown=True, clr_used=256)

    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    generated = seeds()
    total = 0
    for name, data in generated.items():
        (out_dir / name).write_bytes(data)
        total += len(data)
    print(f"wrote {len(generated)} seed(s) into {out_dir} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
