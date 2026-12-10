#!/usr/bin/env python3
"""Generate deep ID3/APE/Xing/VBRI/MPEG-frame seeds for the mpg123 target.

Targets the exact uncovered files in `work/coverage-maps/mpg123.md`:
  - `id3.c` (gap 53 / class uncovered 184): ID3v2.2/2.3/2.4, compressed frames,
    unsync, ext headers, footers, RVA2, TXXX ReplayGain, APIC, TCON genres,
    ID3v1 TAG+, APEv2, Lyrics3v2
  - `stringbuf.c` (gap 20): UTF-8, UTF-16 LE/BE, UTF-16BE, long & null-split text
  - `parse.c` (gap 24 / class uncovered 105): Xing/Info/LAME, VBRI, free-format,
    RIFF/WAVE-wrapped MP3, mid-stream rate/mode shifts, resync, junk prefixes
  - `layer3.c` (gap 14 / class uncovered 170): mode_ext 0..3, window switching,
    block_type 1..3, mixed blocks, scalefac_scale/preflag/count1table_select

    python3 tools/seedgen_mpg123_deep.py --out work/mpg123/gen_deep
"""
from __future__ import annotations

import argparse
import struct
import sys
import zlib
from pathlib import Path

TOOLS_DIR = Path(__file__).resolve().parent
if str(TOOLS_DIR) not in sys.path:
    sys.path.insert(0, str(TOOLS_DIR))

import seedgen_mpg123 as m  # noqa: E402


def synchsafe(val: int) -> bytes:
    """Encode a 28-bit integer as 4 synchsafe bytes."""
    return bytes([
        (val >> 21) & 0x7F,
        (val >> 14) & 0x7F,
        (val >> 7) & 0x7F,
        val & 0x7F,
    ])


def id3v2_tag(frames: bytes, *, version: int = 3, flags: int = 0, pad: int = 0) -> bytes:
    body = frames + b"\x00" * pad
    return b"ID3" + bytes([version, 0, flags]) + synchsafe(len(body)) + body


def id3v2_footer(frames: bytes, version: int = 4, flags: int = 0x10) -> bytes:
    return b"3DI" + bytes([version, 0, flags]) + synchsafe(len(frames))


def v22_frame(fid: bytes, body: bytes) -> bytes:
    assert len(fid) == 3
    return fid + struct.pack(">I", len(body))[1:] + body


def v23_frame(fid: bytes, body: bytes, flags: int = 0) -> bytes:
    assert len(fid) == 4
    return fid + struct.pack(">IH", len(body), flags) + body


def v24_frame(fid: bytes, body: bytes, flags: int = 0) -> bytes:
    assert len(fid) == 4
    return fid + synchsafe(len(body)) + struct.pack(">H", flags) + body


def make_frame(fid: bytes, body: bytes, version: int = 3, flags: int = 0) -> bytes:
    if version == 2:
        return v22_frame(fid, body)
    if version == 4:
        return v24_frame(fid, body, flags)
    return v23_frame(fid, body, flags)


def enc_text(text: str, enc: int) -> bytes:
    if enc == 0:
        return b"\x00" + text.encode("latin-1", "replace")
    if enc == 1:
        return b"\x01\xff\xfe" + text.encode("utf-16-le")
    if enc == 2:
        return b"\x02" + text.encode("utf-16-be")
    return b"\x03" + text.encode("utf-8")


def header_ext(version: str, layer: str, bitrate_idx: int, rate_idx: int,
               mode: str = "stereo", mode_ext: int = 0, padding: int = 0,
               crc: bool = False, emphasis: int = 0) -> bytes:
    """32-bit MPEG header with explicit mode_ext, emphasis, padding, and CRC bit."""
    bits = 0
    bits |= 0x7FF << 21
    bits |= m.VERSION_BITS[version] << 19
    bits |= m.LAYER_BITS[layer] << 17
    bits |= (0 if crc else 1) << 16
    bits |= (bitrate_idx & 0xF) << 12
    bits |= (rate_idx & 0x3) << 10
    bits |= (padding & 0x1) << 9
    bits |= m.CHANNEL_MODES[mode] << 6
    bits |= (mode_ext & 0x3) << 4
    bits |= emphasis & 0x3
    return struct.pack(">I", bits)


def make_stream(version: str, layer: str, bitrate_idx: int, rate_idx: int, *,
                frames: int = 6, mode: str = "stereo", mode_ext: int = 0,
                padding: int = 0, crc: bool = False, emphasis: int = 0,
                payload: bytes | None = None) -> bytes:
    table = m.BITRATES[(version if version == "1" else "2", layer)]
    kbps = table[bitrate_idx] or 128
    rate = m.SAMPLERATES[version][rate_idx]
    head = header_ext(version, layer, bitrate_idx, rate_idx, mode=mode,
                      mode_ext=mode_ext, padding=padding, crc=crc, emphasis=emphasis)
    size = m.frame_length(version, layer, kbps, rate, padding=padding)
    if payload is None:
        payload = b"\x00" * max(size - len(head), 0)
    body = (head + payload)[:size].ljust(size, b"\x00")
    return body * frames


def xing_lame_frame(*, magic: bytes = b"Xing", version: str = "1",
                    mode: str = "stereo", n_frames: int = 12) -> bytes:
    """Synthesize a valid MPEG Layer III frame containing Xing/Info + LAME tags."""
    table = m.BITRATES[(version if version == "1" else "2", "III")]
    kbps = table[9]
    rate = m.SAMPLERATES[version][0]
    head = header_ext(version, "III", 9, 0, mode=mode)
    fsize = m.frame_length(version, "III", kbps, rate)
    side_len = (17 if mode == "mono" else 32) if version == "1" else (9 if mode == "mono" else 17)
    xing_off = 4 + side_len
    buf = bytearray(fsize)
    buf[0:4] = head
    flags = 0x0F
    toc = bytes(min(255, i * 2) for i in range(100))
    xing = magic + struct.pack(">III", flags, n_frames, fsize * n_frames) + toc + struct.pack(">I", 65)
    # 36-byte LAME extension block immediately after Xing VBR info
    lame = (
        b"LAME3.100"
        + bytes([0x34, 0x10])                 # revision/VBR method + lowpass
        + struct.pack(">f", 0.95)             # replaygain peak
        + struct.pack(">HH", 0x2000 | 30, 0x4000 | 20)  # radio/audiophile RG
        + bytes([0x12, 128])                  # encoding flags + ABR/min bitrate
        + bytes([0x12, 0x05, 0x76])           # delay (576) / padding (1400)
        + bytes([0x01, 0x00, 0x00])           # misc + mp3 gain + preset
        + struct.pack(">IHH", fsize * n_frames, 0x1234, 0x5678)
    )
    tag = xing + lame
    end = min(len(buf), xing_off + len(tag))
    buf[xing_off:end] = tag[: end - xing_off]
    return bytes(buf)


def vbri_frame() -> bytes:
    """Synthesize a Fraunhofer VBRI header at offset 36 of a stereo Layer III frame."""
    head = header_ext("1", "III", 9, 0, mode="stereo")
    fsize = m.frame_length("1", "III", 128, 44100)
    buf = bytearray(fsize)
    buf[0:4] = head
    vbri = b"VBRI" + struct.pack(">HHHIHHHH", 1, 1152, 50, fsize * 20, 20, 4, 1, 2) + struct.pack(">H4H", 5, 100, 200, 300, 400)
    buf[36 : 36 + len(vbri)] = vbri
    return bytes(buf)


def layer3_sideinfo_payload(block_type: int, mixed: int, scalefac_scale: int,
                            preflag: int, count1tab: int) -> bytes:
    """Construct non-zero Layer III main_data_begin=0 side info + pseudo main_data."""
    # Pack 17 bytes (mono) or 32 bytes (stereo) with window switching / tables
    # For mono MPEG-1 (17 bytes = 136 bits): bits 0..8 main_data_begin=0,
    # bits 9..13 private=0, 14..17 scfsi=0, then granule 0/1 params
    buf = bytearray(380)
    # Set granule bits cleanly to cover block_type / mixed / preflag / scalefac_scale
    val = ((1 << 20) if block_type else 0) | ((block_type & 3) << 18) | ((mixed & 1) << 17)
    val |= ((preflag & 1) << 4) | ((scalefac_scale & 1) << 3) | (count1tab & 1)
    struct.pack_into(">II", buf, 4, (val << 4) & 0xFFFFFFFF, 0x5A3C96E1)
    struct.pack_into(">II", buf, 16, (val << 2) & 0xFFFFFFFF, 0xA5C3691E)
    for i in range(32, len(buf)):
        buf[i] = (i * 41 + block_type * 17) & 0xFF
    return bytes(buf)


def apev2_full(items: dict[str, str], with_header: bool = True) -> bytes:
    """Build APEv2 tag with optional leading header + footer."""
    body = bytearray()
    for k, v in items.items():
        val = v.encode("utf-8")
        body.extend(struct.pack("<II", len(val), 0))
        body.extend(k.encode("ascii") + b"\x00" + val)
    size_with_footer = len(body) + 32
    footer = b"APETAGEX" + struct.pack("<IIII", 2000, size_with_footer, len(items), 1 << 31) + b"\x00" * 8
    if not with_header:
        return bytes(body) + footer
    hdr = b"APETAGEX" + struct.pack("<IIII", 2000, size_with_footer, len(items), (1 << 31) | (1 << 29)) + b"\x00" * 8
    return hdr + bytes(body) + footer


def lyrics3v2(text: str) -> bytes:
    """Build a valid Lyrics3v2 tag (immediately precedes ID3v1 TAG)."""
    lyr_body = text.encode("latin-1", "replace")
    field = b"LYR" + f"{len(lyr_body):05d}".encode() + lyr_body
    ind_field = b"IND00003100"
    tag = b"LYRICSBEGIN" + ind_field + field
    return tag + f"{len(tag):06d}".encode() + b"LYRICS200"


def enhanced_id3v1() -> bytes:
    """ID3v1 TAG+ enhanced 227-byte block followed by normal 128-byte ID3v1 TAG."""
    def pad(b: bytes, n: int) -> bytes:
        return b[:n].ljust(n, b"\x00")
    ext = (b"TAG+" + pad(b"Extended Title", 60) + pad(b"Extended Artist", 60)
           + pad(b"Extended Album", 60) + bytes([3]) + pad(b"Electronic", 30)
           + b"00:01" + b"\x00" + b"03:45" + b"\x00")
    assert len(ext) == 227
    return ext + m.id3v1(title=b"Base", track=12, genre=42)


def _unsync(data: bytes) -> bytes:
    out = bytearray()
    for b in data:
        out.append(b)
        if b == 0xFF:
            out.append(0x00)
    return bytes(out)


def id3_seeds(basis: bytes) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    long_str = "A" * 340 + " long suffix \xc3\xa9\xe2\x82\xac " + "Z" * 200

    # All text encodings across v2.3 & v2.4, plus null-separated multi-strings & long stringbuf growth
    for enc in (0, 1, 2, 3):
        ver = 3 if enc in (0, 1) else 4
        frames = (
            make_frame(b"TIT2", enc_text(f"title-enc{enc}", enc), version=ver)
            + make_frame(b"TPE1", enc_text(long_str if enc != 0 else long_str.encode("ascii", "ignore").decode(), enc), version=ver)
            + make_frame(b"TALB", enc_text("part1\x00part2\x00part3", enc), version=ver)
        )
        out[f"id3v2{ver}-enc{enc}-long.mp3"] = id3v2_tag(frames, version=ver, pad=64) + basis

    # UTF-16 BE BOM explicitly in v2.3
    out["id3v23-utf16be-bom.mp3"] = id3v2_tag(
        v23_frame(b"TIT2", b"\x01\xfe\xff" + "BE Title".encode("utf-16-be")), version=3
    ) + basis

    # TCON genre variants
    for idx, g in enumerate(["(17)", "(17)Rock", "(RX)", "(CR)", "((Escaped))", "17\x00Blues", "(255)Custom"]):
        out[f"id3-tcon-{idx}.mp3"] = id3v2_tag(v24_frame(b"TCON", enc_text(g, 3)), version=4) + basis

    # COMM + USLT + TXXX ReplayGain
    comm_frames = (
        v23_frame(b"COMM", b"\x00engshort\x00Long comment body")
        + v23_frame(b"COMM", b"\x01ger\xff\xfed\x00\x00\x00\xff\xfe" + "Deutsch comment".encode("utf-16-le"))
        + v23_frame(b"USLT", b"\x00eng\x00Some lyrics line 1\nline 2")
        + v23_frame(b"TXXX", b"\x00replaygain_track_gain\x00-4.25 dB")
        + v23_frame(b"TXXX", b"\x00replaygain_album_gain\x00-3.10 dB")
        + v23_frame(b"\x54\x58\x58\x58", b"\x00replaygain_track_peak\x000.912345")
        + v23_frame(b"TXXX", b"\x00replaygain_album_peak\x000.987654")
        + v23_frame(b"TDRC", b"\x002026-12-08")
        + v23_frame(b"PRIV", b"owner@test\x00\x01\x02\x03")
        + v23_frame(b"GEOB", b"\x00application/octet-stream\x00file.bin\x00desc\x00payload")
    )
    out["id3v23-comm-uslt-rg-priv-geob.mp3"] = id3v2_tag(comm_frames, version=3) + basis

    # RVA2 frames across channels and peak bit sizes (0, 8, 16, 24)
    rva2_body = bytearray(b"album\x00")
    for ch, pk_bits in ((1, 0), (0, 8), (2, 16), (4, 24), (8, 16)):
        pk_bytes = (pk_bits + 7) // 8
        rva2_body.extend(struct.pack(">BhB", ch, -512, pk_bits))
        rva2_body.extend(b"\x7f" * pk_bytes)
    out["id3v24-rva2.mp3"] = id3v2_tag(v24_frame(b"RVA2", bytes(rva2_body)), version=4) + basis

    # APIC (v2.3/2.4) & PIC (v2.2)
    apic_frames = (
        v23_frame(b"APIC", b"\x00image/png\x00\x03Cover\x00\x89PNG\r\n\x1a\n" + b"\x00" * 16)
        + v23_frame(b"APIC", b"\x01image/jpeg\x00\x06\xff\xfe" + "Pic\x00".encode("utf-16-le") + b"\xff\xd8\xff\xe0")
        + v23_frame(b"APIC", b"\x03-->\x00\x14http://example.com/cover.jpg")
    )
    out["id3v23-apic.mp3"] = id3v2_tag(apic_frames, version=3) + basis

    v22_frames = (
        v22_frame(b"TT2", b"\x00V22 Title")
        + v22_frame(b"TP1", b"\x00V22 Artist")
        + v22_frame(b"TAL", b"\x00V22 Album")
        + v22_frame(b"TYE", b"\x002026")
        + v22_frame(b"TCO", b"\x00(17)")
        + v22_frame(b"COM", b"\x00engDesc\x00Body")
        + v22_frame(b"TXX", b"\x00replaygain_track_gain\x00-1.5 dB")
        + v22_frame(b"ULT", b"\x00eng\x00Lyrics v22")
        + v22_frame(b"PIC", b"\x00PNG\x03Thumb\x00\x89PNG")
    )
    out["id3v22-rich.mp3"] = id3v2_tag(v22_frames, version=2) + basis

    # Compressed ID3 frames (v2.3 0x0080 + 4B uncomp len; v2.4 0x0009 data-len+zlib)
    plain_text = enc_text("Compressed ID3 frame text " * 8, 3)
    comp = zlib.compress(plain_text)
    out["id3v23-zlib-frame.mp3"] = id3v2_tag(
        v23_frame(b"TIT2", struct.pack(">I", len(plain_text)) + comp, flags=0x0080), version=3
    ) + basis
    out["id3v24-zlib-dli-frame.mp3"] = id3v2_tag(
        v24_frame(b"TIT2", synchsafe(len(plain_text)) + comp, flags=0x0009), version=4
    ) + basis

    # Global + per-frame unsync, v2.4 extheader, footer 3DI, multiple tags
    raw_with_ff = b"\x00\xff\xfeABC\xff\x00DEF"
    out["id3v23-unsync-ff.mp3"] = id3v2_tag(
        _unsync(v23_frame(b"PRIV", raw_with_ff)), version=3, flags=0x80
    ) + basis
    out["id3v24-perframe-unsync.mp3"] = id3v2_tag(
        v24_frame(b"PRIV", _unsync(raw_with_ff), flags=0x0002), version=4
    ) + basis
    ext24 = synchsafe(11) + b"\x01\x70" + synchsafe(0x1234567) + b"\x01\x00"  # flags: update+CRC+restr
    tf24 = v24_frame(b"TIT2", enc_text("ExtFooter", 3))
    out["id3v24-exthdr-footer.mp3"] = (
        id3v2_tag(ext24 + tf24, version=4, flags=0x40)
        + basis
        + id3v2_tag(tf24, version=4, flags=0x10)
        + id3v2_footer(tf24, version=4, flags=0x10)
    )
    out["id3-double-prepended.mp3"] = (
        id3v2_tag(v23_frame(b"TIT2", enc_text("First", 0)), version=3)
        + id3v2_tag(v24_frame(b"TPE1", enc_text("Second", 3)), version=4)
        + basis
    )

    # ID3v1 enhanced + Lyrics3v2 + APEv2 ReplayGain
    out["tail-enhanced-v1.mp3"] = basis + enhanced_id3v1()
    out["tail-lyrics3-v1.mp3"] = basis + lyrics3v2("[00:01]Verse one\n") + m.id3v1(track=3)
    out["tail-apev2-rg.mp3"] = basis + apev2_full({
        "Title": "APE Title",
        "replaygain_track_gain": "-5.12 dB",
        "replaygain_track_peak": "0.876543",
        "replaygain_album_gain": "-4.00 dB",
        "replaygain_album_peak": "0.950000",
    }, with_header=True)
    out["tail-apev2-rg-v1.mp3"] = basis + apev2_full({"replaygain_track_gain": "+2.5 dB"}, with_header=False) + m.id3v1()
    return out


def parse_and_layer3_seeds() -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    plain_l3 = make_stream("1", "III", 9, 0, frames=5)

    # Xing / Info / LAME / VBRI headers followed by real MPEG frames
    for mode in ("stereo", "mono", "joint"):
        out[f"vbr-xing-lame-mpeg1-{mode}.mp3"] = xing_lame_frame(magic=b"Xing", version="1", mode=mode) + plain_l3
        out[f"vbr-info-lame-mpeg1-{mode}.mp3"] = xing_lame_frame(magic=b"Info", version="1", mode=mode) + plain_l3
    out["vbr-xing-lame-mpeg2.mp3"] = xing_lame_frame(magic=b"Xing", version="2", mode="stereo") + make_stream("2", "III", 8, 0, frames=5)
    out["vbr-vbri.mp3"] = vbri_frame() + plain_l3

    # Free-format frames with equal spacing across layers I, II, III
    for layer, size in (("III", 160), ("III", 320), ("III", 512), ("II", 256), ("I", 192)):
        ff = header_ext("1", layer, 0, 0) + b"\x00" * (size - 4)
        out[f"freefmt-l{layer}-{size}.mp3"] = ff * 6

    # RIFF/WAVE wrapped MP3
    mp3_payload = make_stream("1", "III", 9, 0, frames=6)
    fmt_chunk = struct.pack("<HHIIHH", 0x0055, 2, 44100, 16000, 1, 0) + struct.pack("<H", 0)
    riff_body = (b"WAVEfmt " + struct.pack("<I", len(fmt_chunk)) + fmt_chunk
                 + b"data" + struct.pack("<I", len(mp3_payload)) + mp3_payload)
    out["riff-wrapped.mp3"] = b"RIFF" + struct.pack("<I", len(riff_body)) + riff_body

    # Junk + false sync bytes + mid-stream format switches + resync
    out["parse-false-syncs.mp3"] = (b"\xff\xe0\xff\xff\x12\x34" * 16) + plain_l3
    out["parse-rate-mode-switch.mp3"] = (
        make_stream("1", "III", 9, 0, frames=4, mode="stereo")
        + make_stream("1", "III", 11, 1, frames=4, mode="mono")
        + make_stream("2", "III", 8, 0, frames=4, mode="joint", mode_ext=2)
    )
    out["parse-crc-emph-pad.mp3"] = b"".join(
        make_stream("1", "III", 9, 0, frames=3, crc=True, padding=pad, emphasis=emph)
        for pad in (0, 1) for emph in (0, 1, 2, 3)
    )

    # Layer III joint-stereo mode_ext 0..3 & window switching / non-zero main_data
    for me in range(4):
        p = layer3_sideinfo_payload(block_type=me % 4, mixed=me & 1, scalefac_scale=1,
                                    preflag=me >> 1, count1tab=me & 1)
        out[f"l3-joint-me{me}-btype{me%4}.mp3"] = make_stream(
            "1", "III", 11, 0, frames=6, mode="joint", mode_ext=me, payload=p
        )
    for bt in (0, 1, 2, 3):
        p = layer3_sideinfo_payload(block_type=bt, mixed=1 if bt == 2 else 0,
                                    scalefac_scale=1, preflag=1, count1tab=bt & 1)
        out[f"l3-mpeg2-lsf-bt{bt}.mp3"] = make_stream("2", "III", 10, 0, frames=6, mode="joint", mode_ext=2, payload=p)

    return out


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, type=Path)
    args = ap.parse_args()

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    basis = make_stream("1", "III", 9, 0, frames=5)
    generated = {}
    generated.update(id3_seeds(basis))
    generated.update(parse_and_layer3_seeds())
    total = 0
    for name, data in generated.items():
        (out_dir / name).write_bytes(data)
        total += len(data)
    print(f"wrote {len(generated)} seed(s) into {out_dir} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
