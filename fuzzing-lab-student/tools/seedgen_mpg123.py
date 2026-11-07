#!/usr/bin/env python3
"""Generate MPEG audio seeds for the mpg123 lab target.

Why this exists
---------------
`read_fuzzer` opens the input as a *file*, so mpg123 runs its whole front end on
it: the ID3v2 parser, the MPEG frame header scanner with its resync/junk-skipping
loop, and the layer I, II and III decoders.  A corpus produced by one encoder at
one setting only ever exercises one column of that table - lame writes layer III
with a Xing header and nothing else, so layer I, layer II, free-format streams,
CRC-protected frames and the tag parsers stay at zero unless seeds say otherwise.

The generator therefore works at the frame level: it writes headers itself (with
correctly sized frames, so the scanner accepts them and the decoder proceeds into
the payload), and wraps them in the tag variants the reader has code for.

    python3 tools/seedgen_mpg123.py --out work/mpg123/gen

Layer III sources at many bitrates/rates come from the real encoder through sox;
everything else is synthesised here because no encoder on the image produces it.
"""

from __future__ import annotations

import argparse
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent

# version bits: MPEG2.5 = 00, MPEG2 = 10, MPEG1 = 11
VERSION_BITS = {"2.5": 0b00, "2": 0b10, "1": 0b11}
# layer bits: III = 01, II = 10, I = 11
LAYER_BITS = {"III": 0b01, "II": 0b10, "I": 0b11}

BITRATES = {
    # (version group, layer) -> kbps table, index 1..14 (0 = free format)
    ("1", "I"): [0, 32, 64, 96, 128, 160, 192, 224, 256, 288, 320, 352, 384, 416, 448],
    ("1", "II"): [0, 32, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 384],
    ("1", "III"): [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320],
    ("2", "I"): [0, 32, 48, 56, 64, 80, 96, 112, 128, 144, 160, 176, 192, 224, 256],
    ("2", "II"): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
    ("2", "III"): [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160],
}
SAMPLERATES = {
    "1": [44100, 48000, 32000],
    "2": [22050, 24000, 16000],
    "2.5": [11025, 12000, 8000],
}
CHANNEL_MODES = {"stereo": 0b00, "joint": 0b01, "dual": 0b10, "mono": 0b11}


def frame_header(version: str, layer: str, bitrate_idx: int, rate_idx: int,
                 mode: str = "stereo", padding: int = 0, crc: bool = False,
                 emphasis: int = 0) -> bytes:
    """32-bit MPEG audio frame header."""
    bits = 0
    bits |= 0x7FF << 21                              # sync word
    bits |= VERSION_BITS[version] << 19
    bits |= LAYER_BITS[layer] << 17
    bits |= (0 if crc else 1) << 16                  # protection bit
    bits |= (bitrate_idx & 0xF) << 12
    bits |= (rate_idx & 0x3) << 10
    bits |= (padding & 0x1) << 9
    bits |= CHANNEL_MODES[mode] << 6
    bits |= emphasis & 0x3
    return struct.pack(">I", bits)


def frame_length(version: str, layer: str, bitrate_kbps: int, sample_rate: int,
                 padding: int = 0) -> int:
    """Bytes per frame, as the scanner computes it."""
    if layer == "I":
        return (12 * bitrate_kbps * 1000 // sample_rate + padding) * 4
    if layer == "III" and version != "1":
        return 72 * bitrate_kbps * 1000 // sample_rate + padding
    return 144 * bitrate_kbps * 1000 // sample_rate + padding


def stream(version: str, layer: str, bitrate_idx: int, rate_idx: int,
           frames: int = 6, mode: str = "stereo", crc: bool = False,
           payload: bytes | None = None) -> bytes:
    """A run of consecutive frames with a repeating payload."""
    table = BITRATES[(version if version == "1" else "2", layer)]
    kbps = table[bitrate_idx] or 128
    rate = SAMPLERATES[version][rate_idx]
    head = frame_header(version, layer, bitrate_idx, rate_idx, mode, crc=crc)
    size = frame_length(version, layer, kbps, rate)
    if payload is None:
        # Silence: side info and scalefactors all zero.
        payload = b"\x00" * max(size - len(head), 0)
    body = (head + payload)[:size].ljust(size, b"\x00")
    return body * frames


def id3v2(frames: bytes, version: int = 3, flags: int = 0,
          pad: int = 0) -> bytes:
    """ID3v2 tag header (synchsafe size) around already-built frames."""
    size = len(frames) + pad
    ss = bytes([(size >> 21) & 0x7F, (size >> 14) & 0x7F,
                (size >> 7) & 0x7F, size & 0x7F])
    return b"ID3" + bytes([version, 0, flags]) + ss + frames + b"\x00" * pad


def text_frame(fid: bytes, text: bytes, version: int = 3,
               encoding: int = 0) -> bytes:
    """ID3v2 text frame with a v2.3-style (plain size) header."""
    body = bytes([encoding]) + text
    if version == 2:
        return fid[:3] + struct.pack(">I", len(body))[1:] + body
    return fid + struct.pack(">I", len(body)) + b"\x00\x00" + body


def id3v1(title: bytes = b"title", artist: bytes = b"artist",
          album: bytes = b"album", year: bytes = b"2024",
          comment: bytes = b"comment", track: int = 0,
          genre: int = 255) -> bytes:
    def pad(value: bytes, size: int) -> bytes:
        return value[:size].ljust(size, b"\x00")

    return (b"TAG" + pad(title, 30) + pad(artist, 30) + pad(album, 30)
            + pad(year, 4) + pad(comment, 28)
            + (bytes([0, track]) if track else pad(comment, 2)[:2])
            + bytes([genre]))


def apev2(items: dict[str, str]) -> bytes:
    """APEv2 tag (footer-form) - mpg123 skips over these when scanning."""
    body = b""
    for key, value in items.items():
        entry = value.encode() + b"\x00"
        body += struct.pack("<II", len(entry), 0) + key.encode() + b"\x00" + entry
    footer = (b"APETAGEX" + struct.pack("<IIII", 2000, 32 + len(body), len(items), 0)
              + b"\x00" * 8)
    return body + footer


def layer3_variants() -> dict[str, bytes]:
    """Seeds that need a real encoder, plus header-level oddities on top."""
    seeds: dict[str, bytes] = {}
    combos = [
        (9, 0), (9, 1), (14, 0), (5, 0), (1, 0),           # 128/44.1k, 320/44.1k ...
        (9, 2), (4, 2), (11, 0), (13, 1), (3, 0),
    ]
    for bitrate_idx, rate_idx in combos:
        for mode in ("stereo", "mono"):
            name = f"l3-mpeg1-b{bitrate_idx}-r{rate_idx}-{mode}"
            seeds[name] = stream("1", "III", bitrate_idx, rate_idx,
                                 frames=5, mode=mode)
    for bitrate_idx, rate_idx in [(8, 0), (4, 1), (2, 2)]:
        seeds[f"l3-mpeg2-b{bitrate_idx}-r{rate_idx}"] = stream(
            "2", "III", bitrate_idx, rate_idx, frames=5)
        seeds[f"l3-mpeg25-b{bitrate_idx}-r{rate_idx}"] = stream(
            "2.5", "III", bitrate_idx, rate_idx, frames=5)
    # CRC-protected frames take the other branch through the frame header code.
    seeds["l3-crc"] = stream("1", "III", 9, 0, frames=4, crc=True)
    # Free format: bitrate index 0 means "read the next frame to size this one".
    free = frame_header("1", "III", 0, 0) + b"\x00" * 413
    seeds["l3-free-format"] = free * 4
    return seeds


def layer12_variants() -> dict[str, bytes]:
    """Layer I and layer II, which no encoder on the image emits."""
    seeds: dict[str, bytes] = {}
    for bitrate_idx in (1, 4, 7, 9, 11, 14):
        for rate_idx in (0, 1, 2):
            seeds[f"l1-b{bitrate_idx}-r{rate_idx}"] = stream(
                "1", "I", bitrate_idx, rate_idx, frames=4)
            seeds[f"l2-b{bitrate_idx}-r{rate_idx}"] = stream(
                "1", "II", bitrate_idx, rate_idx, frames=4)
    seeds["l1-crc"] = stream("1", "I", 9, 0, frames=3, crc=True)
    seeds["l2-crc"] = stream("1", "II", 9, 0, frames=3, crc=True)
    seeds["l1-mono"] = stream("1", "I", 9, 0, frames=4, mode="mono")
    seeds["l2-mono"] = stream("1", "II", 9, 0, frames=4, mode="mono")
    seeds["l2-mpeg2"] = stream("2", "II", 8, 0, frames=4)
    seeds["l2-mpeg25"] = stream("2.5", "II", 8, 0, frames=4)
    return seeds


def tag_variants(basis: bytes) -> dict[str, bytes]:
    """The tag parser paths: ID3v2.2/2.3/2.4, unsync, ID3v1, APE, junk."""
    tlen = text_frame(b"TIT2", b"seed title")
    return {
        "tag-id3v23": id3v2(tlen, version=3) + basis,
        "tag-id3v24": id3v2(tlen, version=4) + basis,
        "tag-id3v22": id3v2(text_frame(b"TT2", b"old tag", version=2), version=2) + basis,
        "tag-unsync": id3v2(tlen, version=3, flags=0x80) + basis,
        "tag-extheader": id3v2(struct.pack(">IHI", 6, 0, 0) + tlen, version=3,
                               flags=0x40) + basis,
        "tag-padding": id3v2(tlen, version=3, pad=512) + basis,
        "tag-utf16": id3v2(text_frame(b"TIT2", b"\xff\xfet\x00i\x00t\x00", encoding=1)
                           + text_frame(b"TPE1", b"\xfe\xff\x00a\x00b", encoding=1),
                           version=3) + basis,
        "tag-utf8": id3v2(text_frame(b"TIT2", b"utf8 t\xc3\xadtle", encoding=3),
                          version=4) + basis,
        "tag-multi": id3v2(text_frame(b"TALB", b"album") + text_frame(b"TYER", b"2024")
                           + text_frame(b"COMM", b"\x00eng\x00comment"),
                           version=3) + basis,
        "tag-id3v1": basis + id3v1(),
        "tag-id3v1-track": basis + id3v1(track=7),
        "tag-ape": basis + apev2({"Title": "ape", "Artist": "someone"}),
        "tag-tag-both": (id3v2(tlen, version=3) + basis
                         + apev2({"Title": "x"}) + id3v1()),
        "tag-junk-prefix": b"\x00" * 96 + b"junkjunk" + basis,
        "tag-junk-between": (basis[:len(basis) // 2] + b"\xff" * 32
                             + basis[len(basis) // 2:]),
        "tag-truncated": id3v2(tlen, version=3)[:10] + basis,
    }


def edge_variants(basis: bytes) -> dict[str, bytes]:
    """Sizes and shapes that push the scanner onto its error arms."""
    frame = basis[:max(len(basis) // 5, 1)]
    return {
        "edge-empty": b"",
        "edge-one-byte": b"\xff",
        "edge-sync-only": b"\xff\xfb",
        "edge-single-frame": frame,
        "edge-truncated-frame": frame[:-7] if len(frame) > 7 else frame,
        "edge-half-frame": frame[:len(frame) // 2],
        "edge-header-only": frame[:4],
        "edge-zero-fill": b"\x00" * 1024,
        "edge-ff-fill": b"\xff" * 1024,
        "edge-syncs": b"\xff\xfb" * 512,
        "edge-concat": basis + basis,
        "edge-id3-concat": basis + id3v2(text_frame(b"TIT2", b"mid"), version=3) + basis,
        "edge-big-frame": frame_header("1", "III", 14, 0) + b"\x00" * 4000,
        "edge-many-frames": basis * 20,
        "edge-resync-junk": b"\x00\x11\x22" * 40 + basis,
    }


def build_script(out_dir: str, src_dir: str) -> str:
    """sox/lame conversions inside the container (real layer III streams)."""
    lines = ["set -u", f"mkdir -p {out_dir}", "n=0", "fail=0"]
    source = f"{src_dir}/tone.wav"
    combos = [
        ("lame-32k", "-C 32"), ("lame-64k", "-C 64"), ("lame-128k", "-C 128"),
        ("lame-192k", "-C 192"), ("lame-320k", "-C 320"), ("lame-vbr", "-C -4.5"),
    ]
    rates = [8000, 11025, 16000, 22050, 32000, 44100, 48000]
    for label, quality in combos:
        for rate in rates:
            dst = f"{out_dir}/enc--{label}--{rate}.mp3"
            lines.append(
                f"sox -q -r {rate} -c 1 {source} -t mp3 {quality} {dst} "
                f">/dev/null 2>&1 && n=$((n+1)) || {{ rm -f {dst}; fail=$((fail+1)); }}"
            )
    for rate in rates:
        dst = f"{out_dir}/enc--stereo--{rate}.mp3"
        lines.append(
            f"sox -q -r {rate} -c 2 {source} -t mp3 -C 128 {dst} "
            f">/dev/null 2>&1 && n=$((n+1)) || {{ rm -f {dst}; fail=$((fail+1)); }}"
        )
    lines.append(f'echo "encoded $n file(s) into {out_dir} ($fail unsupported)"')
    return "\n".join(lines) + "\n"


def tone_wav(rate: int = 44100, seconds: float = 0.25) -> bytes:
    """Small mono PCM source for the encoder-driven seeds."""
    import math

    frames = int(rate * seconds)
    pcm = b"".join(
        struct.pack("<h", int(12000 * math.sin(2 * math.pi * 440 * i / rate)))
        for i in range(frames)
    )
    fmt = struct.pack("<HHIIHH", 1, 1, rate, rate * 2, 2, 16)
    return (b"RIFF" + struct.pack("<I", 36 + len(pcm)) + b"WAVEfmt "
            + struct.pack("<I", len(fmt)) + fmt + b"data"
            + struct.pack("<I", len(pcm)) + pcm)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path,
                        help="directory to write the MPEG seeds into")
    parser.add_argument("--no-encoders", action="store_true",
                        help="skip the encoder-driven seeds (synthesised only)")
    args = parser.parse_args()

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    basis = stream("1", "III", 9, 0, frames=5)
    seeds: dict[str, bytes] = {}
    seeds.update(layer3_variants())
    seeds.update(layer12_variants())
    seeds.update(tag_variants(basis))
    seeds.update(edge_variants(basis))

    for name, data in seeds.items():
        (out_dir / f"{name}.mp3").write_bytes(data)

    if not args.no_encoders:
        src_dir = HERE / "work" / "mpg123" / "src"
        src_dir.mkdir(parents=True, exist_ok=True)
        (src_dir / "tone.wav").write_bytes(tone_wav())
        script = HERE / "work" / "mpg123" / "run-encoders.sh"
        rel_out = "/work/" + str(out_dir.relative_to(HERE))
        rel_src = "/work/" + str(src_dir.relative_to(HERE))
        script.write_text(build_script(rel_out, rel_src))
        subprocess.run([str(HERE / "scripts" / "in-container.sh"),
                        "bash", "/work/work/mpg123/run-encoders.sh"],
                       check=True)

    written = [f for f in out_dir.iterdir() if f.is_file()]
    total = sum(f.stat().st_size for f in written)
    print(f"wrote {len(written)} seed(s) into {out_dir} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
