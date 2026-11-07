#!/usr/bin/env python3
"""Generate pattern seeds for the libvpx encoder lab target.

Why this exists
---------------
`vpx_enc_fuzzer_vp9` does not read an IVF or a WebM file: the first 32 bytes are
a header (byte 0 selects one of six fixed frame sizes, the encode deadline and
whether keyframes are forced) and the rest is raw I420.  Everything else - the
bit depth, the profile, the quantiser, the bitrate - is pinned by the harness, so
the branches that remain are the encoder's *content-driven* decisions: which
partition to pick, which transform size to use, intra vs inter, whether the frame
is a keyframe, how the motion search behaves.

Those decisions only come out of the picture, and libFuzzer will not invent a
checkerboard or a scene cut from a flat grey frame.  So the corpus is built from
synthetic patterns - flat, ramps, stripes, checkerboards at several periods,
blocky noise, strong edges, motion between frames, scene cuts - at every size the
header can ask for, and every deadline/keyframe setting.

    python3 tools/seedgen_vpx.py --out work/libvpx/gen
"""

from __future__ import annotations

import argparse
from pathlib import Path

HEADER_SIZE = 32

# data[0] & 0x1F selects the frame size, exactly as the fuzzer's switch does.
SIZES = {
    0: (64, 1),
    1: (1, 48),
    2: (1, 1),
    3: (4, 4),
    4: (16, 16),
    5: (64, 48),   # the `default` arm of the switch
}
# data[0] flag bits: 0x80 forced keyframes, 0x40 realtime, 0x20 best quality.
CONFIGS = {
    "good": 0x00,
    "best": 0x20,
    "realtime": 0x40,
    "keyframe": 0x80,
    "best-keyframe": 0xA0,
    "realtime-keyframe": 0xC0,
}


def pattern(name: str, x: int, y: int, width: int, height: int,
            frame: int) -> int:
    """Luma value for one pixel, given the pattern name and frame index."""
    if name == "flat":
        return 128
    if name == "black":
        return 0
    if name == "white":
        return 255
    if name == "ramp-x":
        return (x * 255) // max(width - 1, 1)
    if name == "ramp-y":
        return (y * 255) // max(height - 1, 1)
    if name.startswith("checker-"):
        period = int(name.split("-")[1])
        return 255 if ((x // period) + (y // period)) % 2 else 0
    if name.startswith("stripes-v-"):
        period = int(name.split("-")[2])
        return 255 if (x // period) % 2 else 0
    if name.startswith("stripes-h-"):
        period = int(name.split("-")[2])
        return 255 if (y // period) % 2 else 0
    if name == "noise":
        return (x * 71 + y * 131 + frame * 37) & 0xFF
    if name == "blocks":
        # 8x8 blocks of constant value: every block edge is a partition candidate.
        return (x // 8 * 47 + y // 8 * 91 + frame * 13) & 0xFF
    if name == "edge":
        return 255 if x >= width // 2 else 0
    if name == "corner":
        return 255 if (x < 4 and y < 4) else 0
    if name == "diagonal":
        return 255 if ((x + y) % 16) < 8 else 0
    if name == "moving":
        # A shifting edge: motion search has to do real work between frames.
        return 255 if ((x + frame * 3) % 32) < 16 else 0
    if name == "single-pixel":
        return 255 if (x == frame % max(width, 1) and y == 0) else 0
    if name == "scene-cut":
        return 128 if frame == 0 else (x * 37 + y * 17) & 0xFF
    if name == "inverse-frames":
        return 255 if (frame % 2 == 0) == (x < width // 2) else 0
    if name == "gradient-frames":
        return (x * 255 // max(width - 1, 1) + frame * 32) & 0xFF
    raise KeyError(name)


PATTERNS = [
    "flat", "black", "white", "ramp-x", "ramp-y",
    "checker-1", "checker-2", "checker-4", "checker-8", "checker-16",
    "stripes-v-2", "stripes-h-2", "noise", "blocks", "edge", "corner",
    "diagonal", "moving", "single-pixel", "scene-cut", "inverse-frames",
    "gradient-frames",
]


def i420(name: str, width: int, height: int, frames: int) -> bytes:
    """`frames` frames of I420: luma from the pattern, neutral chroma."""
    out = bytearray()
    cw = (width + 1) // 2
    ch = (height + 1) // 2
    chroma = bytes([128]) * (cw * ch)
    for frame in range(frames):
        for y in range(height):
            out += bytes(pattern(name, x, y, width, height, frame)
                         for x in range(width))
        out += chroma   # U
        out += chroma   # V
    return bytes(out)


def header(size_sel: int, flags: int) -> bytes:
    """32-byte fuzz header: byte 0 is config, the rest is reserved."""
    return bytes([flags | size_sel]) + bytes(HEADER_SIZE - 1)


def seeds() -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for size_sel, (width, height) in SIZES.items():
        # Frames that fit in ~30 KB, so a whole seed stays cheap to load.
        per_frame = max(width * height * 3 // 2, 1)
        frames = max(2, min(8, 30000 // per_frame))
        for name in PATTERNS:
            for label, flags in CONFIGS.items():
                if label != "good" and size_sel != 5:
                    continue        # only the 64x48 set gets every config
                key = f"{name}--{width}x{height}--{label}"
                out[key] = header(size_sel, flags) + i420(
                    name, width, height, frames)
    # Header-only and near-empty inputs: the fuzzer bails out on size <= 32.
    out["empty"] = b""
    out["header-only"] = header(5, 0)
    out["short-input"] = header(5, 0)[:16]
    out["one-frame"] = header(5, 0) + i420("noise", 64, 48, 1)
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path,
                        help="directory to write the raw YUV seeds into")
    args = parser.parse_args()

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    written = 0
    total = 0
    for name, data in seeds().items():
        (out_dir / name).write_bytes(data)
        written += 1
        total += len(data)
    print(f"wrote {written} seed(s) into {out_dir} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
