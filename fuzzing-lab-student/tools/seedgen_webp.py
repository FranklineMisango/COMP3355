#!/usr/bin/env python3
"""Generate a WebP corpus for the libwebp lab target.

Why this exists
---------------
`enc_dec_fuzzer` is a FuzzTest target whose domains are (picture, config,
crop/scale, decoder options). Its own corpus is fed through FuzzTest's input
serialiser, so a libFuzzer-style "flip bytes in a .webp file" campaign is not
what exercises it best. What the target needs is *many valid WebP streams* that
differ in encoder decisions: lossless vs lossy, palette vs transform, alpha,
partition/segment layout, filter strength. Those decisions decide which decoder
branches a stream can reach at all.

So this generator builds images with plain Python (PPM needs no libraries) and
then runs the upstream `cwebp` tool across an encoder-parameter matrix. The
result is a corpus of small, genuinely valid .webp files that between them walk
the decoder's transform/filter/palette paths.

cwebp comes from the libwebp build in this repository:

    ./scripts/build-target.sh libwebp libfuzzer --native     # builds libwebp.a
    cmake --build build/libwebp/cmake --target cwebp -j8      # adds cwebp

Usage
-----
    python3 tools/seedgen_webp.py --out work/libwebp/gen
    python3 tools/seedgen_webp.py --out work/libwebp/gen --fast   # fewer encodes

The encodes run inside the toolchain container because that is where the
libraries cwebp was linked against live.
"""

from __future__ import annotations

import argparse
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
CWEBP = "/work/build/libwebp/cmake/cwebp"


# ---------------------------------------------------------------------------
# Images (PPM, no third-party dependency)
# ---------------------------------------------------------------------------
def ppm(width: int, height: int, pixel) -> bytes:
    header = f"P6\n{width} {height}\n255\n".encode()
    body = bytearray()
    for y in range(height):
        for x in range(width):
            body += bytes(pixel(x, y, width, height))
    return header + bytes(body)


def images() -> dict[str, bytes]:
    def flat(r, g, b):
        return lambda x, y, w, h: (r, g, b)

    def gradient(x, y, w, h):
        return (x * 255 // max(w - 1, 1), y * 255 // max(h - 1, 1),
                (x * y) % 256)

    def noise(x, y, w, h):
        n = (x * 1103515245 + y * 12345 + x * y * 2654435761) & 0xFFFFFFFF
        return ((n >> 8) & 0xFF, (n >> 16) & 0xFF, (n >> 24) & 0xFF)

    def two_colour(x, y, w, h):
        return (255, 0, 0) if (x + y) % 2 == 0 else (0, 0, 255)

    def checker(x, y, w, h):
        return (255, 255, 255) if ((x // 4) + (y // 4)) % 2 == 0 else (0, 0, 0)

    def ramp(x, y, w, h):
        v = (x * 7 + y * 3) % 256
        return (v, v, v)

    out = {
        "1x1-flat": ppm(1, 1, flat(10, 20, 30)),
        "3x2-flat": ppm(3, 2, flat(200, 100, 50)),
        "17x13-gradient": ppm(17, 13, gradient),
        "16x16-flat": ppm(16, 16, flat(128, 128, 128)),
        "16x16-two-colour": ppm(16, 16, two_colour),
        "16x16-noise": ppm(16, 16, noise),
        "64x64-gradient": ppm(64, 64, gradient),
        "64x64-checker": ppm(64, 64, checker),
        "64x64-ramp": ppm(64, 64, ramp),
        "96x64-gradient": ppm(96, 64, gradient),
        "256x128-gradient": ppm(256, 128, gradient),
        "33x31-noise": ppm(33, 31, noise),
    }
    return out


# ---------------------------------------------------------------------------
def pam(width: int, height: int, pixel) -> bytes:
    """PAM (P7) container with an alpha channel; cwebp reads it."""
    header = (f"P7\nWIDTH {width}\nHEIGHT {height}\nDEPTH 4\n"
              f"MAXVAL 255\nTUPLTYPE RGB_ALPHA\nENDHDR\n").encode()
    body = bytearray()
    for y in range(height):
        for x in range(width):
            body += bytes(pixel(x, y, width, height))
    return header + bytes(body)


def alpha_images() -> dict[str, bytes]:
    """Pictures with an alpha channel: alpha is its own decode path in libwebp."""

    def opaque(x, y, w, h):
        return (10 + x % 200, 20, 30, 255)

    def gradient_alpha(x, y, w, h):
        return (x % 256, y % 256, 128, (x * 255) // max(w - 1, 1))

    def binary_alpha(x, y, w, h):
        return (255, 255, 255, 255 if (x + y) % 2 == 0 else 0)

    def zero_alpha(x, y, w, h):
        return (100, 150, 200, 0)

    def noise_alpha(x, y, w, h):
        n = (x * 2654435761 + y * 40503) & 0xFFFFFFFF
        return ((n >> 8) & 0xFF, (n >> 16) & 0xFF, (n >> 24) & 0xFF, n & 0xFF)

    return {
        "8x8-opaque-pam": pam(8, 8, opaque),
        "8x8-alpha-gradient": pam(8, 8, gradient_alpha),
        "16x16-alpha-binary": pam(16, 16, binary_alpha),
        "16x16-alpha-zero": pam(16, 16, zero_alpha),
        "32x32-alpha-noise": pam(32, 32, noise_alpha),
        "64x48-alpha-gradient": pam(64, 48, gradient_alpha),
    }


# Encoder settings that only make sense with an alpha channel.
ALPHA_FLAGS = [
    "-lossless -q 100 -m 6 -exact",
    "-lossless -q 100 -m 6 -alpha_q 0",
    "-lossless -q 100 -m 6 -alpha_q 100 -alpha_filter none",
    "-lossless -q 100 -m 6 -alpha_filter fast -exact",
    "-lossless -q 100 -m 6 -alpha_filter best",
    "-q 75 -m 6 -alpha_q 50 -alpha_method 1",
    "-q 100 -m 0 -alpha_q 100 -exact",
]

# Settings that change the picture before encoding (hints, resizing, cropping).
EXTRA_FLAGS = [
    "-q 75 -m 6 -hint photo",
    "-q 75 -m 6 -hint graph -sharp_yuv",
    "-q 75 -m 6 -hint picture",
    "-q 75 -m 6 -preset photo",
    "-q 50 -m 6 -resize 32 32",
    "-q 50 -m 6 -crop 3 3 8 8",
    "-lossless -q 100 -m 6 -f 50",
    "-q 25 -m 6 -pass 10 -af",
]

# ---------------------------------------------------------------------------
LOSSY = [
    "-q 0 -m 0", "-q 10 -m 4", "-q 50 -m 4 -segments 1", "-q 75 -m 6",
    "-q 100 -m 6", "-q 50 -m 2 -sns 0 -f 0", "-q 50 -m 2 -sns 100 -f 100",
    "-q 40 -m 6 -sharp_yuv -af -segments 4", "-q 60 -m 4 -partition_limit 100",
    "-q 30 -m 6 -pass 6 -metadata all",
]
LOSSLESS = [
    "-lossless -q 0 -z 0", "-lossless -q 50 -m 4", "-lossless -q 100 -m 6 -z 9",
    "-lossless -q 100 -m 0", "-lossless -q 100 -m 2 -z 4",
    "-lossless -q 100 -m 6 -near_lossless 0",
    "-lossless -q 100 -m 6 -near_lossless 60",
    "-lossless -q 100 -m 6 -near_lossless 100 -metadata all",
]



def build_script(out_dir: str, ppm_dir: str, fast: bool) -> str:
    """Bash for inside the container: run cwebp over images x parameters."""
    lines = ["set -u", f"mkdir -p {out_dir}", "n=0"]

    def emit(images: dict[str, bytes], ext: str,
             groups: list[tuple[str, list[str]]]) -> None:
        for name in images:
            for kind, flags in groups:
                for i, flag in enumerate(flags):
                    if fast and i % 2 == 1:
                        continue
                    tag = "".join(c for c in flag.replace("-", "")
                                  if c.isalnum())[:24]
                    dst = f"{out_dir}/{name}--{kind}-{i:02d}-{tag}.webp"
                    lines.append(
                        f'{CWEBP} -quiet {flag} {ppm_dir}/{name}{ext} -o "{dst}" '
                        f'2>/dev/null && n=$((n+1)) || rm -f "{dst}"'
                    )

    emit(images(), ".ppm", [("lossy", LOSSY), ("ll", LOSSLESS),
                            ("x", EXTRA_FLAGS)])
    emit(alpha_images(), ".pam", [("a", ALPHA_FLAGS), ("x", EXTRA_FLAGS)])
    lines.append(f'echo "encoded $n webp file(s) into {out_dir}"')
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path,
                        help="directory to write the .webp seeds into")
    parser.add_argument("--fast", action="store_true",
                        help="skip every other encoder setting")
    parser.add_argument("--keep-ppm", action="store_true",
                        help="keep the intermediate .ppm images")
    args = parser.parse_args()

    out_dir = args.out.resolve()
    ppm_dir = HERE / "work" / "libwebp" / "ppm"
    ppm_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    for name, data in images().items():
        (ppm_dir / f"{name}.ppm").write_bytes(data)
    for name, data in alpha_images().items():
        (ppm_dir / f"{name}.pam").write_bytes(data)

    script = HERE / "work" / "libwebp" / "run-cwebp.sh"
    rel_out = "/work/" + str(out_dir.relative_to(HERE))
    rel_ppm = "/work/" + str(ppm_dir.relative_to(HERE))
    script.write_text(build_script(Path(rel_out), Path(rel_ppm), args.fast))

    subprocess.run([str(HERE / "scripts" / "in-container.sh"),
                    "bash", "/work/work/libwebp/run-cwebp.sh"], check=True)

    if not args.keep_ppm:
        for f in ppm_dir.glob("*.ppm"):
            f.unlink()

    written = list(out_dir.glob("*.webp"))
    total = sum(f.stat().st_size for f in written)
    print(f"wrote {len(written)} seed(s) into {out_dir} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
