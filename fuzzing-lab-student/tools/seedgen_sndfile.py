#!/usr/bin/env python3
"""Generate format-diverse audio seeds for the libsndfile lab target.

Why this exists
---------------
`sndfile_fuzzer` sniffs the container format from the first bytes and only then
enters the matching reader, so a corpus of WAV files can *never* reach the FLAC,
Ogg/Vorbis, Opus or MPEG readers - the branches that make up most of the target.
Mutating a WAV header does not produce a FLAC file either; libFuzzer would have
to invent the encoder's framing from scratch.

So the corpus is built with real encoders instead: one small PCM source is
written per shape, then every available encoder converts it into its own
container, and sox re-encodes it into the rest of the formats libsndfile reads.
The toolchain image ships flac, oggenc, opusenc and sox for exactly this.

    ./scripts/in-container.sh 'which flac oggenc opusenc sox'   # prerequisites
    python3 tools/seedgen_sndfile.py --out work/libsndfile/gen

The conversions run inside the container, next to the encoders.
"""

from __future__ import annotations

import argparse
import struct
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent


def wav(pcm: bytes, rate: int, channels: int, bits: int = 16) -> bytes:
    """Minimal RIFF/WAVE container around raw PCM."""
    block = channels * bits // 8
    fmt = struct.pack("<HHIIHH", 1, channels, rate, rate * block, block, bits)
    body = b"".join([
        b"WAVE",
        b"fmt ", struct.pack("<I", len(fmt)), fmt,
        b"data", struct.pack("<I", len(pcm)), pcm,
    ])
    return b"RIFF" + struct.pack("<I", len(body)) + body


def sources() -> dict[str, bytes]:
    """Small PCM sources with distinct statistics."""
    out: dict[str, bytes] = {}

    def tone(n: int, step: int, amp: int = 8000, channels: int = 1,
             rate: int = 8000) -> bytes:
        frames = bytearray()
        for i in range(n):
            v = int(amp * ((i * step) % 200 - 100) / 100)
            for _ in range(channels):
                frames += struct.pack("<h", v)
        return wav(bytes(frames), rate, channels)

    out["tone-8k-mono"] = tone(400, 7)
    out["tone-8k-stereo"] = tone(200, 11, channels=2)
    out["tone-44k16"] = tone(2000, 3, rate=44100)
    out["silence"] = wav(b"\x00\x00" * 500, 8000, 1)
    out["fullscale"] = wav(b"\xff\x7f" * 500 + b"\x00\x80" * 500, 8000, 1)
    out["noise"] = wav(
        b"".join(struct.pack("<h", ((i * 2654435761) % 65536) - 32768)
                 for i in range(800)), 8000, 1)
    out["tiny"] = wav(b"\x01\x00", 8000, 1)
    return out


# (label, extension, command template using {src} and {dst})
CONVERSIONS: list[tuple[str, str, str]] = [
    ("wav-16", "wav", "sox -q {src} -b 16 {dst}"),
    ("wav-8", "wav", "sox -q {src} -b 8 {dst}"),
    ("wav-24", "wav", "sox -q {src} -b 24 {dst}"),
    ("wav-32f", "wav", "sox -q {src} -e floating-point -b 32 {dst}"),
    ("wav-ulaw", "wav", "sox -q {src} -e mu-law {dst}"),
    ("wav-alaw", "wav", "sox -q {src} -e a-law {dst}"),
    ("wav-adpcm", "wav", "sox -q {src} -e ima-adpcm {dst}"),
    ("aiff", "aiff", "sox -q {src} {dst}"),
    ("au", "au", "sox -q {src} {dst}"),
    ("caf", "caf", "sox -q {src} {dst}"),
    ("voc", "voc", "sox -q {src} {dst}"),
    ("w64", "w64", "sox -q {src} {dst}"),
    ("rf64", "rf64", "sox -q {src} {dst}"),
    ("flac", "flac", "flac -s -f -o {dst} {src}"),
    ("ogg-vorbis", "ogg", "oggenc -Q -q 3 -o {dst} {src}"),
    ("opus", "opus", "opusenc --quiet {src} {dst}"),
    ("mp3", "mp3", "sox -q {src} {dst}"),
]


def build_script(out_dir: str, src_dir: str) -> str:
    lines = ["set -u", f"mkdir -p {out_dir}", "n=0"]
    for name in sources():
        src = f"{src_dir}/{name}.wav"
        for label, ext, tmpl in CONVERSIONS:
            dst = f"{out_dir}/{name}--{label}.{ext}"
            lines.append(
                f"{tmpl.format(src=src, dst=dst)} >/dev/null 2>&1 "
                f"&& n=$((n+1)) || rm -f {dst}"
            )
    lines.append(f'echo "encoded $n file(s) into {out_dir}"')
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path,
                        help="directory to write the audio seeds into")
    args = parser.parse_args()

    out_dir = args.out.resolve()
    src_dir = HERE / "work" / "libsndfile" / "src"
    src_dir.mkdir(parents=True, exist_ok=True)
    out_dir.mkdir(parents=True, exist_ok=True)

    for name, data in sources().items():
        (src_dir / f"{name}.wav").write_bytes(data)

    script = HERE / "work" / "libsndfile" / "run-encoders.sh"
    rel_out = "/work/" + str(out_dir.relative_to(HERE))
    rel_src = "/work/" + str(src_dir.relative_to(HERE))
    script.write_text(build_script(rel_out, rel_src))

    subprocess.run([str(HERE / "scripts" / "in-container.sh"),
                    "bash", "/work/work/libsndfile/run-encoders.sh"],
                   check=True)

    written = [f for f in out_dir.iterdir() if f.is_file()]
    total = sum(f.stat().st_size for f in written)
    print(f"wrote {len(written)} seed(s) into {out_dir} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

]
