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
import os
import shutil
import struct
import subprocess
import sys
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

# sox also writes most of libsndfile's *legacy* containers directly, and the
# container has to be named with -t because the extension is not enough. Each of
# these is a reader that a PCM corpus can never reach, so they are worth their
# few kilobytes even though the settings are unremarkable.
SOX_FORMATS: list[tuple[str, str, str]] = [
    # IFF 8SVX / 16SV
    ("8svx-8", "8svx", "sox -q {src} -t 8svx -b 8 {dst}"),
    ("8svx-16", "8svx", "sox -q {src} -t 8svx -b 16 {dst}"),
    # Atari AVR (2BIT)
    ("avr-8", "avr", "sox -q {src} -t avr -b 8 {dst}"),
    ("avr-16", "avr", "sox -q {src} -t avr -b 16 {dst}"),
    # HTK waveform
    ("htk", "htk", "sox -q {src} -t htk {dst}"),
    # IRCAM SoundFile
    ("ircam-16", "ircam", "sox -q {src} -t ircam -b 16 {dst}"),
    ("ircam-f32", "ircam", "sox -q {src} -t ircam -e float -b 32 {dst}"),
    # MATLAB 4 and 5
    ("mat4", "mat4", "sox -q {src} -t mat4 {dst}"),
    ("mat5", "mat5", "sox -q {src} -t mat5 {dst}"),
    # NIST SPHERE, all four codings
    ("sph-16", "sph", "sox -q {src} -t sph -b 16 {dst}"),
    ("sph-8", "sph", "sox -q {src} -t sph -b 8 {dst}"),
    ("sph-ulaw", "sph", "sox -q {src} -t sph -e mu-law {dst}"),
    ("sph-alaw", "sph", "sox -q {src} -t sph -e a-law {dst}"),
    # Paris Audio File, big and little endian
    ("paf-be", "paf", "sox -q {src} -t paf -b 16 {dst}"),
    ("paf-8", "paf", "sox -q {src} -t paf -b 8 {dst}"),
    ("fap-le", "fap", "sox -q {src} -t fap -b 16 {dst}"),
    # Portland Voice File
    ("pvf", "pvf", "sox -q {src} -t pvf -b 16 {dst}"),
    # MIDI Sample Dump Standard
    ("sds", "sds", "sox -q {src} -t sds -b 8 {dst}"),
    # Yamaha TXW
    ("txw", "txw", "sox -q {src} -t txw {dst}"),
    # Psion WVE (A-law)
    ("wve", "wve", "sox -q {src} -t wve {dst}"),
    # FastTracker XI
    ("xi", "xi", "sox -q {src} -t xi -b 8 {dst}"),
    ("xi-16", "xi", "sox -q {src} -t xi -b 16 {dst}"),
    # raw codecs that the reader still has to be handed
    ("gsm", "gsm", "sox -q {src} -t gsm {dst}"),
    ("vox", "vox", "sox -q {src} -t vox {dst}"),
    ("cvsd", "cvsd", "sox -q {src} -t cvsd {dst}"),
    ("dvms", "vms", "sox -q {src} -t vms {dst}"),
    ("prc", "prc", "sox -q {src} -t prc {dst}"),
    ("maud", "maud", "sox -q {src} -t maud {dst}"),
    ("hcom", "hcom", "sox -q {src} -t hcom {dst}"),
    ("sndt", "sndt", "sox -q {src} -t sndt {dst}"),
    # compressed variants of containers we already ship
    ("wav-gsm", "wav", "sox -q {src} -e gsm-full-rate {dst}"),
    ("wav-msadpcm", "wav", "sox -q {src} -e ms-adpcm {dst}"),
    ("wav-f32", "wav", "sox -q {src} -e float -b 32 {dst}"),
    ("wav-24", "wav", "sox -q {src} -b 24 {dst}"),
    ("aiff-ima", "aiff", "sox -q {src} -t aiff -e ima-adpcm {dst}"),
    ("aiff-ulaw", "aiff", "sox -q {src} -t aiff -e mu-law {dst}"),
    ("au-f32", "au", "sox -q {src} -t au -e float -b 32 {dst}"),
    ("au-24", "au", "sox -q {src} -t au -b 24 {dst}"),
    ("caf-alac", "caf", "sox -q {src} -t caf -e alac {dst}"),
    # encoder settings: same container, different framing/headers
    ("flac-c0", "flac", "flac -s -f -0 -o {dst} {src}"),
    ("flac-c8", "flac", "flac -s -f -8 -o {dst} {src}"),
    ("flac-24", "flac", "flac -s -f -b 24 -o {dst} {src}"),
    ("ogg-q0", "ogg", "oggenc -Q -q -1 -o {dst} {src}"),
    ("ogg-q10", "ogg", "oggenc -Q -q 10 -o {dst} {src}"),
    ("opus-6k", "opus", "opusenc --quiet --bitrate 6 {src} {dst}"),
    ("opus-510k", "opus", "opusenc --quiet --bitrate 510 {src} {dst}"),
    ("opus-48k-mono", "opus", "opusenc --quiet --downmix-mono --bitrate 32 {src} {dst}"),
]

# Everything the build script runs: the modern conversions plus the legacy ones.
ALL_CONVERSIONS = CONVERSIONS + SOX_FORMATS


def build_script(out_dir: str, src_dir: str) -> str:
    lines = ["set -u", f"mkdir -p {out_dir}", "n=0", "fail=0"]
    for name in sources():
        src = f"{src_dir}/{name}.wav"
        for label, ext, tmpl in ALL_CONVERSIONS:
            dst = f"{out_dir}/{name}--{label}.{ext}"
            lines.append(
                f"{tmpl.format(src=src, dst=dst)} >/dev/null 2>&1 "
                f"&& n=$((n+1)) || {{ rm -f {dst}; fail=$((fail+1)); }}"
            )
    lines.append(f'echo "encoded $n file(s) into {out_dir} ($fail unsupported)"')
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

    # Two execution modes. Inside the toolchain container the handout is mounted
    # at /work; on a plain Linux server with sox/flac/oggenc/opusenc installed
    # there is no docker and the conversions run straight on the host.
    native = os.environ.get("FLAB_NATIVE") == "1" or shutil.which("docker") is None
    if native:
        missing = [t for t in ("sox", "flac", "oggenc", "opusenc") if not shutil.which(t)]
        if missing:
            print(f"warning: not on PATH: {' '.join(missing)} "
                  f"(apt install sox flac vorbis-tools opus-tools)", file=sys.stderr)
        script.write_text(build_script(str(out_dir), str(src_dir)))
        subprocess.run(["bash", str(script)], check=True)
    else:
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
