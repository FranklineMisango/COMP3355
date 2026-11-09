#!/usr/bin/env python3
"""Structural field sweep over the files emitted by tools/seedwrite_formats.

`seedwrite_formats` gives one *valid* file per container/subtype, which already
found 161 edges the wav/aiff/caf seeds never reached. What it cannot give is the
`if (field > limit)` / `if (field == 0)` arms inside each parser: those need a
file whose header is valid except for exactly one field, which is what this
sweep builds.

For every base file it rewrites one 8-byte-aligned slot at a time in the header
region with an edge value (0, 1, 0xFFFFFFFF, 0x7FFFFFFF) in both byte orders,
and appends truncation variants. The magic is never touched, so the file still
reaches the parser it was written for.

    python3 tools/seedgen_sndfile_fields.py --base work/libsndfile/fmt \\
        --out work/libsndfile/fields
"""

from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

# Header region that actually holds fields (the magic is skipped).
HEADER_LIMIT = 88
STRIDE = 8
EDGE_VALUES = (0x00000000, 0x00000001, 0xFFFFFFFF, 0x7FFFFFFF)

# One base file per parser is enough: the sweep is about field values, not about
# which subtype the container holds.
BASE_PREFIXES = (
    "au-pcm16", "paf-pcm16", "svx-pcm16", "nist-pcm16", "voc-pcm16",
    "ircam-pcm16", "mat4-pcm16", "mat5-pcm16", "pvf-pcm16", "xi-pcm16",
    "htk-pcm16", "sds-pcm16", "avr-pcm16", "wve-alaw", "wavex-pcm16",
    "w64-ulaw", "caf-pcm24",
)


def variants(name: str, data: bytes) -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    limit = min(len(data), HEADER_LIMIT)

    for off in range(4, limit, STRIDE):
        for value in EDGE_VALUES:
            for tag, order in (("le", "<I"), ("be", ">I")):
                patched = bytearray(data)
                patched[off:off + 4] = struct.pack(order, value)
                out.append((f"{name}-o{off}-{value:08x}-{tag}", bytes(patched)))

    # Truncations: the length checks branch on how much header is missing.
    for frac, label in ((4, "q1"), (2, "half"), (8, "eighth")):
        cut = max(12, len(data) // frac)
        out.append((f"{name}-trunc-{label}", data[:cut]))
    out.append((f"{name}-zeroextend", data + b"\0" * 64))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True, help="directory with seedwrite output")
    ap.add_argument("--out", required=True, help="directory to write into")
    args = ap.parse_args()

    base = Path(args.base)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.sd2"):
        stale.unlink()

    wanted = set()
    for prefix in BASE_PREFIXES:
        wanted.add(prefix)
        wanted.add(f"{prefix}-r44100")     # seedwrite appends the rate when sweeping
    bases = sorted(p for p in base.glob("*.sd2") if p.stem in wanted)
    if not bases:
        raise SystemExit(f"no base files in {base} (run tools/seedwrite_formats first)")

    seen: set[str] = set()
    written = 0
    for path in bases:
        label = path.name.replace(".sd2", "")
        for vname, data in variants(label, path.read_bytes()):
            digest = hashlib.md5(data).hexdigest()
            if digest in seen:
                continue
            seen.add(digest)
            (out / f"{vname}.sd2").write_bytes(data)
            written += 1
    print(f"{len(bases)} base file(s) -> {written} variant(s) in {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
