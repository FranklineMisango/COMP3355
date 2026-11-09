#!/usr/bin/env python3
"""Semantic variants: keep the header valid, add the structures only a writer
of the *other* kind produces.

`tools/seedwrite_formats` emits canonical files, which found 187 branches on the
server. What a canonical file never contains is the awkward middle ground:

    VOC   the block loop (voc.c) only ever sees one sound-data block, so the
          ASCII / MARKER / REPEAT / SILENCE / EXTENDED arms never run.
    AIFF  NAME/AUTH/ANNO/(c) /COMT chunks, and their non-NUL-terminated forms.
    AU    dataoffset > 24, i.e. an annotation block between header and samples.
    MP3   an ID3v2 tag in front, which id3.c parses before mpeg.c looks at frames.

These are built by inserting well-formed blocks into a valid base file, so the
parser gets past the format check and into the structure being tested.

    python3 tools/seedgen_sndfile_blocks.py --base work/libsndfile/fmt \\
        --out work/libsndfile/blocks
"""

from __future__ import annotations

import argparse
import hashlib
import struct
from pathlib import Path

VOC_SOUND_DATA, VOC_ASCII, VOC_MARKER, VOC_REPEAT = 1, 4, 6, 7
VOC_SILENCE, VOC_TEXT, VOC_EXT, VOC_NEW_DATA, VOC_TERM = 3, 5, 8, 9, 0


# ----------------------------------------------------------------------- VOC
def voc_block(body: bytes, kind: int, size3: int | None = None) -> bytes:
    n = len(body) if size3 is None else size3
    return bytes([kind]) + (n & 0xFFFFFF).to_bytes(3, "little") + body


def voc_variants(name: str, data: bytes) -> list[tuple[str, bytes]]:
    if not data.startswith(b"Creative Voice File"):
        return []
    dataoffset = int.from_bytes(data[20:22], "little")
    head, rest = data[:dataoffset], data[dataoffset:]
    out: list[tuple[str, bytes]] = []

    blocks = {
        "ascii": voc_block(b"a text block\0", VOC_ASCII),
        "ascii-big": voc_block(b"A" * 300, VOC_ASCII),
        "marker": voc_block(b"m", VOC_MARKER),
        "repeat-start": voc_block(b"", VOC_REPEAT),
        "silence": voc_block(struct.pack("<HH", 100, 0), VOC_SILENCE),
        "text": voc_block(b"a text marker\0", VOC_TEXT),
        "extended": voc_block(struct.pack("<HBB", 0xD3, 0, 0), VOC_EXT),
        "newdata": voc_block(struct.pack("<IBB", 44100, 0, 0), VOC_NEW_DATA),
        "short-ascii": voc_block(b"", VOC_ASCII, size3=0),
        "lying-ascii": voc_block(b"x", VOC_ASCII, size3=0xFFFFFF),
    }
    for label, block in blocks.items():
        # Before the sound data: the loop runs, then the real block still parses.
        out.append((f"{name}-voc-{label}", head + block + rest))
        # After it: exercises the "already have sound data" ordering.
        out.append((f"{name}-voc-{label}-tail",
                    head + rest.rsplit(b"\x00", 1)[0] + block + b"\x00"))
    return out


# ---------------------------------------------------------------------- AIFF
STRINGS = (b"text\0", b"\0", b"no terminator", b"L" * 300 + b"\0", b"x")


def be_chunk(tag: bytes, body: bytes) -> bytes:
    out = tag + struct.pack(">I", len(body)) + body
    return out + (b"\0" if len(body) % 2 else b"")


def aiff_variants(name: str, data: bytes) -> list[tuple[str, bytes]]:
    if not data.startswith(b"FORM"):
        return []
    out: list[tuple[str, bytes]] = []
    for tag in (b"NAME", b"AUTH", b"ANNO", b"(c) ", b"COMT"):
        for text in STRINGS:
            body = text
            # COMT is a counted list of timestamped comments.
            if tag == b"COMT":
                body = struct.pack(">H", 1) + struct.pack(">HI", 0, 0) + text
            patched = bytearray(data)
            patched[8:8] = be_chunk(tag, body)          # right after the FORM type
            patched[4:8] = struct.pack(">I", len(patched) - 8)
            clean = tag.decode(errors="replace").strip().replace("(", "c")
            out.append((f"{name}-{clean}-{len(text)}", bytes(patched)))
    many = b"".join(be_chunk(b"ANNO", b"anno%d\0" % i) for i in range(20))
    patched = bytearray(data)
    patched[8:8] = many
    patched[4:8] = struct.pack(">I", len(patched) - 8)
    out.append((f"{name}-ANNO-many", bytes(patched)))
    return out


# ------------------------------------------------------------------------ AU
def au_variants(name: str, data: bytes) -> list[tuple[str, bytes]]:
    if not (data.startswith(b".snd") or data.startswith(b"dns.")):
        return []
    order = ">" if data.startswith(b".snd") else "<"
    out: list[tuple[str, bytes]] = []
    for offset, annotation in ((32, b"note\0"), (64, b"x" * 40),
                               (1024, b"\0" * 1000), (24, b"ignored"),
                               (0, b""), (0xFFFFFFFF, b"")):
        patched = bytearray(data[:24])
        patched[4:8] = struct.pack(order + "I", offset)
        patched += annotation + bytes(data[24:])
        out.append((f"{name}-au-off{offset}", bytes(patched)))
    return out


# ----------------------------------------------------------------------- MP3
def synchsafe(value: int) -> bytes:
    return bytes(((value >> 21) & 0x7F, (value >> 14) & 0x7F,
                  (value >> 7) & 0x7F, value & 0x7F))


def mp3_variants(name: str, data: bytes) -> list[tuple[str, bytes]]:
    if b"\xff\xfb" not in data[:16] and b"\xff\xf3" not in data[:16]:
        return []
    out: list[tuple[str, bytes]] = []
    tags = {
        "v23": b"ID3\x03\x00\x00" + synchsafe(0),
        "v24": b"ID3\x04\x00\x00" + synchsafe(0),
        "title": (b"ID3\x03\x00\x00" + synchsafe(22)
                  + b"TIT2" + struct.pack(">I", 7) + b"\x00\x00\x00a name\0"),
        "lying-size": b"ID3\x04\x00\x00" + synchsafe(0x0FFFFFFF),
        "unicode": (b"ID3\x04\x00\x00" + synchsafe(16)
                    + b"TIT2" + synchsafe(11) + b"\x01\x03\xff\xfe" + b"A\0B\0\0\0"),
        "bad-version": b"ID3\x09\x00\x00" + synchsafe(0),
    }
    tail = (b"TAG" + b"title".ljust(30, b"\0") + b"artist".ljust(30, b"\0")
            + b"album".ljust(30, b"\0") + b"1999" + b"comment".ljust(28, b"\0")
            + b"\0\x05")
    for label, tag in tags.items():
        out.append((f"{name}-id3-{label}", tag + data))
        out.append((f"{name}-id3-{label}-tail", data + tail))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--base", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    base, out = Path(args.base), Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.sd2"):
        stale.unlink()

    makers = (voc_variants, aiff_variants, au_variants, mp3_variants)
    seen: set[str] = set()
    written = 0
    per_maker: dict[str, int] = {m.__name__: 0 for m in makers}
    for path in sorted(base.glob("*.sd2")):
        data = path.read_bytes()
        for maker in makers:
            for vname, payload in maker(path.stem, data):
                digest = hashlib.md5(payload).hexdigest()
                if digest in seen:
                    continue
                seen.add(digest)
                (out / f"{vname}.sd2").write_bytes(payload)
                written += 1
                per_maker[maker.__name__] += 1
    for label, count in per_maker.items():
        print(f"  {label:<16} {count}")
    print(f"wrote {written} variant(s) to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
