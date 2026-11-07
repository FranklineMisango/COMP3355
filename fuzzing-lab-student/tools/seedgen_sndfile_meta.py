#!/usr/bin/env python3
"""Generate metadata/chunk-diverse audio seeds for the libsndfile lab target.

Why this exists
---------------
`tools/seedgen_sndfile.py` covers the *container* axis: it asks real encoders
for FLAC/Ogg/Opus/MPEG/GSM/... files. What it cannot cover is the *chunk* axis.
Every seed it produces is a bare header + `data` chunk, so libsndfile's metadata
parsers never execute:

    strings.c   sf_set_string / SF_STR_* handling for every chunk reader
    wav.c       LIST/INFO, bext, iXML, cart, cue + LIST/adtl, smpl, inst, fact,
                PEAK, JUNK, ds64 (RF64)
    aiff.c      NAME, AUTH, (c) , ANNO, COMT, MARK, INST, APPL
    caf.c       info, strg, mark, peak, kuki, pakt, chan
    w64.c       GUID-based chunks

Those parsers are large, branch-dense, and they own most of the *error* arms
(bad chunk size, chunk past EOF, unaligned string, duplicate chunk) which is
where the coverage signal lives. A fuzzer will not invent a well-formed
LIST/INFO tree or a 602-byte bext record from a 44-byte WAV header, so this
must be seeded.

Pure python on purpose: no docker, no encoders - the bytes of the chunk tree
are what matters here, not the audio.

    python3 tools/seedgen_sndfile_meta.py --out work/libsndfile/meta
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path

# ---------------------------------------------------------------- primitives


def pcm(rate: int, channels: int, bits: int, frames: int = 32) -> bytes:
    """A tiny deterministic ramp signal, `frames` frames long."""
    step = max(1, bits // 8)
    out = bytearray()
    for n in range(frames):
        amp = (n * 7) % 251 - 125
        for c in range(min(channels, 8)):
            v = (amp * (c + 1)) & 0xFF
            out += bytes([v]) * step
    return bytes(out)


def chunk(tag: bytes, body: bytes, size: int | None = None, pad: bool = True) -> bytes:
    """RIFF chunk. `size` lets us lie about the length on purpose."""
    n = len(body) if size is None else size
    out = tag + struct.pack("<I", n & 0xFFFFFFFF) + body
    if pad and len(body) % 2:
        out += b"\0"
    return out


def off_chunk(tag: bytes, body: bytes, delta: int) -> bytes:
    """Chunk whose declared size disagrees with its payload."""
    return chunk(tag, body, size=max(0, len(body) + delta))


def info_list(pairs: list[tuple[bytes, bytes]]) -> bytes:
    body = b"INFO"
    for tag, val in pairs:
        body += chunk(tag, val + b"\0")
    return chunk(b"LIST", body)


def bext(coding: bytes = b"A=PCM,F=48000,W=16,M=mono") -> bytes:
    """Broadcast-WAVE 602-byte fixed record + coding history."""
    fixed = struct.pack(
        "<256s32s32s10s8sII64s5h182s",
        b"description of the programme material",
        b"originator",
        b"originatorreference",
        b"2026-11-07",
        b"12:00:00",
        0, 0,             # TimeReferenceLow/High
        b"\x01" * 64,     # UMID
        0, 0, 0, 0, 0,    # loudness
        b"",              # reserved (182) -> 602 bytes total
    )
    return chunk(b"bext", fixed + coding + b"\0")


def ixml() -> bytes:
    return chunk(
        b"iXML",
        b"<BWFXML><IXML_VERSION>1.5</IXML_VERSION><PROJECT>lab</PROJECT>"
        b"<SCENE>s1</SCENE><TAKE>7</TAKE><NOTE>fuzz</NOTE></BWFXML>\0",
    )


def cart() -> bytes:
    return chunk(b"cart", struct.pack("<8s", b"cart-title") + struct.pack("<256s", b"t"))


def smpl(loops: int = 1, unity: int = 60) -> bytes:
    body = struct.pack("<9I", 0, 0, 100000000, unity, 0, 0, 0, loops, 0)
    for n in range(loops):
        body += struct.pack("<6I", n, 0, 31, 0, 64, 0)
    return chunk(b"smpl", body)


def inst() -> bytes:
    return chunk(b"inst", struct.pack("<7B", 60, 0, 0, 0, 0, 0, 0))


def cue(points: int = 2) -> bytes:
    body = struct.pack("<I", points)
    for n in range(points):
        body += struct.pack("<I", n) + struct.pack("<I", n * 16) + b"data"
        body += struct.pack("<III", 0, 0, n * 8)
    return chunk(b"cue ", body)


def adtl() -> bytes:
    body = b"adtl"
    body += chunk(b"labl", struct.pack("<I", 1) + b"marker\0")
    body += chunk(b"note", struct.pack("<I", 2) + b"a note\0")
    body += chunk(b"ltxt", struct.pack("<II", 3, 64) + b"text" + struct.pack("<HH", 0, 0) + b"lyric\0")
    body += chunk(b"file", struct.pack("<I", 1) + b"FILE\0\0\0\0")
    return chunk(b"LIST", body)


def peak(channels: int = 2) -> bytes:
    body = struct.pack("<II", 1, 0)
    for _ in range(channels):
        body += struct.pack("<fI", 0.5, 16)
    return chunk(b"PEAK", body)


def fact(frames: int = 32) -> bytes:
    return chunk(b"fact", struct.pack("<I", frames))


def ds64(riff_size: int, data_size: int, frames: int) -> bytes:
    return chunk(b"ds64", struct.pack("<QQQI", riff_size, data_size, frames, 0))


# ---------------------------------------------------------------- containers

FMT_PCM = 1
FMT_IEEE = 3
FMT_ALAW = 6
FMT_MULAW = 7
FMT_EXTENSIBLE = 0xFFFE


def wav_fmt(fmt_tag: int, channels: int, rate: int, bits: int,
            cb: int = 0, extra: bytes = b"", size: int | None = None) -> bytes:
    block = max(1, channels * bits // 8)
    body = struct.pack("<HHIIHH", fmt_tag, channels, rate, rate * block, block, bits)
    if cb or extra:
        body += struct.pack("<H", cb) + extra
    return chunk(b"fmt ", body, size=size)


def wav(fmt: bytes, data: bytes, extra: list[bytes] = (), before: bool = False,
        riff_delta: int = 0, ext: list[bytes] = ()) -> bytes:
    pieces = [b"WAVE"]
    if before:
        pieces += extra
    pieces += [fmt] + list(ext) + [chunk(b"data", data)]
    if not before:
        pieces += extra
    body = b"".join(pieces)
    return b"RIFF" + struct.pack("<I", (len(body) + riff_delta) & 0xFFFFFFFF) + body


def rf64(fmt: bytes, data: bytes, extra: list[bytes] = (), rate: int = 48000,
         channels: int = 2) -> bytes:
    body = b"WAVE" + ds64(len(data) + 0x1000, len(data), len(data) // 2) + fmt
    body += b"".join(extra)
    body += b"data" + struct.pack("<I", 0xFFFFFFFF) + data
    return b"RF64" + struct.pack("<I", 0xFFFFFFFF) + body


def extended_guid(fmt_tag: int) -> bytes:
    """WAVE_FORMAT_EXTENSIBLE SubFormat GUID for a plain format tag."""
    return struct.pack("<H", fmt_tag) + bytes.fromhex("000000001000800000aa00389b71")


def fmt_extensible(channels: int, rate: int, bits: int, tag: int = FMT_PCM) -> bytes:
    extra = struct.pack("<HI", bits, 0) + extended_guid(tag)
    return wav_fmt(FMT_EXTENSIBLE, channels, rate, bits, cb=len(extra), extra=extra)


def _ext80(rate: float) -> bytes:
    """80-bit IEEE extended, as AIFF stores its sample rate."""
    if rate <= 0:
        return b"\0" * 10
    exp = 0
    m = float(rate)
    while m >= 1.0:
        m /= 2.0
        exp += 1
    return struct.pack(">HQ", 0x4000 + exp - 1, int(m * (1 << 63)))


def aiff_comm(channels: int, frames: int, bits: int, rate: int,
              comp: bytes | None = None) -> bytes:
    body = struct.pack(">HIH", channels, frames, bits) + _ext80(rate)
    if comp is not None:
        body += comp + b"\x0ename\0"
    return chunk(b"COMM", body)


def aiff_mark(marks: int = 2) -> bytes:
    body = struct.pack(">H", marks)
    for n in range(marks):
        body += struct.pack(">H", n + 1) + struct.pack(">I", n * 8) + b"\0"
        body += struct.pack(">B", 1) + b"mark\0"
    return chunk(b"MARK", body)


def aiff_inst() -> bytes:
    return chunk(b"INST", bytes([60, 0, 0x7F, 0, 0x7F, 0, 0x7F]) +
                 struct.pack(">hh", 0, 0x0102) * 3)


def aiff_comt(text: bytes = b"comment") -> bytes:
    return chunk(b"COMT", struct.pack(">HH", 1, len(text)) + text)


def aiff(fmt_chunk: bytes, data: bytes, extra: list[bytes] = (),
         form: bytes = b"AIFF") -> bytes:
    body = b"".join([form, fmt_chunk] + list(extra) +
                    [chunk(b"SSND", struct.pack(">II", 0, 0) + data)])
    return b"FORM" + struct.pack(">I", len(body)) + body


def caf_chunk(tag: bytes, body: bytes) -> bytes:
    return tag + struct.pack(">q", len(body)) + body


def caf(rate: int, channels: int, bits: int, data: bytes,
        extra: list[bytes] = (), tag: bytes = b"lpcm") -> bytes:
    flag = 0x0C  # little-endian | signed integer
    desc = struct.pack(">d4sIIIII", float(rate), tag, flag,
                       max(1, channels * bits // 8), 1, channels, bits)
    out = b"caff" + struct.pack(">HH", 1, 0) + caf_chunk(b"desc", desc)
    for e in extra:
        out += e
    return out + caf_chunk(b"data", struct.pack(">I", 0) + data)


def caf_info() -> bytes:
    body = b""
    for key, val in ((b"artist", b"lab"), (b"title", b"tone"), (b"genre", b"test")):
        body += struct.pack(">I", len(key)) + key + struct.pack(">I", len(val)) + val
    return caf_chunk(b"info", body)


def caf_strg() -> bytes:
    return caf_chunk(b"strg", struct.pack(">I", 1) + b"\0" + struct.pack(">I", 1))


def caf_mark() -> bytes:
    return caf_chunk(b"mark", struct.pack(">III", 1, 1, 0) + b"m\0")


def caf_peak() -> bytes:
    return caf_chunk(b"peak", struct.pack(">IIIf", 1, 0, 0, 0.5))


def w64_guid(tag: bytes) -> bytes:
    return tag + bytes.fromhex("2E91CF11A5D628DB04C10000")


def w64(fmt_body: bytes, data: bytes,
        extra_tags: list[tuple[bytes, bytes]] = ()) -> bytes:
    def part(tag: bytes, body: bytes) -> bytes:
        out = w64_guid(tag) + struct.pack("<Q", len(body) + 24) + body
        return out + b"\0" * (-len(out) % 8)

    body = w64_guid(b"wave") + part(b"fmt ", fmt_body)
    for tag, val in extra_tags:
        body += part(tag, val)
    body += part(b"data", data)
    return w64_guid(b"riff") + struct.pack("<Q", len(body) + 24) + body


def w64_fmt(channels: int, rate: int, bits: int, tag: int = FMT_PCM) -> bytes:
    block = max(1, channels * bits // 8)
    return struct.pack("<HHIIHH", tag, channels, rate, rate * block, block, bits)


# ---------------------------------------------------------------- the matrix

INFO_RICH = [
    (b"INAM", b"seed"), (b"IART", b"lab"), (b"ICRD", b"2026-11-07"),
    (b"ICMT", b"comment"), (b"ICOP", b"(c) lab"), (b"ISFT", b"python"),
    (b"IENG", b"engineer"), (b"IARL", b"archival"), (b"IPRD", b"product"),
    (b"ISBJ", b"subject"), (b"IGNR", b"genre"), (b"ITCH", b"tech"),
    (b"ICMS", b"commissioned"), (b"IMED", b"medium"), (b"ISRC", b"source"),
]


def variants() -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []

    def add(name: str, blob: bytes) -> None:
        out.append((name, blob))

    # ---------------- WAV with chunk trees
    for rate in (8000, 48000):
        for ch, bits in ((1, 16), (2, 24), (4, 32)):
            data = pcm(rate, ch, bits)
            fmt = wav_fmt(FMT_PCM, ch, rate, bits)
            tag = f"{rate}-{ch}c{bits}"
            add(f"wav-plain-{tag}", wav(fmt, data))
            add(f"wav-ext-{tag}", wav(fmt_extensible(ch, rate, bits), data))
            add(f"wav-info-{tag}", wav(fmt, data, [info_list(INFO_RICH)]))
            add(f"wav-info-prep-{tag}", wav(fmt, data, [info_list(INFO_RICH)], before=True))
            add(f"wav-bext-{tag}", wav(fmt, data, [bext()]))
            add(f"wav-bwf-{tag}", wav(fmt, data, [bext(), ixml(), cart()]))
            add(f"wav-cue-adtl-{tag}", wav(fmt, data, [cue(), adtl()]))
            add(f"wav-smpl-inst-{tag}", wav(fmt, data, [smpl(2), inst()]))
            add(f"wav-fact-peak-{tag}", wav(fmt, data, [fact(), peak(ch)]))
            add(f"wav-junk-{tag}", wav(fmt, data, [chunk(b"JUNK", b"\0" * 64),
                                                   chunk(b"junk", b"\0" * 13)]))
            add(f"wav-all-{tag}", wav(fmt, data, [info_list(INFO_RICH), bext(), ixml(),
                                                  cart(), cue(), adtl(), smpl(), inst(),
                                                  fact(), peak(ch)]))
            add(f"wav-all-ext-{tag}", wav(fmt_extensible(ch, rate, bits), data,
                                          [info_list(INFO_RICH), bext(), cue(), adtl(),
                                           smpl(), peak(ch)]))
            add(f"wav-all-pre-{tag}", wav(fmt, data,
                                          [bext(), info_list(INFO_RICH), cue()], before=True))

    # format tags inside WAV
    for tagno, bits in ((FMT_ALAW, 8), (FMT_MULAW, 8), (FMT_IEEE, 32), (FMT_IEEE, 64)):
        add(f"wav-tag{tagno}-{bits}", wav(wav_fmt(tagno, 1, 8000, bits),
                                          pcm(8000, 1, bits), [info_list(INFO_RICH)]))
    for codec, name in ((6, "alaw"), (7, "mulaw"), (0x11, "ima"), (2, "msadpcm"),
                        (0x31, "gsm"), (0x50, "mpeg"), (0x55, "mp3")):
        body = struct.pack("<HHIIHH", codec, 1, 8000, 8000, 1, 8)
        body += struct.pack("<H", 2) + b"\0\0"
        add(f"wav-codec-{name}", wav(chunk(b"fmt ", body), pcm(8000, 1, 8),
                                     [fact(32), info_list(INFO_RICH)]))

    # lying header fields
    data = pcm(8000, 2, 16)
    for size in (0, 14, 15, 16, 18, 40, 0xFFFF):
        add(f"wav-fmtsize-{size}", wav(wav_fmt(FMT_PCM, 2, 8000, 16, size=size), data))
    add("wav-no-fmt", b"RIFF" + struct.pack("<I", 4 + 8 + len(data) + 8) + b"WAVE" +
        chunk(b"data", data))
    add("wav-riffdelta", wav(wav_fmt(FMT_PCM, 2, 8000, 16), data, riff_delta=4000))
    add("wav-truncated", wav(wav_fmt(FMT_PCM, 2, 8000, 16), data)[:30])
    for delta in (-8, -2, 2, 8, 4096):
        add(f"wav-offinfo{delta}", wav(wav_fmt(FMT_PCM, 2, 8000, 16), data,
                                       [off_chunk(b"LIST", b"INFO" +
                                                  chunk(b"INAM", b"x\0"), delta)]))
    for delta in (-600, -2, 2, 600):
        add(f"wav-offbext{delta}", wav(wav_fmt(FMT_PCM, 2, 8000, 16), data,
                                       [off_chunk(b"bext", bext()[8:], delta)]))
    for ch, rate, bits in ((0, 44100, 16), (255, 8000, 8), (1025, 8000, 16),
                           (2, 1, 16), (2, 384000, 16), (2, 0, 16),
                           (2, 8000, 0), (2, 8000, 64)):
        add(f"wav-geom-{ch}c{rate}r{bits}b",
            wav(wav_fmt(FMT_PCM, ch, rate, bits), pcm(8000, 1, 8)))
    add("wav-data0", wav(wav_fmt(FMT_PCM, 2, 8000, 16), b""))
    add("wav-datahuge", wav(wav_fmt(FMT_PCM, 2, 8000, 16), data)[:40] +
        b"data" + struct.pack("<I", 0xFFFFFFF0) + data)

    # RF64 / ds64
    for ch, bits in ((2, 16), (4, 32)):
        data = pcm(48000, ch, bits)
        add(f"rf64-{ch}c{bits}", rf64(wav_fmt(FMT_PCM, ch, 48000, bits), data))
        add(f"rf64-info-{ch}c{bits}", rf64(wav_fmt(FMT_PCM, ch, 48000, bits), data,
                                           [info_list(INFO_RICH), bext()]))

    # ---------------- AIFF / AIFC
    for rate in (8000, 44100):
        for ch, bits in ((1, 8), (2, 16), (2, 24)):
            data = pcm(rate, ch, bits)
            frames = len(data) // max(1, ch * bits // 8)
            comm = aiff_comm(ch, frames, bits, rate)
            tag = f"{rate}-{ch}c{bits}"
            add(f"aiff-{tag}", aiff(comm, data))
            add(f"aiff-str-{tag}", aiff(comm, data, [
                chunk(b"NAME", b"a title"), chunk(b"AUTH", b"lab"),
                chunk(b"(c) ", b"(c) lab"), chunk(b"ANNO", b"annotation"),
                aiff_comt()]))
            add(f"aiff-mark-inst-{tag}", aiff(comm, data, [aiff_mark(), aiff_inst()]))
            add(f"aiff-all-{tag}", aiff(comm, data, [
                chunk(b"NAME", b"n"), chunk(b"AUTH", b"a"), chunk(b"(c) ", b"c"),
                chunk(b"ANNO", b"x"), aiff_comt(), aiff_mark(), aiff_inst(),
                chunk(b"APPL", b"appl" + b"\0" * 8)]))
            for comp in (b"NONE", b"sowt", b"fl32", b"fl64", b"ulaw", b"alaw",
                         b"ima4", b"GSM ", b"MAC3", b"MAC6", b"raw "):
                ac = aiff_comm(ch, 32, bits, rate, comp=comp)
                name = comp.decode(errors="ignore").strip()
                add(f"aifc-{name}-{tag}", aiff(ac, data, [chunk(b"NAME", b"n")],
                                               form=b"AIFC"))

    # ---------------- CAF
    for ch, bits in ((1, 16), (2, 24), (6, 32)):
        data = pcm(44100, ch, bits)
        add(f"caf-{ch}c{bits}", caf(44100, ch, bits, data))
        add(f"caf-meta-{ch}c{bits}", caf(44100, ch, bits, data,
                                         [caf_info(), caf_strg(), caf_mark(), caf_peak()]))
        add(f"caf-chan-{ch}c{bits}", caf(44100, ch, bits, data,
                                         [caf_chunk(b"chan",
                                                    struct.pack(">II", 0x650002 + ch, ch)),
                                          caf_info()]))
    for codec, name in ((b"alac", "alac"), (b"aac ", "aac"), (b"ima4", "ima4"),
                        (b"ulaw", "ulaw"), (b"alaw", "alaw")):
        add(f"caf-codec-{name}", caf(44100, 2, 16, pcm(44100, 2, 16), [caf_info()],
                                     tag=codec))

    # ---------------- W64
    for ch, bits in ((1, 16), (2, 16)):
        data = pcm(48000, ch, bits)
        add(f"w64-{ch}c{bits}", w64(w64_fmt(ch, 48000, bits), data))
        add(f"w64-meta-{ch}c{bits}", w64(w64_fmt(ch, 48000, bits), data,
                                         [(b"LIST", b"INFO" + chunk(b"INAM", b"w64\0")),
                                          (b"bext", bext()), (b"cue ", cue())]))
    return out


def main() -> int:
    ap = argparse.ArgumentParser(description="metadata/chunk-diverse sndfile seeds")
    ap.add_argument("--out", default="work/libsndfile/meta")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for old in out.iterdir():
        if old.is_file():
            old.unlink()

    n = 0
    for name, blob in variants():
        if not blob:
            continue
        (out / name).write_bytes(blob)
        n += 1
    total = sum(p.stat().st_size for p in out.iterdir())
    print(f"wrote {n} seed(s), {total} bytes ({total / 1024:.1f} KiB) to {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
