#!/usr/bin/env python3
"""Metadata seeds, phase 2: the chunk classes phase 1 could not reach.

`tools/seedgen_sndfile_meta.py` proved the axis (+233 branches on the server for
230 seeds) but several chunk families were only *approximated* there, so
libsndfile rejected them before the parser did any work:

    cart        2048 bytes minimum (wavlike.c:36). Phase 1 emitted 264 bytes, so
                every cart seed died in the size check.
    cue / adtl  a single cue point with one adtl entry. The interesting loops are
                in the *counts*: cue points that do not match the adtl entries,
                adtl ids that reference a nonexistent cue, ltxt with a zero
                length, strings that are not NUL terminated.
    AIFC        phase 1 only wrote the plain AIFF COMM. Compression types are a
                separate validation table in aiff.c.
    caf         kuki / pakt / uuid / ovvw / chan / strg were not covered at all.
    w64         only fmt + data; the GUID chunk router accepts metadata GUIDs.
    encoding    every string in phase 1 was ASCII with a NUL. libsndfile's
                string readers branch on length, NUL placement and UTF-8.
    ordering    metadata before / after the data chunk, duplicates, and chunks
                whose declared size disagrees with the payload.

Same contract as phase 1: pure python, no docker, no encoders.

    python3 tools/seedgen_sndfile_meta2.py --out work/libsndfile/meta2
"""

from __future__ import annotations

import argparse
import hashlib
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from seedgen_sndfile_meta import (  # noqa: E402
    FMT_PCM, aiff, aiff_comm, caf_chunk, chunk, off_chunk, pcm, w64, w64_fmt,
    wav, wav_fmt,
)

# --------------------------------------------------------------- string shapes
# The string readers (strings.c, wavlike.c, aiff.c) branch on where the NUL is,
# not on what the text says, so the payloads are deliberately malformed.
STRINGS = {
    "plain": b"text\0",
    "empty": b"\0",
    "nonul": b"no terminator here",
    "double": b"a\0b\0",
    "utf8": "ÅÄÖ naïve 日本語\0".encode(),
    "highbytes": bytes(range(0x80, 0xC0)) + b"\0",
    "newlines": b"line1\nline2\r\nline3\0",
    "quotes": b'"quoted" and \'single\'\0',
    "long": (b"L" * 300) + b"\0",
    "onebyte": b"x",
}


def wav_meta(extra: list[bytes], before: bool = False, riff_delta: int = 0) -> bytes:
    return wav(wav_fmt(FMT_PCM, 1, 48000, 16), pcm(48000, 1, 16),
               extra=extra, before=before, riff_delta=riff_delta)


def aiff_meta(extra: list[bytes], form: bytes = b"AIFF",
              comm: bytes | None = None) -> bytes:
    return aiff(comm or aiff_comm(1, 32, 16, 44100), pcm(44100, 1, 16),
                extra=extra, form=form)


# ------------------------------------------------------------------ wav / rf64
def cue_chunk(points: int, declared: int | None = None, id_base: int = 1) -> bytes:
    """`cue ` with `points` entries but an optionally lying dwCuePoints."""
    body = struct.pack("<I", points if declared is None else declared)
    for n in range(points):
        body += struct.pack("<II4sIII", id_base + n, n * 16, b"data", 0, 0, n * 8)
    return chunk(b"cue ", body)


def adtl_chunk(entries: list[bytes]) -> bytes:
    return chunk(b"LIST", b"adtl" + b"".join(entries))


def labl(cue_id: int, text: bytes) -> bytes:
    return chunk(b"labl", struct.pack("<I", cue_id) + text)


def note(cue_id: int, text: bytes) -> bytes:
    return chunk(b"note", struct.pack("<I", cue_id) + text)


def ltxt(cue_id: int, length: int, text: bytes) -> bytes:
    return chunk(b"ltxt", struct.pack("<II", cue_id, length) + text)


def cart_chunk(size: int = 2048, fill: bytes = b"\0") -> bytes:
    """A cart chunk that clears the 2048-byte minimum in wavlike.c."""
    body = b"0100" + struct.pack("<64s", b"cart title")
    body = body.ljust(size, fill)
    return chunk(b"cart", body[:size], pad=False)


def wav_families() -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []

    # -- cue / adtl count mismatches ---------------------------------------
    for points in (0, 1, 5, 50, 200):
        out.append((f"cue{points}", wav_meta([cue_chunk(points)])))
        out.append((f"cue{points}-adtl",
                    wav_meta([cue_chunk(points), adtl_chunk(
                        [labl(1 + n, b"m\0") for n in range(min(points, 200))])])))
    out.append(("cue-lying-high", wav_meta([cue_chunk(2, declared=100)])))
    out.append(("cue-lying-zero", wav_meta([cue_chunk(4, declared=0)])))
    out.append(("cue-huge-ids", wav_meta([cue_chunk(2, id_base=0xFFFFFFFE)])))
    # adtl entries that reference cue ids which do not exist
    out.append(("adtl-dangling",
                wav_meta([adtl_chunk([labl(99, b"x\0"), note(7, b"y\0")])])))
    out.append(("adtl-empty", wav_meta([adtl_chunk([])])))
    out.append(("adtl-ltxt-len0", wav_meta([adtl_chunk([ltxt(1, 0, b"t\0")])])))
    out.append(("adtl-ltxt-len-big",
                wav_meta([adtl_chunk([ltxt(1, 0xFFFFFFFF, b"t\0")])])))
    for name, text in STRINGS.items():
        out.append((f"adtl-{name}",
                    wav_meta([cue_chunk(1), adtl_chunk([labl(1, text), note(1, text)])])))

    # -- INFO with encoded / unterminated / duplicate values ---------------
    for name, text in STRINGS.items():
        body = b"INFO" + chunk(b"INAM", text) + chunk(b"IART", text)
        out.append((f"info-{name}", wav_meta([chunk(b"LIST", body)])))
    out.append(("info-dup-tags",
                wav_meta([chunk(b"LIST", b"INFO" + chunk(b"INAM", b"a\0") * 4)])))
    out.append(("info-unknown-tag",
                wav_meta([chunk(b"LIST", b"INFO" + chunk(b"XXXX", b"v\0"))])))
    out.append(("info-zero-len",
                wav_meta([chunk(b"LIST", b"INFO" + chunk(b"IART", b"", pad=False))])))
    out.append(("info-declared-huge",
                wav_meta([off_chunk(b"LIST", b"INFO" + chunk(b"INAM", b"a\0"), 0x10000)])))
    out.append(("info-declared-zero",
                wav_meta([chunk(b"LIST", b"INFO" + chunk(b"INAM", b"a\0"), size=0)])))
    out.append(("info-trailing-junk",
                wav_meta([chunk(b"LIST", b"INFO" + chunk(b"INAM", b"a\0") + b"\xde\xad")])))

    # -- cart (must clear 2048) -------------------------------------------
    out.append(("cart-full", wav_meta([cart_chunk(2048)])))
    out.append(("cart-4096", wav_meta([cart_chunk(4096)])))
    out.append(("cart-2047", wav_meta([cart_chunk(2047)])))   # just under: rejected
    out.append(("cart-duplicate", wav_meta([cart_chunk(2048), cart_chunk(3000)])))
    out.append(("cart-before-fmt", wav_meta([cart_chunk(2048)], before=True)))

    # -- smpl / inst / PEAK edge counts -----------------------------------
    for loops in (0, 1, 12):
        body = struct.pack("<9I", 0, 0, 100000000, 60, 0, 0, 0, loops, 0)
        body += b"".join(struct.pack("<6I", n, 0, 31, 0, 64, 0) for n in range(loops))
        out.append((f"smpl-loops{loops}", wav_meta([chunk(b"smpl", body)])))
    out.append(("smpl-lying-loops",
                wav_meta([chunk(b"smpl", struct.pack("<9I", 0, 0, 0, 60, 0, 0, 0, 40, 0))])))
    out.append(("smpl-note-127",
                wav_meta([chunk(b"smpl", struct.pack("<9I", 0, 0, 0, 127, 0, 0, 0, 0, 0))])))
    for chans in (0, 1, 8):
        body = struct.pack("<II", 1, 0)
        body += b"".join(struct.pack("<fI", 0.25, 1024) for _ in range(chans))
        out.append((f"peak-chans{chans}", wav_meta([chunk(b"PEAK", body)])))

    # -- bext truncation / oversize / duplicate ----------------------------
    for size in (0, 1, 100, 601, 602, 603, 4096):
        out.append((f"bext-len{size}", wav_meta([chunk(b"bext", b"\x01" * size)])))
    out.append(("bext-twice", wav_meta([chunk(b"bext", b"\x02" * 602)] * 2)))

    # -- chunk ordering, duplicates, ID3v1 trailer -------------------------
    meta = chunk(b"LIST", b"INFO" + chunk(b"INAM", b"a\0"))
    out.append(("order-before", wav_meta([meta], before=True)))
    out.append(("order-after", wav_meta([meta])))
    out.append(("order-both", wav_meta([meta, meta])))
    out.append(("order-cue-before", wav_meta([cue_chunk(2), meta], before=True)))
    id3v1 = b"TAG" + b"title".ljust(30, b"\0") + b"artist".ljust(30, b"\0")
    id3v1 += b"album".ljust(30, b"\0") + b"2026" + b"comment".ljust(30, b"\0") + b"\x0c"
    out.append(("id3v1-trailer", wav_meta([]) + id3v1))
    out.append(("junk-big", wav_meta([chunk(b"JUNK", b"\0" * 4096)])))
    out.append(("riff-size-lie", wav_meta([meta], riff_delta=-1000)))
    return out


def be_chunk(tag: bytes, body: bytes, size: int | None = None,
             pad: bool = True) -> bytes:
    """IFF chunk: the size field is big-endian, unlike a RIFF chunk."""
    n = len(body) if size is None else size
    out = tag + struct.pack(">I", n & 0xFFFFFFFF) + body
    if pad and len(body) % 2:
        out += b"\0"
    return out


# ----------------------------------------------------------------------- aiff
# AIFC compression types: aiff.c validates each one, and an unknown type takes a
# different arm than a known one.
AIFC_COMPS = [b"NONE", b"sowt", b"fl32", b"fl64", b"ulaw", b"alaw", b"ima4",
              b"GSM ", b"MAC3", b"MAC6", b"ZZZZ", b"no", b"", b"twos"]


def comt_chunk(texts: list[bytes], declared: int | None = None) -> bytes:
    body = struct.pack(">H", len(texts) if declared is None else declared)
    for t in texts:
        body += struct.pack(">H", len(t)) + t
    return be_chunk(b"COMT", body)


def mark_chunk(marks: int, declared: int | None = None) -> bytes:
    body = struct.pack(">H", marks if declared is None else declared)
    for n in range(marks):
        body += struct.pack(">H", n + 1) + struct.pack(">I", n * 8) + b"\0"
        body += struct.pack(">B", 1) + b"mark\0"
    return be_chunk(b"MARK", body)


def aiff_families() -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []

    # -- AIFC compression table -------------------------------------------
    for comp in AIFC_COMPS:
        name = comp.decode("latin-1").strip() or "empty"
        out.append((f"aifc-{name}",
                    aiff_meta([], form=b"AIFC",
                              comm=aiff_comm(1, 32, 16, 44100, comp=comp))))
    # odd compression-name pstrings
    for pname in (b"\0", b"\x0ename\0", b"no null", b"\x03abc", b"\xff" + b"x" * 8):
        body = struct.pack(">HIH", 1, 32, 16) + aiff_comm(1, 32, 16, 44100)[8:18]
        out.append((f"aifc-pstr-{len(pname)}",
                    aiff_meta([], form=b"AIFC",
                              comm=be_chunk(b"COMM", body + b"NONE" + pname))))

    # -- text chunks in every encoding ------------------------------------
    for name, text in STRINGS.items():
        out.append((f"aiff-txt-{name}",
                    aiff_meta([be_chunk(b"NAME", text), be_chunk(b"AUTH", text),
                               be_chunk(b"ANNO", text), be_chunk(b"(c) ", text)])))
    out.append(("aiff-txt-dup", aiff_meta([be_chunk(b"NAME", b"a\0")] * 3)))

    # -- COMT / MARK counts ------------------------------------------------
    for n in (0, 1, 5):
        out.append((f"aiff-comt{n}",
                    aiff_meta([comt_chunk([b"c%d" % i for i in range(n)])])))
    out.append(("aiff-comt-lying", aiff_meta([comt_chunk([b"one"], declared=9)])))
    out.append(("aiff-comt-zero-len", aiff_meta([comt_chunk([b""])])))
    for n in (0, 1, 100):
        out.append((f"aiff-mark{n}", aiff_meta([mark_chunk(n)])))
    out.append(("aiff-mark-lying", aiff_meta([mark_chunk(1, declared=50)])))

    # -- INST / APPL -------------------------------------------------------
    out.append(("aiff-inst-full",
                aiff_meta([be_chunk(b"INST", bytes([60, 0, 0x7F, 0, 0x7F, 0, 0x7F])
                                 + struct.pack(">hh", 0, 0x0102) * 3)])))
    out.append(("aiff-appl", aiff_meta([be_chunk(b"APPL", b"pdos" + b"\x10")])))
    out.append(("aiff-appl-empty", aiff_meta([be_chunk(b"APPL", b"")])))

    # -- ordering ----------------------------------------------------------
    out.append(("aiff-meta-first",
                aiff_meta([be_chunk(b"NAME", b"early\0"), mark_chunk(2),
                           comt_chunk([b"c"])])))
    out.append(("aiff-comm-dup", aiff_meta([aiff_comm(2, 64, 16, 48000)])))

    # -- AIFC FVER (spec requires it before COMM) and AIFF PEAK ------------
    fver = be_chunk(b"FVER", struct.pack(">I", 0xA2805140))
    aifc_comm = aiff_comm(1, 32, 16, 44100, comp=b"NONE")
    out.append(("aifc-fver", aiff_meta([fver, aifc_comm], form=b"AIFC")))
    out.append(("aifc-fver-after", aiff_meta([aifc_comm, fver], form=b"AIFC")))
    out.append(("aifc-fver-only", aiff_meta([fver], form=b"AIFC")))
    out.append(("aifc-peak", aiff_meta(
        [fver, aifc_comm, be_chunk(b"PEAK", struct.pack(">IIfI", 1, 0, 0.5, 16))],
        form=b"AIFC")))
    out.append(("aiff-peak", aiff_meta(
        [be_chunk(b"PEAK", struct.pack(">IIfI", 1, 0, 0.5, 16))])))
    out.append(("aiff-ssnd-first",
                b"FORM" + struct.pack(">I", 0) + b"AIFF"
                + aiff_comm(1, 32, 16, 44100)
                + be_chunk(b"SSND", struct.pack(">II", 0, 0) + pcm(44100, 1, 16))))
    return out


# ------------------------------------------------------------------------ caf
def caf_file(extra: list[bytes], tag: bytes = b"lpcm", flag: int = 0x0C,
             channels: int = 1, bits: int = 16, rate: float = 44100.0,
             data: bytes | None = None, size_hint: int | None = None) -> bytes:
    """A CAF file with arbitrary chunks, in the order given."""
    desc = struct.pack(">d4sIIIII", rate, tag, flag,
                       max(1, channels * bits // 8), 1, channels, bits)
    out = b"caff" + struct.pack(">HH", 1, 0) + caf_chunk(b"desc", desc)
    for e in extra:
        out += e
    body = data if data is not None else pcm(44100, channels, bits)
    out += b"data" + struct.pack(">q", size_hint if size_hint is not None else len(body) + 4)
    return out + struct.pack(">I", 0) + body


def pakt_chunk(packets: int, valid: int, priming: int, remainder: int,
               table: bytes = b"") -> bytes:
    return caf_chunk(b"pakt",
                     struct.pack(">QQII", packets, valid, priming, remainder) + table)


def caf_families() -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []

    # -- kuki / pakt (the ALAC path) --------------------------------------
    for size in (0, 1, 24, 48):
        out.append((f"caf-kuki-{size}", caf_file([caf_chunk(b"kuki", b"\xAA" * size)])))
    out.append(("caf-pakt-ok", caf_file([pakt_chunk(2, 32, 0, 0)])))
    out.append(("caf-pakt-zero", caf_file([pakt_chunk(0, 0, 0, 0)])))
    out.append(("caf-pakt-big", caf_file([pakt_chunk(1 << 40, 1 << 40, 2112, 7)])))
    out.append(("caf-pakt-table",
                caf_file([pakt_chunk(3, 48, 0, 0,
                                     struct.pack(">III", 4096, 4096, 4096))])))
    out.append(("caf-pakt-short", caf_file([caf_chunk(b"pakt", b"\0" * 12)])))

    # -- uuid / ovvw / chan / free / strg ---------------------------------
    out.append(("caf-uuid",
                caf_file([caf_chunk(b"uuid", bytes(range(16)) + b"payload")])))
    out.append(("caf-uuid-short", caf_file([caf_chunk(b"uuid", b"\x01" * 4)])))
    out.append(("caf-ovvw", caf_file([caf_chunk(b"ovvw", b"\0" * 16)])))
    out.append(("caf-chan", caf_file([caf_chunk(b"chan", b"\0" * 12)])))
    out.append(("caf-chan-short", caf_file([caf_chunk(b"chan", b"\0" * 4)])))
    out.append(("caf-free", caf_file([caf_chunk(b"free", b"\0" * 64)])))
    out.append(("caf-strg",
                caf_file([caf_chunk(b"strg", struct.pack(">I", 1) + b"\0"
                                    + struct.pack(">I", 1))])))
    out.append(("caf-strg-multi",
                caf_file([caf_chunk(b"strg", struct.pack(">I", 3) + b"a\0b\0c\0"
                                    + struct.pack(">I", 0))])))

    # -- info with odd keys / lying lengths --------------------------------
    for name, text in STRINGS.items():
        body = struct.pack(">I", 4) + b"key1" + struct.pack(">I", len(text)) + text
        out.append((f"caf-info-{name}", caf_file([caf_chunk(b"info", body)])))
    out.append(("caf-info-lying",
                caf_file([caf_chunk(b"info", struct.pack(">I", 999) + b"abcd"
                                    + struct.pack(">I", 999) + b"z")])))
    out.append(("caf-info-empty", caf_file([caf_chunk(b"info", b"")])))

    # -- desc edge values / data size lies / codec tags --------------------
    out.append(("caf-rate0", caf_file([], rate=0.0)))
    out.append(("caf-rate-neg", caf_file([], rate=-44100.0)))
    out.append(("caf-flag-huge", caf_file([], flag=0xFFFFFFFF)))
    out.append(("caf-bits0", caf_file([], bits=0)))
    out.append(("caf-chans0", caf_file([], channels=0)))
    out.append(("caf-data-neg1", caf_file([], size_hint=-1)))
    out.append(("caf-data-huge", caf_file([], size_hint=1 << 40)))
    out.append(("caf-alac", caf_file([caf_chunk(b"kuki", bytes(range(24))),
                                      pakt_chunk(1, 4096, 0, 0)],
                                     tag=b"alac", bits=16)))
    out.append(("caf-ima4", caf_file([], tag=b"ima4", bits=16)))
    out.append(("caf-ulaw", caf_file([], tag=b"ulaw", bits=8)))
    return out


# ----------------------------------------------------------------------- rf64
def rf64_file(extra: list[bytes], before: bool = False, fmt: bytes | None = None,
              data: bytes | None = None) -> bytes:
    """RF64 (EBU) container: a separate parser in rf64.c, and it needs ds64."""
    payload = data if data is not None else pcm(48000, 1, 16)
    body = b"WAVE" + chunk(b"ds64", struct.pack("<QQQI", len(payload) + 0x1000,
                                                len(payload), len(payload) // 2, 0))
    if before:
        body += b"".join(extra)
    body += (fmt or wav_fmt(FMT_PCM, 1, 48000, 16))
    if not before:
        body += b"".join(extra)
    body += b"data" + struct.pack("<I", 0xFFFFFFFF) + payload
    return b"RF64" + struct.pack("<I", 0xFFFFFFFF) + body


def rf64_families() -> list[tuple[str, bytes]]:
    out: list[tuple[str, bytes]] = []
    info = chunk(b"LIST", b"INFO" + chunk(b"INAM", b"rf64\0"))
    out.append(("rf64-info", rf64_file([info])))
    out.append(("rf64-bext", rf64_file([chunk(b"bext", b"\x04" * 602)])))
    out.append(("rf64-cart", rf64_file([cart_chunk(2048)])))
    out.append(("rf64-cue-adtl", rf64_file([cue_chunk(3),
                                            adtl_chunk([labl(1, b"a\0"), note(2, b"b\0")])])))
    out.append(("rf64-peak", rf64_file([chunk(b"PEAK", struct.pack("<IIfI", 1, 0, 0.5, 8))])))
    out.append(("rf64-meta-before", rf64_file([info], before=True)))
    out.append(("rf64-ixml", rf64_file([chunk(b"iXML", b"<BWFXML><PROJECT>p</PROJECT></BWFXML>")])))
    out.append(("rf64-empty-ds64",
                b"RF64" + struct.pack("<I", 0xFFFFFFFF) + b"WAVE"
                + chunk(b"ds64", struct.pack("<QQQI", 0, 0, 0, 0))
                + wav_fmt(FMT_PCM, 1, 48000, 16)
                + b"data" + struct.pack("<I", 0xFFFFFFFF) + pcm(48000, 1, 16)))
    return out


# ------------------------------------------------------------------------ w64
def w64_families() -> list[tuple[str, bytes]]:
    """w64 routes chunks by GUID, so metadata chunks need the generic GUID."""
    out: list[tuple[str, bytes]] = []
    fmt = w64_fmt(1, 48000, 16)
    data = pcm(48000, 1, 16)
    info = b"INFO" + chunk(b"INAM", b"w64 title\0") + chunk(b"IART", b"w64 artist\0")
    out.append(("w64-list-info", w64(fmt, data, [(b"LIST", info)])))
    out.append(("w64-bext", w64(fmt, data, [(b"bext", b"\x01" * 602)])))
    out.append(("w64-unknown-guid", w64(fmt, data, [(b"zzzz", b"\x02" * 64)])))
    out.append(("w64-mark", w64(fmt, data, [(b"MARK", mark_chunk(2))])))
    out.append(("w64-cue", w64(fmt, data, [(b"cue ", cue_chunk(2))])))
    out.append(("w64-multi-meta",
                w64(fmt, data, [(b"LIST", info), (b"cart", b"\x03" * 2048),
                                (b"MARK", mark_chunk(1))])))
    return out


# --------------------------------------------- wavlike.c chunks in other files
def smpl_body(loops: int, declared: int | None = None) -> bytes:
    """`smpl`: nine int32s then six int32s per loop (MIDI sample dump)."""
    hdr = struct.pack("<9I", 0, 0, 100000000, 60, 0, 0,
                      loops if declared is None else declared, 0, 0)
    return hdr + b"".join(struct.pack("<6I", i, 0, i * 10, 0, i * 10, 0)
                          for i in range(loops))


def inst_body() -> bytes:
    return (bytes([60, 0, 0x7F, 0, 0x7F, 0, 0x7F])
            + struct.pack("<hh", 0, 0x0102) * 3)


def wavlike_cross() -> list[tuple[str, bytes]]:
    """wavlike.c parses cart/bext/smpl/cue for every RIFF-ish container, but the
    call sites live in each format file, so each format needs its own seed."""
    items = [
        (b"cart", "cart", cart_chunk(2048)),
        (b"bext", "bext", chunk(b"bext", b"\x05" * 602)),
        (b"smpl", "smpl", chunk(b"smpl", smpl_body(2))),
        (b"PEAK", "PEAK", chunk(b"PEAK", struct.pack("<IIfI", 1, 0, 0.5, 8))),
        (b"inst", "inst", chunk(b"inst", inst_body())),
        (b"cue ", "cueadtl", cue_chunk(2)
         + adtl_chunk([labl(1, b"x\0"), ltxt(2, 4, b"y\0")])),
    ]
    out: list[tuple[str, bytes]] = []
    for tag, name, body in items:
        out.append((f"aiff-{name}", aiff_meta([body])))
        out.append((f"w64-{name}", w64(w64_fmt(1, 48000, 16), pcm(48000, 1, 16),
                                       [(tag, body)])))
        out.append((f"rf64-{name}", rf64_file([body])))
    return out


# ------------------------------------------------------------------- limits
def limit_families() -> list[tuple[str, bytes]]:
    """Counts and sizes at (and past) the parser's own limits."""
    out: list[tuple[str, bytes]] = []
    out.append(("wav-cue-500", wav_meta([cue_chunk(500)])))
    out.append(("wav-cue-lying-max", wav_meta([cue_chunk(2, declared=0xFFFFFFFF)])))
    out.append(("wav-adtl-300",
                wav_meta([cue_chunk(1),
                          adtl_chunk([labl(1, b"e%d\0" % i) for i in range(300)])])))
    out.append(("wav-adtl-orphan", wav_meta([adtl_chunk([labl(99, b"ghost\0")])])))
    out.append(("wav-adtl-before-cue",
                wav_meta([adtl_chunk([note(1, b"n\0")]), cue_chunk(1)])))
    out.append(("wav-smpl-100", wav_meta([chunk(b"smpl", smpl_body(100))])))
    out.append(("wav-smpl-lying", wav_meta([chunk(b"smpl", smpl_body(1, declared=99))])))
    out.append(("wav-smpl-short", wav_meta([chunk(b"smpl", struct.pack("<4I", 0, 0, 0, 0))])))
    out.append(("wav-info-50",
                wav_meta([chunk(b"LIST", b"INFO" + b"".join(
                    chunk(b"I%d%d%d" % (i // 10, i % 10, 0), b"v\0") for i in range(50)))])))
    out.append(("wav-bext-700", wav_meta([chunk(b"bext", b"\x06" * 700)])))
    out.append(("wav-bext-timecode",
                wav_meta([chunk(b"bext", b"desc\0" * 8 + b"\0" * 32 + b"\0" * 32
                                + b"\x01\x02" * 4 + struct.pack("<Q", 1 << 40))])))
    for delta in (-4, -1, 1, 4):
        out.append((f"wav-size{delta:+d}",
                    wav_meta([off_chunk(b"cue ", cue_chunk(1)[8:], delta)])))
    out.append(("wav-list-adtl-empty", wav_meta([adtl_chunk([])])))
    out.append(("aiff-mark-lying-size",
                aiff_meta([be_chunk(b"MARK", mark_chunk(1)[8:], size=0xFFFFFFF)])))
    out.append(("wav-cart-max", wav_meta([cart_chunk(4096, fill=b"\x20")])))
    return out


def variants() -> list[tuple[str, bytes]]:
    return (wav_families() + aiff_families() + caf_families()
            + rf64_families() + w64_families()
            + wavlike_cross() + limit_families())


def main() -> int:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="directory to write the seeds to")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.sd2"):
        stale.unlink()

    seen: dict[str, str] = {}
    written = 0
    for name, data in variants():
        digest = hashlib.md5(data).hexdigest()
        if digest in seen:                     # the matrix overlaps on purpose
            continue
        seen[digest] = name
        (out / f"{name}.sd2").write_bytes(data)
        written += 1
    print(f"wrote {written} seed(s) to {out} ({len(seen)} unique payloads)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
