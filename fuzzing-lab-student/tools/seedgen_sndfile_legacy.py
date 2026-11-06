#!/usr/bin/env python3
"""Generate legacy-format audio seeds for the libsndfile lab target.

Why this exists
---------------
`tools/seedgen_sndfile.py` builds the modern half of the corpus with real
encoders (flac, oggenc, opusenc, sox -> WAV/AIFF/AU/CAF/VOC/W64/RF64/MP3).
Everything else libsndfile can read has no encoder on the box and is never
produced by mutating a WAV header, because `sndfile_fuzzer` sniffs the container
from the first bytes and only then enters one reader. The modules below therefore
stay at zero coverage no matter how long a campaign runs from a PCM-only corpus:

    paf.c    Paris Audio File        magic " paf" / "fap ", 2048-byte header
    svx.c    IFF 8SVX / 16SV         FORM + VHDR + BODY chunks
    nist.c   NIST SPHERE             "NIST_1A" ASCII header, 1024 bytes
    avr.c    Atari AVR               "2BIT" + fixed 128-byte header
    pvf.c    Portland VC/Voice File  "PVF1" + one ASCII line
    htk.c    HTK waveform            12-byte big-endian header
    ircam.c  IRCAM SoundFile         VAX-ordered magic + float rate

Each writer emits the header exactly as the reader parses it, including the
quirks the readers rely on (PAF's fixed 2048-byte offset, HTK's
`2 * sample_count + 12 == filelength` check, AVR's 128-byte header, NIST's
"key -i value" ASCII fields), plus deliberately damaged variants - truncated
body, zero frames, unknown codec ids - so the error arms of those readers are
covered too.

    python3 tools/seedgen_sndfile_legacy.py --out work/libsndfile/gen-legacy
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path


# ---------------------------------------------------------------------------
# Signal sources: deterministic, distinct in statistics, and short.
# ---------------------------------------------------------------------------
def pcm16(n: int, step: int = 7, amp: int = 8000, channels: int = 1) -> bytes:
    out = bytearray()
    for i in range(n):
        v = int(amp * ((i * step) % 200 - 100) / 100)
        for _ in range(channels):
            out += struct.pack("<h", v)
    return bytes(out)


def pcm16_to_s8(data: bytes) -> bytes:
    """Take the high byte of every little-endian 16-bit sample."""
    return bytes(data[1::2])


def pcm16_to_be(data: bytes) -> bytes:
    out = bytearray(data)
    out[0::2], out[1::2] = data[1::2], data[0::2]
    return bytes(out)


def pcm16_to_24le(data: bytes) -> bytes:
    out = bytearray()
    for i in range(0, len(data), 2):
        v = struct.unpack("<h", data[i:i + 2])[0]
        out += struct.pack("<i", v << 8)[:3]
    return bytes(out)


# ---------------------------------------------------------------------------
# Container writers. Each returns the bytes of one seed file.
# ---------------------------------------------------------------------------
def paf(body: bytes, rate: int, channels: int, bits: int, little: bool = False,
        version: int = 0, source: int = 1) -> bytes:
    """paf.c: magic, then six u32 in the stated endianness, data at offset 2048."""
    fmt = {16: 0, 24: 1, 8: 2}[bits]
    end = "<" if little else ">"
    magic = b"fap " if little else b" paf"
    hdr = magic + struct.pack(end + "6I", version, 1 if little else 0, rate,
                              fmt, channels, source)
    return hdr.ljust(2048, b"\0") + body


def svx(body: bytes, rate: int, bits: int = 8, name: bytes | None = None,
        anno: bytes | None = None, compression: int = 0) -> bytes:
    """svx.c: FORM/8SVX or FORM/16SV carrying a VHDR chunk and a BODY chunk."""
    vhdr = struct.pack(">IIII", len(body) // (bits // 8), 0, 0, rate)
    vhdr += struct.pack(">BB", 1, compression)
    vhdr += struct.pack(">I", 0x10000)
    chunks = b"VHDR" + struct.pack(">I", len(vhdr)) + vhdr
    if name is not None:
        chunks += b"NAME" + struct.pack(">I", len(name)) + name
    if anno is not None:
        chunks += b"ANNO" + struct.pack(">I", len(anno)) + anno
    chunks += b"BODY" + struct.pack(">I", len(body)) + body
    form = (b"16SV" if bits == 16 else b"8SVX") + chunks
    return b"FORM" + struct.pack(">I", len(form)) + form


def nist(body: bytes, rate: int, channels: int, bits: int,
         coding: str = "pcm", byte_format: str = "01") -> bytes:
    """nist.c: 1024-byte ASCII header with "key -i value" fields, data at 1024."""
    fields = ["NIST_1A\n", "   1024\n", f"channel_count -i {channels}\n",
              f"sample_rate -i {rate}\n"]
    if coding == "pcm":
        fields += [f"sample_n_bytes -i {bits // 8}\n",
                   f"sample_sig_bits -i {bits}\n",
                   "sample_coding -s3 pcm\n",
                   f"sample_byte_format -s{len(byte_format)} {byte_format}\n"]
    else:
        fields += ["sample_n_bytes -s1 1\n",
                   f"sample_coding -s{len(coding)} {coding}\n"]
    fields.append("end_head\n")
    return "".join(fields).encode().ljust(1024, b" ") + body


def avr(body: bytes, rate: int, channels: int, bits: int,
        signed: bool = True) -> bytes:
    """avr.c: "2BIT" + name[8] + big-endian shorts/longs, 128-byte header."""
    frames = len(body) // ((bits // 8) * channels)
    hdr = b"2BIT" + b"seed\0\0\0\0"
    hdr += struct.pack(">5H", 0 if channels == 2 else 1, bits,
                       1 if signed else 0, 0, 0)
    hdr += struct.pack(">4I", rate, frames, 0, 0)
    hdr += struct.pack(">3H", 0, 0, 0)
    hdr += b"\0" * 20 + b"\0" * 64
    return hdr.ljust(128, b"\0") + body


def pvf(body: bytes, rate: int, channels: int, bits: int) -> bytes:
    """pvf.c: "PVF1", one pad byte, then "channels rate bits\\n", big-endian PCM."""
    return b"PVF1" + b"\n" + f"{channels} {rate} {bits}\n".encode() + body


def htk(body: bytes, rate: int) -> bytes:
    """htk.c: BE sample count, sample period, then sample size/kind as one u32."""
    count = len(body) // 2
    period = max(1, 10_000_000 // rate)
    return struct.pack(">II", count, period) + struct.pack(">HH", 2, 0) + body


def ircam(body: bytes, rate: int, channels: int, code: int = 0x00020000) -> bytes:
    """ircam.c: VAX-ordered magic, float sample rate, channel count, code."""
    return (bytes([0x64, 0xA3, 0x02, 0x00]) + struct.pack(">f", float(rate))
            + struct.pack(">I", channels) + struct.pack(">I", code) + body)


def seeds() -> dict[str, bytes]:
    """Every (label, bytes) pair the generator writes."""
    out: dict[str, bytes] = {}

    mono = pcm16(400)
    stereo = pcm16(200, channels=2)
    tiny = b"\x01\x00"
    s8 = pcm16_to_s8(mono)
    be16 = pcm16_to_be(mono)
    p24 = pcm16_to_24le(mono)

    # -- PAF: both endiannesses, all three sample widths, bad metadata ------
    for tag, body, bits in [("16", be16, 16), ("24", p24, 24), ("8", s8, 8)]:
        out[f"paf--be{tag}"] = paf(body, 8000, 1, bits)
        out[f"paf--le{tag}"] = paf(pcm16_to_be(mono) if bits == 16 else body,
                                   8000, 1, bits, little=True)
    out["paf--stereo"] = paf(pcm16_to_be(stereo), 8000, 2, 16)
    out["paf--bad-version"] = paf(be16, 8000, 1, 16, version=1)
    out["paf--bad-channels"] = paf(be16, 8000, 0, 16)
    out["paf--short"] = paf(be16, 8000, 1, 16)[:100]
    out["paf--empty"] = paf(b"", 8000, 1, 16)

    # -- SVX: 8SVX and 16SV, optional NAME/ANNO chunks, compression flag ----
    out["svx--8svx"] = svx(s8, 8000, 8)
    out["svx--16sv"] = svx(be16, 8000, 16)
    out["svx--name"] = svx(s8, 8000, 8, name=b"seed-file")
    out["svx--anno"] = svx(s8, 8000, 8, anno=b"a comment")
    out["svx--name-anno"] = svx(s8, 11025, 8, name=b"n", anno=b"a" * 40)
    out["svx--fibonacci"] = svx(s8, 8000, 8, compression=1)
    out["svx--empty-body"] = svx(b"", 8000, 8)
    out["svx--truncated"] = svx(s8, 8000, 8)[:60]

    # -- NIST SPHERE: pcm/alaw/ulaw codings, both byte formats -------------
    out["nist--pcm16-le"] = nist(pcm16(200), 8000, 1, 16, byte_format="01")
    out["nist--pcm16-be"] = nist(pcm16_to_be(pcm16(200)), 8000, 1, 16,
                                 byte_format="10")
    out["nist--pcm8"] = nist(pcm16_to_s8(pcm16(200)), 8000, 1, 8,
                             byte_format="1")
    out["nist--pcm32"] = nist(pcm16(200) * 2, 8000, 1, 32, byte_format="01")
    out["nist--alaw"] = nist(b"\xd5" * 300, 8000, 1, 8, coding="alaw")
    out["nist--ulaw"] = nist(b"\x7f" * 300, 8000, 1, 8, coding="ulaw")
    out["nist--stereo"] = nist(pcm16(200, channels=2), 8000, 2, 16)
    out["nist--bad-coding"] = nist(b"\0" * 100, 8000, 1, 8, coding="bogus")

    # -- AVR: signed/unsigned, 8/16 bit, mono/stereo ------------------------
    out["avr--8-unsigned"] = avr(pcm16_to_s8(mono), 8000, 1, 8, signed=False)
    out["avr--8-signed"] = avr(pcm16_to_s8(mono), 8000, 1, 8)
    out["avr--16-signed"] = avr(be16, 8000, 1, 16)
    out["avr--16-stereo"] = avr(pcm16_to_be(stereo), 8000, 2, 16)
    out["avr--zero-frames"] = avr(b"", 8000, 1, 16)
    out["avr--truncated"] = avr(be16, 8000, 1, 16)[:80]

    # -- PVF: three bit widths, stereo, bad header --------------------------
    out["pvf--8"] = pvf(s8, 8000, 1, 8)
    out["pvf--16"] = pvf(be16, 8000, 1, 16)
    out["pvf--32"] = pvf(pcm16_to_be(mono) * 2, 8000, 1, 32)
    out["pvf--stereo"] = pvf(pcm16_to_be(stereo), 8000, 2, 16)
    out["pvf--bad-bits"] = pvf(be16, 8000, 1, 12)

    # -- HTK: period derived from the rate, plus a length-mismatch variant --
    out["htk--8k"] = htk(be16, 8000)
    out["htk--16k"] = htk(be16, 16000)
    out["htk--tiny"] = htk(tiny, 8000)
    out["htk--bad-length"] = htk(be16, 8000)[:-4]

    # -- IRCAM: 16-bit and float codes, mono and stereo ---------------------
    out["ircam--16"] = ircam(be16, 8000, 1, 0x00020000)
    out["ircam--float"] = ircam(be16, 8000, 1, 0x00040000)
    out["ircam--stereo"] = ircam(pcm16_to_be(stereo), 8000, 2, 0x00020000)
    out["ircam--bad-code"] = ircam(be16, 8000, 1, 0x00FF0000)

    # Every seed must be non-empty: the packer rejects zero-length files and a
    # 0-byte file is never a valid harness input anyway.
    return {name: data for name, data in out.items() if data}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path,
                        help="directory to write the legacy-format seeds into")
    args = parser.parse_args()

    out = args.out
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.iterdir():
        if stale.is_file():
            stale.unlink()

    written = 0
    for name, data in seeds().items():
        (out / f"{name}.audio").write_bytes(data)
        written += 1
    total = sum(f.stat().st_size for f in out.iterdir() if f.is_file())
    print(f"wrote {written} seed(s) into {out} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
