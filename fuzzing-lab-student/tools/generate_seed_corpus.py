#!/usr/bin/env python3
"""Generate preliminary seed files for every fuzzing-lab target.

The files are deliberately small, valid, and deterministic. They give the
website and the evaluator stable test inputs while the real OSS-Fuzz target
binaries are still being integrated.
"""

from __future__ import annotations

import json
import math
import subprocess
import sys
import wave
from pathlib import Path

from PIL import Image


ROOT = Path(__file__).resolve().parent.parent
TARGETS = ROOT / "targets"


def _write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


def _json_seeds() -> None:
    out = TARGETS / "cjson" / "seeds"
    first = json.dumps(
        {
            "name": "fuzz-lab",
            "enabled": True,
            "count": 3,
            "ratio": 0.5,
            "tags": ["a", "b", "c"],
            "nested": {"level": {"value": None}},
        }
    ).encode()
    second = b'[{"id":1,"ok":true},{"id":2,"ok":false},[],{},"text",3.25,-4]'
    # cjson_read_fuzzer expects four config bytes followed by a NUL-terminated
    # JSON document.
    _write(out / "seed-001.json", b"0000" + first + b"\0")
    _write(out / "seed-002.json", b"1111" + second + b"\0")

    # A wider corpus: the harness takes four configuration bytes ('0'/'1' for
    # minify / require-termination / formatted / buffered) followed by a
    # NUL-terminated JSON document, so every seed exercises a different corner
    # of the parser *and* of the printer.
    corpus = {
        "seed-003-array": b"0101" + json.dumps(list(range(64))).encode() + b"\0",
        "seed-004-strings": b"1010" + json.dumps(
            {
                "escapes": "a\"b\\c\n\t\u00e9",
                "unicode": "日本語 ✓",
                "empty": "",
                "nul": "x\u0000y",
            },
            ensure_ascii=False,
        ).encode("utf-8") + b"\0",
        "seed-005-numbers": b"0110" + json.dumps(
            {
                "zero": 0,
                "negative": -17,
                "float": 3.14159,
                "exponent": 6.02e23,
                "small": 1e-9,
                "null": None,
            }
        ).encode() + b"\0",
        "seed-006-empty": b"0100{}[][\"\"]\0",
        "seed-007-nested": b"0011" + json.dumps(
            {"a": [{"b": [{"c": [1, [2, [3, [4]]]]}]}]}
        ).encode() + b"\0",
        "seed-008-truncated": b"1111" + first[: max(1, len(first) // 3)] + b"\0",
        "seed-009-bom": b"0001" + b"\xef\xbb\xbf" + b'{"bom": true}' + b"\0",
        "seed-010-big": b"0111" + b"[" + b",".join(
            b'{"k":%d}' % index for index in range(200)
        ) + b"]" + b"\0",
    }
    for name, payload in corpus.items():
        _write(out / f"{name}.json", payload)


def _gif_seeds() -> None:
    out = TARGETS / "giflib" / "seeds"
    palette = [(i % 256, (i * 7) % 256, (i * 13) % 256) for i in range(256)]
    image = Image.new("P", (8, 8))
    image.putpalette([v for rgb in palette for v in rgb])
    for y in range(8):
        for x in range(8):
            image.putpixel((x, y), (x + y) % 256)
    image.save(out / "seed-001.gif", format="GIF")

    frames = []
    for phase in range(3):
        frame = Image.new("P", (16, 16))
        frame.putpalette([v for rgb in palette for v in rgb])
        for y in range(16):
            for x in range(16):
                frame.putpixel((x, y), ((x + y + phase * 3) % 256))
        frames.append(frame)
    frames[0].save(
        out / "seed-002-animated.gif",
        format="GIF",
        save_all=True,
        append_images=frames[1:],
        duration=100,
        loop=0,
    )

    # More shapes for the decoder: a single pixel, a big interlaced image, a
    # transparent-palette image, and a file that stops in the middle of the
    # pixel data (decoders must cope with truncated streams).
    tiny = Image.new("P", (1, 1))
    tiny.putpalette([v for rgb in palette for v in rgb])
    tiny.save(out / "seed-003-1x1.gif", format="GIF")

    wide = Image.new("P", (64, 64))
    wide.putpalette([v for rgb in palette for v in rgb])
    for y in range(64):
        for x in range(64):
            wide.putpixel((x, y), (x * y) % 256)
    wide.save(out / "seed-004-64x64.gif", format="GIF", interlace=True)

    transparent = Image.new("P", (8, 8))
    transparent.putpalette([v for rgb in palette for v in rgb])
    for y in range(8):
        for x in range(8):
            transparent.putpixel((x, y), 0 if (x + y) % 3 else 1)
    transparent.save(out / "seed-005-transparent.gif", format="GIF", transparency=1)

    truncated = (out / "seed-002-animated.gif").read_bytes()
    _write(out / "seed-006-truncated.gif", truncated[: max(1, len(truncated) // 2)])


def _jpeg_seeds() -> None:
    out = TARGETS / "libjpeg-turbo" / "seeds"
    base = Image.new("RGB", (16, 16), (210, 60, 30))
    for y in range(16):
        for x in range(16):
            base.putpixel((x, y), (x * 13 % 256, y * 17 % 256, (x + y) % 256))
    # cjpeg_fuzzer wraps cjpeg, which compresses BMP, GIF, PPM, PNG, or Targa
    # input files into JPEG output. Targa and BMP are used here.
    base.save(out / "seed-001.tga", format="TGA")
    base.save(out / "seed-002.bmp", format="BMP")

    # cjpeg accepts BMP/GIF/PPM/PNG/Targa: cover more of the loaders and the
    # encoder, including a one-pixel image and a greyscale-looking one.
    one = Image.new("RGB", (1, 1), (255, 255, 255))
    one.save(out / "seed-003-1x1.bmp", format="BMP")
    grey = Image.new("RGB", (32, 32))
    for y in range(32):
        for x in range(32):
            level = (x * 8) % 256
            grey.putpixel((x, y), (level, level, level))
    grey.save(out / "seed-004-grey.bmp", format="BMP")
    grey.save(out / "seed-005.ppm", format="PPM")
    grey.save(out / "seed-006.png", format="PNG")


def _sndfile_seeds() -> None:
    out = TARGETS / "libsndfile" / "seeds"
    rate = 8000
    with wave.open(str(out / "seed-001.wav"), "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(rate)
        wav.writeframes(
            b"".join(
                int(12000 * math.sin(2 * math.pi * 440 * i / rate)).to_bytes(
                    2, "little", signed=True
                )
                for i in range(rate // 4)
            )
        )
    with wave.open(str(out / "seed-002-stereo.wav"), "wb") as wav:
        wav.setnchannels(2)
        wav.setsampwidth(1)
        wav.setframerate(rate)
        samples = bytearray()
        for i in range(rate // 8):
            left = int(80 * math.sin(2 * math.pi * 330 * i / rate))
            right = int(80 * math.sin(2 * math.pi * 660 * i / rate))
            samples += bytes([left & 0xFF, right & 0xFF])
        wav.writeframes(bytes(samples))

    # 8-bit mono, 24-bit stereo and an empty-data file: the loaders take
    # different paths for each sample width.
    with wave.open(str(out / "seed-003-8bit.wav"), "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(1)
        wav.setframerate(22050)
        wav.writeframes(bytes(((i * 5) % 256) for i in range(2048)))
    with wave.open(str(out / "seed-004-24bit.wav"), "wb") as wav:
        wav.setnchannels(2)
        wav.setsampwidth(3)
        wav.setframerate(48000)
        samples = bytearray()
        for i in range(2048):
            value = (i * 37) % 0xFFFFFF
            samples += value.to_bytes(3, "little")
        wav.writeframes(bytes(samples))
    with wave.open(str(out / "seed-005-empty.wav"), "wb") as wav:
        wav.setnchannels(1)
        wav.setsampwidth(2)
        wav.setframerate(8000)
        wav.writeframes(b"")


def _i420_size(width: int, height: int) -> int:
    return width * height + 2 * ((width + 1) // 2) * ((height + 1) // 2)


def _vpx_enc_seed(width: int, height: int, config_byte: int) -> bytes:
    # vpx_enc_fuzzer.cc reserves a 32-byte header and then reads I420 planes.
    header = bytearray(32)
    header[0] = config_byte
    header[1:5] = width.to_bytes(4, "little")
    header[5:9] = height.to_bytes(4, "little")
    frame = bytearray(_i420_size(width, height))
    for i, _ in enumerate(frame):
        frame[i] = (i * 7 + width) & 0xFF
    return bytes(header) + bytes(frame)


def _vpx_seeds() -> None:
    out = TARGETS / "libvpx" / "seeds"
    _write(out / "seed-001-16x16.raw", _vpx_enc_seed(16, 16, config_byte=0x04))
    _write(out / "seed-002-64x48.raw", _vpx_enc_seed(64, 48, config_byte=0x05))
    _write(out / "seed-003-32x32.raw", _vpx_enc_seed(32, 32, config_byte=0x02))
    _write(out / "seed-004-128x96.raw", _vpx_enc_seed(128, 96, config_byte=0x00))
    _write(out / "seed-005-header-only.raw", _vpx_enc_seed(16, 16, config_byte=0x04)[:32])


def _webp_seeds() -> None:
    out = TARGETS / "libwebp" / "seeds"
    image = Image.new("RGB", (32, 32))
    for y in range(32):
        for x in range(32):
            image.putpixel((x, y), (x * 8 % 256, y * 8 % 256, (x ^ y) % 256))
    image.save(out / "seed-001-lossless.webp", format="WEBP", lossless=True)
    image.save(out / "seed-002-lossy.webp", format="WEBP", quality=80)

    small = Image.new("RGB", (3, 3), (10, 200, 30))
    small.save(out / "seed-003-small-lossless.webp", format="WEBP", lossless=True)
    big = Image.new("RGB", (96, 64))
    for y in range(64):
        for x in range(96):
            big.putpixel((x, y), ((x * 3) % 256, (y * 5) % 256, 128))
    big.save(out / "seed-004-96x64.webp", format="WEBP", quality=60)
    rgba = Image.new("RGBA", (16, 16))
    for y in range(16):
        for x in range(16):
            rgba.putpixel((x, y), (x * 16, y * 16, 64, 255 - x * 16))
    rgba.save(out / "seed-005-alpha.webp", format="WEBP", lossless=True)


def _mp3_seed() -> None:
    out = TARGETS / "mpg123" / "seeds"
    target = out / "seed-001.mp3"
    if target.exists():
        return
    result = subprocess.run(
        [
            "ffmpeg",
            "-hide_banner",
            "-loglevel",
            "error",
            "-y",
            "-f",
            "lavfi",
            "-i",
            "anullsrc=r=44100:cl=mono",
            "-t",
            "0.2",
            "-codec:a",
            "libmp3lame",
            "-q:a",
            "9",
            str(target),
        ],
        capture_output=True,
    )
    if result.returncode != 0:
        sys.exit("ffmpeg is required to generate the mpg123 seed: " + result.stderr.decode())
    # A truncated stream and a header-only stream: the decoder has to cope with
    # both, and they take different paths through the layer code.
    data = target.read_bytes()
    _write(out / "seed-002-truncated.mp3", data[: max(1, len(data) // 2)])
    _write(out / "seed-003-header-only.mp3", data[:4])


def _muparser_seed(expression: bytes) -> bytes:
    expr_len = len(expression)
    body = bytearray(2 + expr_len * 2)
    body[0] = 0x00  # no extra parser configuration
    body[1] = 0x00
    body[2 : 2 + expr_len] = expression
    for i in range(expr_len):
        body[2 + expr_len + i] = 0x20 + (i % 10)  # harmless custom characters
    return bytes(body)


def _muparser_seeds() -> None:
    out = TARGETS / "muparser" / "seeds"
    _write(out / "seed-001.bin", _muparser_seed(b"1+2*3"))
    _write(out / "seed-002.bin", _muparser_seed(b"sin(v1)+f1(4)/c1"))
    # Operators the parser has to fold, plus the classic undefined corners:
    # division by zero, the square root of a negative number and an overflow.
    _write(out / "seed-003-division.bin", _muparser_seed(b"1/(2-2)"))
    _write(out / "seed-004-sqrt.bin", _muparser_seed(b"sqrt(-4)+ln(0)"))
    _write(out / "seed-005-overflow.bin", _muparser_seed(b"exp(1000)*exp(1000)"))
    _write(out / "seed-006-long.bin", _muparser_seed(b"+" .join(
        [b"1"] * 400
    )))
    _write(out / "seed-007-nested.bin", _muparser_seed(b"(" * 64 + b"1" + b")" * 64))
    _write(out / "seed-008-pow.bin", _muparser_seed(b"2^3^4-(-8)^0.5"))


def _xml_seeds() -> None:
    simple = b"""<?xml version="1.0"?>
<catalog owner="fuzz-lab">
  <book id="1"><title>Fuzzing</title><price>1.5</price></book>
  <book id="2"><title>Coverage</title><price>2.0</price></book>
</catalog>
"""
    _write(TARGETS / "pugixml" / "seeds" / "seed-001.xml", simple)
    _write(TARGETS / "tinyxml2" / "seeds" / "seed-001.xml", simple)

    deep = bytearray(b'<?xml version="1.0"?><root a="1" b="2">')
    for _ in range(20):
        deep += b"<node attr='x'><leaf>text</leaf></node>"
    deep += b"</root>"
    _write(TARGETS / "pugixml" / "seeds" / "seed-002-deep.xml", bytes(deep))
    _write(TARGETS / "tinyxml2" / "seeds" / "seed-002-deep.xml", bytes(deep))

    # Entities, CDATA, comments, namespaces, attributes with quotes, and a
    # document that is cut off in the middle of a tag.
    features = b"""<?xml version="1.0" encoding="UTF-8"?>
<!-- a comment --><?pi target?>
<ns:root xmlns:ns="urn:lab" ns:attr="a &amp; b &lt;c&gt;">
  <![CDATA[raw <not> & parsed]]>
  <self-closing/>
  <nested><nested><nested>deep</nested></nested></nested>
  <text xml:space="preserve">  spaced  </text>
</ns:root>
"""
    _write(TARGETS / "pugixml" / "seeds" / "seed-003-features.xml", features)
    _write(TARGETS / "tinyxml2" / "seeds" / "seed-003-features.xml", features)

    attributes = b"<r>" + b"".join(
        b'<i a="%d" b="x%d" c="%d"/>' % (index, index, index * 7) for index in range(64)
    ) + b"</r>"
    _write(TARGETS / "pugixml" / "seeds" / "seed-004-attributes.xml", attributes)
    _write(TARGETS / "tinyxml2" / "seeds" / "seed-004-attributes.xml", attributes)

    broken = b'<?xml version="1.0"?><root><unclosed attr="1"><child>text'
    _write(TARGETS / "pugixml" / "seeds" / "seed-005-broken.xml", broken)
    _write(TARGETS / "tinyxml2" / "seeds" / "seed-005-broken.xml", broken)

    entities = b'<!DOCTYPE r [<!ENTITY a "aaaa">]><r>&a;&a;&a;</r>'
    _write(TARGETS / "pugixml" / "seeds" / "seed-006-entities.xml", entities)
    _write(TARGETS / "tinyxml2" / "seeds" / "seed-006-entities.xml", entities)


def sync_manifests() -> None:
    """Keep every manifest's `preliminary_seeds` list in step with seeds/.

    The list drives the sample run that produces each target's coverage
    baseline, the student handout and `tools/validate_seed_corpus.py`, so it
    has to mention every file this generator writes — and nothing else.
    """
    for manifest_path in sorted(TARGETS.glob("*/manifest.json")):
        manifest = json.loads(manifest_path.read_text())
        slug = manifest["slug"]
        seeds = sorted(
            f"seeds/{path.name}"
            for path in (TARGETS / slug / "seeds").iterdir()
            if path.is_file()
        )
        if not seeds:
            continue
        if manifest.get("preliminary_seeds") != seeds:
            manifest["preliminary_seeds"] = seeds
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
            print(f"manifest: {slug} now lists {len(seeds)} seeds")


def main() -> None:
    _json_seeds()
    _gif_seeds()
    _jpeg_seeds()
    _sndfile_seeds()
    _vpx_seeds()
    _webp_seeds()
    _mp3_seed()
    _muparser_seeds()
    _xml_seeds()
    sync_manifests()
    print("Generated preliminary seed files under targets/*/seeds/")


if __name__ == "__main__":
    main()
