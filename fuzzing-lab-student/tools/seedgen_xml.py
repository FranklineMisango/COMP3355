#!/usr/bin/env python3
"""Generate encoding-aware XML seeds for the XML lab targets.

Why this exists
---------------
Both XML targets read the *whole file* as an XML document (tinyxml2's harness
writes the bytes to /tmp and calls LoadFile; pugixml's calls load_buffer), and
both sniff the encoding before parsing:

    tinyxml2  XMLDocument::Identify() + XMLUtil::ConvertUTF32ToUTF8 + GetCharacterRef
    pugixml   guess_buffer_encoding() + get_strconv_pcdata/attribute + strconv_cdata

A corpus made only of ASCII/UTF-8 files never enters those paths, which is
exactly where the remaining reachable branch arms of both targets live. This
generator crosses the document matrix with the encodings the parsers actually
sniff: UTF-8, UTF-16LE/BE and UTF-32LE/BE with a BOM, plus a mismatched XML
declaration.

    python3 tools/seedgen_xml.py --out work/tinyxml2/gen --encoding all
    python3 tools/seedgen_xml.py --out work/pugixml/gen  --encoding all

Files are named by document label and encoding, so a per-seed coverage report
(./tools/seed_coverage.sh <slug> <dir> --per-seed) stays readable.
"""

from __future__ import annotations

import argparse
from pathlib import Path

# (label, document text). Kept small on purpose: a minimal document that walks
# one path is worth more than a big one that walks many at once, because the
# evaluator unions whatever we submit.
DOCUMENTS: list[tuple[str, str]] = [
    ("minimal", "<r/>"),
    ("nested", "<r><a><b><c>text</c></b></a></r>"),
    ("attributes", '<r a="1" b="two" c=""/>'),
    ("attribute-specials", '<r a="&amp;&lt;&gt;&quot;&apos;" b="&#65;"/>'),
    ("text-entities", "<r>&amp;&lt;&gt;&apos;&quot;</r>"),
    ("charref-dec", "<r>&#65;&#x41;&#10;&#9;</r>"),
    ("charref-high", "<r>&#x1F600;&#128512;</r>"),
    ("charref-invalid", "<r>&#xFFFFFFFF;&#0;&#xD800;&#x110000;</r>"),
    ("charref-malformed", "<r>&#;&#x;&#xZZ;</r>"),
    ("cdata", "<r><![CDATA[<not> &markup; ]]></r>"),
    ("cdata-unterminated", "<r><![CDATA[oops</r>"),
    ("comment", "<r><!-- a comment --></r>"),
    ("comment-unterminated", "<r><!-- oops</r>"),
    ("pi", '<?pi data?><r/>'),
    ("decl-utf8", '<?xml version="1.0" encoding="UTF-8"?><r>\u00e9</r>'),
    ("decl-utf16", '<?xml version="1.0" encoding="UTF-16"?><r>\u00e9</r>'),
    ("decl-wrong", '<?xml version="1.0" encoding="ISO-8859-1"?><r>\u00e9</r>'),
    ("doctype", '<!DOCTYPE r [<!ELEMENT r (#PCDATA)>]><r>x</r>'),
    ("doctype-entity", '<!DOCTYPE r [<!ENTITY e "v">]><r>&e;</r>'),
    ("internal-subset-broken", "<!DOCTYPE r [<!ENTITY e><r>&e;</r>"),
    ("namespace", '<r xmlns:a="urn:x"><a:c a:d="1"/></r>'),
    ("xml-lang", '<r xml:lang="en">x</r>'),
    ("mixed-content", "<r>t1<a/>t2<b/>t3</r>"),
    ("text-newlines", "<r>a\r\nb\rc\nd</r>"),
    ("text-latin1-bytes", "<r>caf\u00e9 na\u00efve</r>"),
    ("bad-unclosed", "<r><a></r>"),
    ("bad-attribute", "<r a=1/>"),
    ("bad-pi", "<?xml version='1.0'<r/>"),
    ("empty", ""),
]

ENCODINGS = ["utf-8", "utf-16-le", "utf-16-be", "utf-32-le", "utf-32-be"]
BOMS = {
    "utf-8": b"\xef\xbb\xbf",
    "utf-16-le": b"\xff\xfe",
    "utf-16-be": b"\xfe\xff",
    "utf-32-le": b"\xff\xfe\x00\x00",
    "utf-32-be": b"\x00\x00\xfe\xff",
}


def encode(text: str, encoding: str, bom: bool) -> bytes:
    try:
        payload = text.encode(encoding)
    except UnicodeEncodeError:
        # Lone surrogates cannot be encoded; fall back to replacement so the
        # file still exercises the decoder.
        payload = text.encode(encoding, errors="replace")
    return (BOMS[encoding] if bom else b"") + payload


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="work/xml-gen", help="output directory")
    parser.add_argument("--encoding", default="all", choices=["all", "utf-8"] + ENCODINGS)
    parser.add_argument("--no-bom", action="store_true", help="omit the byte-order mark")
    args = parser.parse_args(argv)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.xml"):
        stale.unlink()

    encodings = ENCODINGS if args.encoding == "all" else [args.encoding]
    written = 0
    for encoding in encodings:
        for label, text in DOCUMENTS:
            for bom in ([False, True] if not args.no_bom else [False]):
                data = encode(text, encoding, bom)
                suffix = "-bom" if bom else ""
                (out / f"{label}--{encoding}{suffix}.xml").write_bytes(data)
                written += 1

    total = sum(f.stat().st_size for f in out.glob("*.xml"))
    print(f"wrote {written} seed(s) into {out} ({total} bytes, "
          f"{len(DOCUMENTS)} documents x {len(encodings)} encoding(s))")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
