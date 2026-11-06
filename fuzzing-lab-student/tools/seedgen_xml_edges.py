#!/usr/bin/env python3
"""Generate parser edge-case XML seeds for the two XML lab targets.

Why this exists
---------------
`tools/seedgen_xml.py` covers *well-formed* documents across encodings. The
branch arms that a campaign still misses after that are the ones behind
deliberately malformed input: an end tag cut short by EOF, a start tag whose
attribute value never closes, a DOCTYPE with an internal subset that does not
balance, a CDATA section that runs off the end, a processing instruction
without '?'. Those inputs are practically impossible for a mutational fuzzer to
keep "almost valid" for long enough to walk the whole failure path, but they are
trivial to emit on purpose.

Both harnesses are exercised:
    pugixml   load_buffer with parse_default, parse_minimal and parse_full
    tinyxml2  Parse() on the whole buffer

    python3 tools/seedgen_xml_edges.py --out work/pugixml/gen-edges
    python3 tools/seedgen_xml_edges.py --out work/tinyxml2/gen-edges
"""

from __future__ import annotations

import argparse
from pathlib import Path

EDGES: list[tuple[str, bytes]] = [
    # end tags
    ("end-truncated", b"<a></a"),
    ("end-space", b"<a></a >"),
    ("end-junk", b"<a></a x>"),
    ("end-wrong-name", b"<a></b>"),
    ("end-only", b"</a>"),
    ("end-nested-truncated", b"<a><b></b"),
    # start tags and attributes
    ("start-tag-eof", b"<a"),
    ("start-tag-name-eof", b"<abcd"),
    ("start-attr-eof", b"<a b"),
    ("start-attr-eq-eof", b"<a b="),
    ("start-attr-quote-eof", b'<a b="'),
    ("start-attr-unquoted", b"<a b=1>"),
    ("start-attr-no-eq", b"<a b c>"),
    ("start-tag-gt-missing", b"<a b='1'"),
    # doctype
    ("doctype-basic", b"<!DOCTYPE a><a/>"),
    ("doctype-subset", b'<!DOCTYPE a [<!ENTITY e "v">]><a/>'),
    ("doctype-subset-unterminated", b'<!DOCTYPE a [<!ENTITY e "v">'),
    ("doctype-subset-newlines", b'<!DOCTYPE a [\n<!ENTITY e "v">\n]>\n<a>&e;</a>'),
    ("doctype-subset-brackets", b"<!DOCTYPE a [ [ ] ]><a/>"),
    ("doctype-truncated", b"<!DOCTYPE"),
    ("doctype-bad-tail", b"<!DOCTYPE a b>"),
    ("doctype-empty", b"<!DOCTYPE >"),
    # comments and CDATA
    ("comment-root", b"<!-- c --><a/>"),
    ("comment-unterminated", b"<!-- c"),
    ("comment-dashes", b"<!--- c ---><a/>"),
    ("cdata", b"<a><![CDATA[x]]></a>"),
    ("cdata-unterminated", b"<a><![CDATA[x"),
    ("cdata-nested-brackets", b"<a><![CDATA[x]] ]]></a>"),
    ("cdata-empty", b"<a><![CDATA[]]></a>"),
    ("bang-unknown", b"<!x><a/>"),
    # processing instructions and declarations
    ("pi", b"<?pi?><a/>"),
    ("pi-unterminated", b"<?pi"),
    ("pi-data", b"<?pi data?><a/>"),
    ("pi-gt-only", b"<?pi><a/>"),
    ("decl-then-pi", b'<?xml version="1.0"?><?pi?><a/>'),
    ("decl-bad", b'<?xml version="1.0"<a/>'),
    # document shapes
    ("empty", b""),
    ("whitespace-only", b"   \n\t  "),
    ("text-only", b"hello"),
    ("two-roots", b"<a/><b/>"),
    ("leading-junk", b"junk<a/>"),
    ("trailing-nul", b"<a/>\x00"),
    ("ws-pcdata", b"<a> \n </a>"),
    ("mixed-pcdata", b"<a>text<b/>more</a>"),
    ("nested-100", b"<a>" * 100 + b"</a>" * 100),
    ("nested-unclosed-50", b"<a>" * 50),
    # character references
    ("entity-refs", b"<a>&amp;&lt;&gt;&#65;&#x41;</a>"),
    ("entity-dangling", b"<a>&</a>"),
    ("entity-bad-hex", b"<a>&#xZZ;</a>"),
    ("entity-huge", b"<a>&#999999999;</a>"),
    # size stress: crosses the small/large allocation threshold
    ("big-text", b"<a>" + b"x" * 5000 + b"</a>"),
    ("big-attr", b'<a b="' + b"y" * 5000 + b'"/>'),
    ("many-attrs", b"<a " + b" ".join(b"k%d='v'" % i for i in range(100)) + b"/>"),
]

# Encoding-sensitive shapes, emitted with and without a BOM.
ENCODED: list[tuple[str, str]] = [
    ("enc-plain", "<a>x</a>"),
    ("enc-decl-utf16", '<?xml version="1.0" encoding="UTF-16"?><a>x</a>'),
    ("enc-decl-utf32", '<?xml version="1.0" encoding="UTF-32"?><a>x</a>'),
    ("enc-cdata", "<a><![CDATA[é€]]></a>"),
]

ENCODINGS = {
    "utf8": ("utf-8", b"\xef\xbb\xbf"),
    "utf16le": ("utf-16-le", b"\xff\xfe"),
    "utf16be": ("utf-16-be", b"\xfe\xff"),
    "utf32le": ("utf-32-le", b"\xff\xfe\x00\x00"),
    "utf32be": ("utf-32-be", b"\x00\x00\xfe\xff"),
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", required=True, type=Path,
                        help="directory to write the .xml seeds into")
    parser.add_argument("--no-encoded", action="store_true",
                        help="skip the encoding matrix")
    args = parser.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    written = 0

    for label, data in EDGES:
        (args.out / f"{label}.xml").write_bytes(data)
        written += 1

    if not args.no_encoded:
        for label, text in ENCODED:
            for enc, (codec, bom) in ENCODINGS.items():
                for with_bom in (False, True):
                    body = text.encode(codec)
                    data = (bom if with_bom else b"") + body
                    suffix = "-bom" if with_bom else ""
                    (args.out / f"{label}--{enc}{suffix}.xml").write_bytes(data)
                    written += 1

    total = sum(f.stat().st_size for f in args.out.glob("*.xml"))
    print(f"wrote {written} seed(s) into {args.out} ({total} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

