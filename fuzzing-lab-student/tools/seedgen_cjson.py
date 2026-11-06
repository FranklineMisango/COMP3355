#!/usr/bin/env python3
"""Generate a structure-aware seed corpus for the cJSON lab target.

Why this exists
---------------
`source-repos/cjson/fuzzing/cjson_read_fuzzer.c` only does anything when the
input looks like

    <4 flag bytes> <JSON text> "\\0"

with every flag byte in `0`/`1`:

    data[0] minify              -> also runs cJSON_Minify() on the input
    data[1] require_termination -> CJSON_ParseWithOpts(..., require_null_terminated=1)
    data[2] formatted           -> cJSON_Print / cJSON_PrintBuffered(..., formatted=1)
    data[3] buffered            -> cJSON_PrintBuffered() instead of cJSON_Print()

That is 16 independent configurations, and every shipped seed uses `0000`, so a
plain fuzzer that starts from them has to discover the other 15 quadrants by
mutation alone. This generator writes them deliberately, crossed with a matrix
of JSON features (every number/string/escape/nesting/error form that the parser
and the two printers treat differently).

    python3 tools/seedgen_cjson.py --out work/cjson/gen
    python3 tools/seedgen_cjson.py --out work/cjson/gen --no-invalid

Every emitted file is a valid harness input (>= 5 bytes, 4 flag bytes, NUL at
the end), so no seed is wasted on the early `return 0` guards.
"""

from __future__ import annotations

import argparse
import itertools
from pathlib import Path

# ---------------------------------------------------------------------------
# Payload matrix: (label, bytes) for the text after the four flag bytes.
# ---------------------------------------------------------------------------
VALID: list[tuple[str, bytes]] = [
    # containers
    ("empty-object", b"{}"),
    ("empty-array", b"[]"),
    ("object-one", b'{"a":1}'),
    ("object-two", b'{"a":1,"b":2}'),
    ("array-one", b"[1]"),
    ("array-many", b"[1,2,3,4,5,6,7,8,9,10]"),
    ("array-mixed", b'[1,"two",true,null,{"a":[]},[[]]]'),
    ("nested-array-8", b"[" * 8 + b"1" + b"]" * 8),
    ("nested-object-8", b'{"a":' * 8 + b"1" + b"}" * 8),
    # literals
    ("true", b"true"),
    ("false", b"false"),
    ("null", b"null"),
    # numbers: every printf/strtod path
    ("int-zero", b"0"),
    ("int-neg", b"-1"),
    ("int-big", b"123456789012345678901234567890"),
    ("int-huge-digits", b"9" * 400),
    ("float", b"1.5"),
    ("float-neg", b"-1.5"),
    ("float-leading-dot", b"0.0001"),
    ("float-exp", b"1e10"),
    ("float-exp-neg", b"1E-10"),
    ("float-exp-plus", b"1.5e+300"),
    ("float-max", b"1.7976931348623157e308"),
    ("float-overflow", b"1e999"),
    ("float-underflow", b"1e-999"),
    ("float-negzero", b"-0"),
    ("float-negzero-dot", b"-0.0"),
    ("float-trailing-zeros", b"1.000000000000000000000"),
    # strings: escaping, unicode, control characters
    ("string-empty", b'""'),
    ("string-plain", b'"hello"'),
    ("string-escapes", b'"\\"\\\\\\/\\b\\f\\n\\r\\t"'),
    ("string-u-basic", b'"\\u0041\\u00e9\\u20ac"'),
    ("string-u-surrogate-pair", b'"\\ud83d\\ude00"'),
    ("string-u-lone-high", b'"\\ud83d"'),
    ("string-u-lone-low", b'"\\ude00"'),
    ("string-u-invalid-hex", b'"\\u12g4"'),
    ("string-escape-invalid", b'"\\q"'),
    ("string-raw-control", b'"a\x01b"'),
    ("string-raw-tab", b'"a\tb"'),
    ("string-utf8-2byte", "é".encode()),
    ("string-utf8-3byte", "€".encode()),
    ("string-utf8-4byte", "😀".encode()),
    ("string-invalid-utf8", b'"\xff\xfe"'),
    ("string-embedded-nul", b'{"a":"x\x00y"}'),
    ("string-long", b'"' + b"a" * 400 + b'"'),
    # structure stress: keys, duplicates, whitespace
    ("object-duplicate-keys", b'{"a":1,"a":2,"a":3}'),
    ("object-empty-key", b'{"":1}'),
    ("object-key-specials", b'{"a\\u0000b":1,"c\\nd":2}'),
    ("object-many-keys", b"{" + b",".join(b'"k%d":%d' % (i, i) for i in range(64)) + b"}"),
    ("whitespace-heavy", b' \t\r\n { \t\r\n "a" \t\r\n : \t\r\n 1 \t\r\n } \t\r\n '),
    ("bom-then-object", b"\xef\xbb\xbf{}"),
    # cJSON_Minify() territory: comments are only stripped there
    ("minify-comments", b'/* c */ {"a":1} // trailing\n'),
    ("minify-whitespace", b'{ "a" : \t1 , "b" : [ 2, 3 ] }'),
    ("minify-strings", b'{"a":"/* not a comment */","b":"// nor this"}'),
    # trailing content: only parses when require_termination == 0
    ("trailing-newline", b'{"a":1}\n'),
    ("trailing-space", b'{"a":1}   '),
    ("trailing-junk", b'{"a":1}junk'),
    ("trailing-second-value", b'{"a":1}{"b":2}'),
]

INVALID: list[tuple[str, bytes]] = [
    # Error branches are branches too: malformed documents walk the parser's
    # failure paths that a valid-only corpus never reaches.
    ("err-open-brace", b"{"),
    ("err-open-bracket", b"["),
    ("err-array-unterminated", b"[1,"),
    ("err-object-no-value", b'{"a":}'),
    ("err-object-no-colon", b'{"a" 1}'),
    ("err-object-bad-key", b"{a:1}"),
    ("err-literal-partial", b"nul"),
    ("err-literal-bad", b"nulx"),
    ("err-number-leading-zero", b"01"),
    ("err-number-dot", b"1."),
    ("err-number-bare-minus", b"-"),
    ("err-number-bare-exp", b"1e"),
    ("err-string-unterminated", b'"abc'),
    ("err-string-bad-escape", b'"\\'),
    ("err-garbage", b"@@@"),
    ("err-close-only", b"}]"),
    ("err-deep-over-limit", b"[" * 1200 + b"]" * 1200),
    ("err-deep-object-over-limit", b'{"a":' * 1200 + b"1" + b"}" * 1200),
    ("err-empty", b""),
    ("err-space-only", b"   "),
    ("err-utf16-bom", b"\xff\xfe{\x00}\x00"),
]

FLAG_SETS_ALL = [p for p in itertools.product("01", repeat=4)]
FLAG_SETS_ZERO = [("0", "0", "0", "0")]


def emit(out: Path, payloads: list[tuple[str, bytes]], flag_sets: list[tuple[str, ...]],
         trailing_variants: bool) -> int:
    written = 0
    for flags in flag_sets:
        prefix = "".join(flags).encode()
        for label, text in payloads:
            variants = [(label, text)]
            # With require_termination off, trailing bytes are fair game and
            # drive the "parse a prefix, ignore the rest" path.
            if trailing_variants and flags[1] == "0" and label == "object-one":
                variants.append((label + "-trail-nl", text + b"\n"))
            for variant_label, body in variants:
                data = prefix + body + b"\x00"
                (out / f"{''.join(flags)}-{variant_label}.bin").write_bytes(data)
                written += 1
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--out", default="work/cjson/gen", help="output directory")
    parser.add_argument("--no-invalid", action="store_true",
                        help="skip the malformed documents (error-path seeds)")
    parser.add_argument("--zero-flags-only", action="store_true",
                        help="only the 0000 flag set (compare with the shipped corpus)")
    args = parser.parse_args(argv)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.bin"):
        stale.unlink()

    payloads = list(VALID) + ([] if args.no_invalid else list(INVALID))
    flag_sets = FLAG_SETS_ZERO if args.zero_flags_only else FLAG_SETS_ALL

    written = emit(out, payloads, flag_sets, trailing_variants=True)
    total = sum(f.stat().st_size for f in out.glob("*.bin"))
    print(f"wrote {written} seed(s) into {out} ({total} bytes, "
          f"{len(payloads)} payloads x {len(flag_sets)} flag sets)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

