#!/usr/bin/env python3
"""Generate structure-aware seeds for the muparser lab target.

Why this exists
---------------
`c_api_fuzzer` (targets/muparser/oss-fuzz/c_api_fuzzer.cc) does not read a plain
expression. It splits the input into four parts:

    data[0]                       config  bit flags deciding which C API calls
                                          run before evaluation
    data[1]                       config2 bit0 selects mupEvalBulk vs mupEval
    data[2 : 2 + n]               expression
    data[2 + n : 2 + 2n]          custom name/operator charset, n = (size-2)/2

and the config bits select *different parsers and different code paths*:

    0x01  muBASETYPE_INT instead of FLOAT  -> muParserInt, a separate operator
                                              table (bitwise ops, integer `/`)
    0x02  infix operator  "!"   (MyInfixFun)
    0x04  postfix operator "!!" (MyPostfixFun)
    0x08  binary operator "shr" (mupDefineOprt, left assoc)
    0x10  variable factory (unknown identifiers are created on demand)
    0x20  value identifier callback (the token "test")
    0x40  mupDefineNameChars(custom charset)
    0x80  mupDefineOprtChars(custom charset)

A blind libFuzzer campaign does hit these flags (they are just bytes), but it
almost never produces an input where a flag is set *and* the expression actually
uses the facility that flag enables — an entry with 0x01 set whose expression is
float-only never reaches the integer operator table, and an entry with 0x08 set
only reaches mupDefineOprt's error arm unless the expression contains "shr".
Coverage of muParserBytecode, the integer parser and the error/exception arms is
gated on those conjunctions.

So this generator crosses two axes explicitly:

    expressions x config flags

plus shape-only seeds (truncated expression, empty expression, 200-deep
nesting, 300-char identifier) and, when a charset bit is set, hostile charsets
(no letters, no digits, punctuation only, high bytes).

Files are named `<family>--<flags>.mup` so `./tools/seed_coverage.sh muparser
<dir> --per-seed` stays readable.

    python3 tools/seedgen_muparser.py --out work/muparser/gen_grammar
"""

from __future__ import annotations

import argparse
from pathlib import Path


# ---------------------------------------------------------------------------
# Config flags, as named in the harness
# ---------------------------------------------------------------------------
INT = 0x01
INFIX_NOT = 0x02
POSTFIX = 0x04
SHR = 0x08
VAR_FACTORY = 0x10
VAL_IDENT = 0x20
NAME_CHARS = 0x40
OPRT_CHARS = 0x80

_FLAGS = {
    "int": INT,
    "infix": INFIX_NOT,
    "postfix": POSTFIX,
    "shr": SHR,
    "varfactory": VAR_FACTORY,
    "valident": VAL_IDENT,
    "namechars": NAME_CHARS,
    "oprtchars": OPRT_CHARS,
}


def flags(name: str) -> int:
    """Build a config byte from flag names, e.g. flags('int,shr')."""
    out = 0
    for part in name.split(","):
        part = part.strip()
        if part:
            out |= _FLAGS[part]
    return out


# ---------------------------------------------------------------------------
# Expression families. Each entry is (family, expression).
#
# The families follow muparser's grammar: arithmetic, comparison/logic,
# ternary, the built-in function table (1 and n arguments), the integer-only
# operator table, literal forms (hex/binary/octal/exponent), assignment
# operators (needs mupEvalMulti's multi-statement support), the harness-provided
# names (v1, c1, s1, f1, f2), and malformed input for the error arms.
# ---------------------------------------------------------------------------
EXPRESSIONS: list[tuple[str, str]] = [
    # -- arithmetic / precedence -------------------------------------------
    ("arith", "1+2*3-4/5^6%7"),
    ("arith", "1^2^3^4"),
    ("arith", "-1--2-(-3)"),
    ("arith", "1/0"),
    ("arith", "0/0"),
    ("arith", "2^1000*2^1000"),
    ("arith", "((((1+2)*(3-4))/(5%3))^2)"),
    ("arith", "1.5%0.4"),
    # -- comparison / logic -------------------------------------------------
    ("logic", "1<2&&3>=4||5==6!=7"),
    ("logic", "!1&&!0"),
    ("logic", "(1<2)<(3<4)"),
    ("logic", "1<=1&&1>=1&&1!=2"),
    # -- ternary ------------------------------------------------------------
    ("ternary", "1<2?3:4"),
    ("ternary", "1?2?3:4:5?6:7"),
    ("ternary", "(1<2)?(3>4?5:6):7"),
    # -- one-argument function table ---------------------------------------
    ("func1", "sin(cos(tan(asin(acos(atan(0.5))))))"),
    ("func1", "sinh(1)+cosh(1)+tanh(1)+asinh(1)+acosh(2)+atanh(0.5)"),
    ("func1", "log(8)+log2(8)+log10(100)+ln(_e)+exp(1)"),
    ("func1", "sqrt(abs(-4))+ceil(1.2)+floor(1.8)+int(1.9)+round(1.5)+rint(2.5)"),
    ("func1", "sign(-3)+sign(0)+sign(3)"),
    # -- n-argument function table -----------------------------------------
    ("funcn", "min(1,2,3,4)+max(5,6)+sum(1,2,3)+avg(1,2,3)"),
    ("funcn", "min()"),
    ("funcn", "sum(1)"),
    ("funcn", "avg(1,2,3,4,5,6,7,8,9)"),
    # -- conditional as a function -----------------------------------------
    ("cond", "if(1<2,3,4)"),
    ("cond", "if(v1,if(0,1,2),3)"),
    ("cond", "if(1,2)"),
    # -- harness-provided names --------------------------------------------
    ("named", "v1*c1+v1*c1"),
    ("named", "f1(2)+f2(3,4)"),
    ("named", "f1(f2(1,2))"),
    ("named", "f1()"),
    ("named", "s1"),
    # -- integer-only operator table (muParserInt) -------------------------
    ("int", "5&3|2<<1>>1"),
    ("int", "~5&0xff"),
    ("int", "7%3+7/2"),
    ("int", "0xFF&0b1010|0o17"),
    ("int", "1<<31>>1"),
    # -- literals ------------------------------------------------------------
    ("literal", "1e10+1.5e-3+.5+1.E3"),
    ("literal", "0xFF+0b1010+0o17"),
    ("literal", "_pi*2+_e"),
    ("literal", "1..2"),
    ("literal", "0x"),
    # -- assignment / multi-statement (mupEvalMulti) -----------------------
    ("assign", "a=1;a*2"),
    ("assign", "a=1,b=2;a+b"),
    ("assign", "a=1;a+=2;a-=1;a*=3;a/=2"),
    ("assign", "a=1<<2"),
    ("assign", "a+=1"),
    # -- expression lists (mupEvalMulti / mupEvalBulk with 10 slots) -------
    ("multi", "1,2,3,4,5,6,7,8,9,10"),
    ("multi", "1,2,3"),
    ("multi", "1,"),
    ("multi", ",1"),
    ("multi", "sin(1),cos(1),tan(1),v1,c1,f1(1),f2(1,2),1+1,2+2,3+3"),
    # -- the facilities the config bits switch on --------------------------
    ("custom", "!5+!v1"),            # needs 0x02 to parse at all
    ("custom", "5!!+3!!"),           # needs 0x04
    ("custom", "6 shr 2"),           # needs 0x08
    ("custom", "1 shr 2 shr 3"),
    ("custom", "q1+q2*foo"),         # needs 0x10 (var factory)
    ("custom", "test+1"),            # needs 0x20 (value identifier)
    ("custom", "testtest*test"),
    ("custom", "test1+test2"),
    # -- whitespace and control bytes --------------------------------------
    ("space", " \t1\n+\r2 "),
    ("space", "\x011+\x022"),
    # -- error arms ---------------------------------------------------------
    ("error", "(1+2"),
    ("error", "1+2)"),
    ("error", "1+"),
    ("error", "@#$%"),
    ("error", "sin()"),
    ("error", "1 2"),
    ("error", "{}"),
    ("error", "()"),
]


# Charsets handed to mupDefineNameChars / mupDefineOprtChars. When those bits are
# set the parser re-tokenises the expression against them, so a hostile charset
# (no letters, no digits, punctuation only) exercises the validation arms that a
# random byte string almost never hits *together with* a parseable expression.
CHARSETS: list[tuple[str, str]] = [
    ("alpha", "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"),
    ("digits", "0123456789"),
    ("operators", "!@#$%^&*()_+-=[]{}|;:,.<>/?"),
    ("emptyish", " "),
    ("highbytes", "\x80\x81\xfe\xff"),
    ("mixed", "_0123456789abcdef!+-*/^?:"),
]


def encode_expr(expr: str) -> bytes:
    return expr.encode("utf-8", "surrogateescape")


def build(config: int, config2: int, expr: str, charset: str = "") -> bytes:
    """Pack one input the way c_api_fuzzer.cc unpacks it.

    expr_size = (size - 2) / 2, so the expression and the charset take equal
    halves. Pad the expression to at least 4 bytes so the whole input clears the
    harness's `size < 10` early return, and pad/truncate the charset to match.
    """
    raw = encode_expr(expr)
    n = max(len(raw), 4)
    body = raw.ljust(n)
    cs = encode_expr(charset) if charset else b""
    cs = cs[:n].ljust(n, b"x")
    return bytes([config, config2]) + body + cs


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", required=True, help="directory to write the seeds to")
    ap.add_argument(
        "--only",
        default="",
        help="comma-separated config flag names to restrict the cross product to, "
        "e.g. --only int,shr",
    )
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.mup"):
        stale.unlink()

    # The cross product: every expression under several config bytes. 0x00 is the
    # plain float parser (mupEval then mupEvalMulti), 0x01 the integer parser, and
    # the rest each add exactly one facility so a coverage delta is attributable.
    configs = [
        ("plain", 0x00),
        ("int", INT),
        ("infix", INFIX_NOT),
        ("postfix", POSTFIX),
        ("shr", SHR),
        ("varfactory", VAR_FACTORY),
        ("valident", VAL_IDENT),
        ("allfloat", INFIX_NOT | POSTFIX | SHR | VAR_FACTORY | VAL_IDENT),
        ("allint", INT | INFIX_NOT | POSTFIX | SHR | VAR_FACTORY | VAL_IDENT),
        ("every", 0xFF),
    ]
    if args.only:
        keep = {p.strip() for p in args.only.split(",") if p.strip()}
        configs = [c for c in configs if c[0] in keep]
        configs.append(("only", flags(args.only)))

    written = 0
    for idx, (family, expr) in enumerate(EXPRESSIONS):
        for cfg_name, cfg in configs:
            # Both evaluation modes: 0 goes through mupEval + mupEvalMulti,
            # 1 through mupEvalBulk with a fixed 10-slot result array.
            for cfg2 in (0, 1):
                mode = "bulk" if cfg2 else "eval"
                name = f"{family}-{idx:03d}--{cfg_name}--{mode}.mup"
                (out / name).write_bytes(build(cfg, cfg2, expr))
                written += 1

    # The charset bits get their own matrix: same expression, hostile charset.
    for cs_name, cs in CHARSETS:
        for expr_name, expr in [
            ("named", "v1*c1+f1(2)"),
            ("custom", "test+1"),
            ("space", " 1 + 2 "),
        ]:
            for cfg_name, cfg in [
                ("namechars", NAME_CHARS),
                ("oprtchars", OPRT_CHARS),
                ("both", NAME_CHARS | OPRT_CHARS),
                ("both_int", INT | NAME_CHARS | OPRT_CHARS),
            ]:
                name = f"charset-{cs_name}--{expr_name}--{cfg_name}.mup"
                (out / name).write_bytes(build(cfg, 0, expr, cs))
                written += 1

    # Shape-only seeds: no valid expression is needed to reach the tokenizer's
    # limits and the "expression too long / too deep" arms.
    shapes = [
        ("deep-parens", "(" * 200 + "1" + ")" * 200),
        ("unbalanced-deep", "(" * 200 + "1"),
        ("long-ident", "a" * 300),
        ("long-sum", "+".join(["1"] * 500)),
        ("many-args", "min(" + ",".join(["1"] * 100) + ")"),
        ("many-stmts", ",".join(["1"] * 200)),
        ("empty", ""),
        ("single-space", " "),
    ]
    for name, expr in shapes:
        for cfg_name, cfg in [("plain", 0x00), ("int", INT), ("every", 0xFF)]:
            for cfg2 in (0, 1):
                fname = f"shape-{name}--{cfg_name}--{'bulk' if cfg2 else 'eval'}.mup"
                (out / fname).write_bytes(build(cfg, cfg2, expr))
                written += 1

    print(f"wrote {written} seed(s) to {out}")


if __name__ == "__main__":
    main()
