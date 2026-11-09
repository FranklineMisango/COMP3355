#!/usr/bin/env python3
"""Targeted seed generator for the gaps that gcov says are still open.

`seedgen_muparser.py` covers the grammar broadly. This generator is driven by
`tools/uncovered.py` output on the *current* corpus, so it spends its budget on
the functions that are still dark, measured in untaken branch arms:

    ParserBase::CreateRPN            221 arms   shunting-yard precedence machine
    ParserBase::ApplyFunc            108 arms   function-call dispatch
    ParserByteCode::AddOp             97 arms   bytecode emission + peephole opts
    ParserBase::ParseCmdCodeBulk      71 arms   bulk-mode interpreter
    ParserByteCode::ConstantFolding   36 arms   *none* taken: needs const-only maths
    ParserTokenReader::IsString       17 lines  '"' strings, escapes, unterminated

Each family below exists for one of those rows:

    testsuite   every expression literal in muparser's own muParserTest.cpp
                (curated corner cases: nested ternaries, `(a=b)*2`,
                `sum(3,(a<b)?3:10,10,20)`, deliberately malformed input).
                Needs a var factory so `a`,`b`,`c` resolve.
    oppair      every ordered pair of built-in operators: the (stack top,
                incoming) precedence comparisons are literally the CreateRPN arms.
    fold        constant-only expressions: the only way to reach
                ParserByteCode::ConstantFolding, plus the `y == 0` carve-out.
    varopt      the AddOp peephole patterns: cmVARPOW2/3/4 (`v1^0`..`v1^4`) and
                cmVARMUL (`2*v1+3`, `v1+v1`, `v1*2+v1*3`).
    arity       rnd()/1-arg/2-arg and the variadic sum/min/max/avg at every
                argument count 1..10, plus wrong arities for the error arms.
    strtok      string tokens: empty, escapes, unterminated, string in arithmetic.
    intdeep     integer parser: hex/binary/octal literals, INT_MIN boundaries,
                x/0 and INT_MIN/-1 (ecDIV_BY_ZERO / ecDOMAIN_ERROR), bit ops,
                shift precedence, if(), sign().
    bulk        the same shapes under config2 bit 0 (mupEvalBulk ->
                ParseCmdCodeBulk, a separate interpreter loop).
    custom      the operators the harness only defines behind a config flag:
                infix `!`, postfix `!!`, binary `shr`.

Usage:
    python3 tools/seedgen_muparser_deep.py --out work/muparser/deep
    python3 tools/seedgen_muparser_deep.py --out /tmp/deep --only fold,varopt
    python3 tools/seedgen_muparser_deep.py --out /tmp/deep --testsuite ~/muParserTest.cpp
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from seedgen_muparser import INT, VAR_FACTORY, build  # noqa: E402

REPO = Path(__file__).resolve().parent.parent
DEFAULT_TESTSUITE = REPO / "source-repos/muparser/src/muParserTest.cpp"

_counters: dict[str, int] = {}


def emit(out: Path, family: str, expr: str, cfgname: str, config: int,
         config2: int = 0) -> int:
    """Write one seed; returns 1 so callers can sum the count."""
    raw = expr.encode("utf-8", "surrogateescape")
    if len(raw) > 200:  # keep units small: the evaluator charges per seed
        return 0
    key = f"{family}-{cfgname}"
    idx = _counters.get(key, 0)
    _counters[key] = idx + 1
    (out / f"{key}-{idx:05d}.mup").write_bytes(build(config, config2, expr))
    return 1


def mine_testsuite(path: Path) -> list[str]:
    """Pull the expression literals out of muparser's own gtest suite.

    These are the parser's regression cases, which means they are exactly the
    inputs that reach the tokenizer/RPN arms that a hand-written expression does
    not: assignment inside an expression, ternary chains, incomplete ternaries,
    variadic calls with nested ternaries, and so on.
    """
    if not path.is_file():
        print(f"  (testsuite: {path} not found, skipping that family)",
              file=sys.stderr)
        return []

    text = path.read_text(errors="replace")
    # _T("...") without backslashes: the suite does not escape its expressions.
    cand = re.findall(r'_T\("([^"\\]{3,120})"\)', text)
    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                  "0123456789_ .,+-*/^%<>=!&|?:()[]'\"$")
    expr_chars = set("+-*/^%<>=!&|?:()")

    keep: list[str] = []
    seen: set[str] = set()
    for raw in cand:
        s = raw.strip()
        if not s or s in seen:
            continue
        if set(s) - allowed:          # prose, unicode, printf format strings
            continue
        if not set(s) & expr_chars:   # plain identifiers / numbers
            continue
        if "#" in s:                  # gtest messages are prefixed with '#'
            continue
        # two long words in a row means it is a sentence, not an expression
        if re.search(r"[A-Za-z]{4,}\s+[A-Za-z]{4,}", s):
            continue
        seen.add(s)
        keep.append(s)
    return keep


# ---------------------------------------------------------------------------
# families
# ---------------------------------------------------------------------------
# Float-mode binary operators (infix `-`/`+` handled separately). `?:` and `=`
# are not binary in the shunting yard, so they get their own shapes.
BINOPS = ["+", "-", "*", "/", "^", "%", "<", ">", "<=", ">=", "==", "!=",
          "&&", "||", "and", "or", "xor"]


def family_oppair() -> list[tuple[str, str, int]]:
    """(cfgname, expr, config) for every ordered pair of binary operators."""
    out: list[tuple[str, str, int]] = []
    for a in BINOPS:
        for b in BINOPS:
            # Both groupings: they pop the operator stack in opposite orders, and
            # that is what the precedence arms in CreateRPN branch on.
            out.append(("plain", f"1 {a} 2 {b} 3", 0))
            out.append(("plain", f"(1 {a} 2) {b} 3", 0))
            out.append(("plain", f"1 {a} (2 {b} 3)", 0))
    # Unary/infix, ternary and assignment mixed with the binary operators.
    for op in ["+", "-", "*", "/", "^", "<", "==", "&&", "and"]:
        out.append(("plain", f"-1 {op} 2", 0))
        out.append(("plain", f"1 {op} -2", 0))
        out.append(("plain", f"1 {op} - + -2", 0))
        out.append(("plain", f"--1 {op} 2", 0))
        out.append(("plain", f"1 {op} 2 ? 3 : 4", 0))
        out.append(("plain", f"1 ? 2 {op} 3 : 4", 0))
        out.append(("plain", f"1 ? 2 : 3 {op} 4", 0))
        out.append(("plain", f"1 ? 2 : 3 ? 4 : 5", 0))
        out.append(("plain", f"(1 ? 2 : 3) {op} (4 ? 5 : 6)", 0))
    return out


def family_fold() -> list[tuple[str, str, int]]:
    """Constant-only expressions -- the ConstantFolding switch arms."""
    out: list[tuple[str, str, int]] = []
    for op in BINOPS:
        out.append(("plain", f"1 {op} 2", 0))
        out.append(("plain", f"2 {op} 0", 0))       # the cmDIV y==0 carve-out
        out.append(("plain", f"0 {op} 0", 0))
        out.append(("plain", f"(1 {op} 2) {op} (3 {op} 4)", 0))
    # Foldable subexpressions next to non-foldable leaves.
    out += [
        ("plain", "v1 + 1*1", 0),
        ("plain", "1*1 + v1", 0),
        ("plain", "(2*3) * v1 + (4+5)", 0),
        ("plain", "c1 ^ 2 + 0*0", 0),
        ("plain", "2^0 + 2^1 + 0^0", 0),
        ("plain", "1/0 + 2/0.0", 0),                # division by constant zero
        ("plain", "0/0", 0),
        ("plain", "(1/0)", 0),
        ("plain", "1/(1-1)", 0),
        ("plain", "1e308*10 + 1", 0),               # constant overflow -> inf
        ("plain", "-1e308*10", 0),
    ]
    return out


def family_varopt() -> list[tuple[str, str, int]]:
    """The AddOp peephole patterns (cmVARPOW2/3/4, cmVARMUL)."""
    out: list[tuple[str, str, int]] = []
    for e in range(0, 6):
        out.append(("plain", f"v1^{e}", 0))
        out.append(("plain", f"v1^{e} + 1", 0))
        out.append(("plain", f"2*v1^{e}", 0))
        out.append(("plain", f"v1^{e}*v1", 0))
    out += [
        ("plain", "v1^2.5", 0),
        ("plain", "v1^v1", 0),
        ("plain", "2^v1", 0),
        ("plain", "v1+1", 0), ("plain", "1+v1", 0),
        ("plain", "v1-1", 0), ("plain", "1-v1", 0),
        ("plain", "v1+v1", 0), ("plain", "v1-v1", 0),
        ("plain", "v1+v1+v1", 0),
        ("plain", "2*v1", 0), ("plain", "v1*2", 0),
        ("plain", "v1*v1", 0), ("plain", "v1/v1", 0),
        ("plain", "2*v1+3", 0), ("plain", "3+2*v1", 0),
        ("plain", "2*v1-3", 0), ("plain", "3-2*v1", 0),
        ("plain", "v1*2+v1*3", 0),
        ("plain", "v1*2+v1", 0),
        ("plain", "v1+v1*2", 0),
        ("plain", "c1*v1", 0), ("plain", "v1*c1", 0),
        ("plain", "c1*v1+c1", 0),
        ("plain", "(v1*2+3)*4", 0),
        ("plain", "(2*v1+1)*4", 0),
        ("plain", "v1*2+3*4", 0),
        ("plain", "1*(v1*2+3)", 0),
        ("plain", "sin(v1)^2", 0),
        ("plain", "v1^2+v1^3+v1^4", 0),
    ]
    return out


def family_arity() -> list[tuple[str, str, int]]:
    """ApplyFunc: one arm per (callback type, argc)."""
    out: list[tuple[str, str, int]] = []
    args10 = ",".join(["1"] * 10)
    for n in range(1, 11):
        args = ",".join(str(i + 1) for i in range(n))
        for fn in ("sum", "min", "max", "avg"):
            out.append(("plain", f"{fn}({args})", 0))
    out += [
        ("plain", f"sum({args10})", 0),
        ("plain", f"avg({args10})", 0),
        # 0-argument builtin
        ("plain", "rnd()", 0),
        ("plain", "rnd", 0),
        ("plain", "rnd(1)", 0),
        # fixed arity, right and wrong
        ("plain", "sin(1)", 0),
        ("plain", "atan2(1,2)", 0),
        ("plain", "atan2(1)", 0),          # wrong arity -> error arm
        ("plain", "atan2(1,2,3)", 0),
        ("plain", "sign(-2)", 0),
        ("plain", "rint(2.5)", 0),
        ("plain", "abs(-1)", 0),
        ("plain", "cot(1)+coth(1)", 0),
        ("plain", "log(2,8)", 0),
        ("plain", "sin(cos(tan(1)))", 0),
        ("plain", "min(sin(1),cos(1),tan(1))", 0),
        ("plain", "sum(min(1,2),max(3,4),avg(5,6))", 0),
        # harness callbacks f1 (1 arg) / f2 (2 args), right and wrong arity
        ("plain", "f1(1)", 0),
        ("plain", "f2(1,2)", 0),
        ("plain", "f1()", 0),
        ("plain", "f1(1,2)", 0),
        ("plain", "f2(1)", 0),
        ("plain", "f1(f2(1,2))", 0),
        ("plain", "f1(v1)+f2(v1,c1)", 0),
        ("plain", "sum(f1(1),f2(1,2))", 0),
        # arguments that are themselves expressions / ternaries
        ("plain", "sum(1+2,3*4,5^6)", 0),
        ("plain", "min(1?2:3,4)", 0),
        ("plain", "sum(3,(1<2)?3:10,10,20)", 0),
        ("plain", "f1(1<2 ? 3 : 4)", 0),
        # int-mode function table (there `if` is a 3-argument function)
        ("int", "if(1,2,3)", INT),
        ("int", "if(0,2,3)", INT),
        ("int", "if(2,2,3)", INT),
        ("int", "sign(-5)", INT),
        ("int", "abs(-5)", INT),
        ("int", "sum(1,2,3)", INT),
        ("int", "min(1,2)", INT),
        ("int", "max(1,2)", INT),
        ("int", "if(1,min(1,2),sum(1,2,3))", INT),
    ]
    return out


def family_strtok() -> list[tuple[str, str, int]]:
    """ParserTokenReader::IsString -- quoted tokens, escapes, unterminated."""
    return [
        ("plain", '"abc"', 0),
        ("plain", '""', 0),
        ("plain", '"a"', 0),
        ("plain", '"a\\"b"', 0),            # escaped quote: the iSkip counter
        ("plain", '"a\\\\"', 0),
        ("plain", '"a\\"b\\"c"', 0),
        ("plain", '"abc', 0),               # unterminated -> ecUNTERMINATED_STRING
        ("plain", '"', 0),
        ("plain", '"abc" + 1', 0),
        ("plain", '1 + "abc"', 0),
        ("plain", 'f1("abc")', 0),
        ("plain", 'sum("a","b")', 0),
        ("plain", '("abc")', 0),
        ("plain", '"a"=="b"', 0),
        ("plain", "s1", 0),
        ("plain", 's1 + "a"', 0),
        ("plain", "f1(s1)", 0),
        ("plain", '"a" "b"', 0),
        ("varfactory", '"x"', VAR_FACTORY),
    ]


def family_intdeep() -> list[tuple[str, str, int]]:
    """The integer parser: literal forms, bit ops, boundaries, /0."""
    return [
        ("int", "0x1F", INT), ("int", "0X1f", INT), ("int", "0x0", INT),
        ("int", "0x", INT), ("int", "0xZZ", INT), ("int", "0X", INT),
        ("int", "0b1010", INT), ("int", "0B11", INT),
        ("int", "017", INT), ("int", "0", INT), ("int", "-0", INT),
        ("int", "2147483647", INT), ("int", "-2147483648", INT),
        ("int", "2147483647+1", INT), ("int", "-2147483648-1", INT),
        ("int", "4294967296", INT), ("int", "0xFFFFFFFF", INT),
        ("int", "0xFFFFFFFFFFFFFFFF", INT),
        ("int", "1/0", INT), ("int", "1%0", INT), ("int", "0/0", INT),
        ("int", "-2147483648/-1", INT), ("int", "-2147483648%-1", INT),
        ("int", "1&2", INT), ("int", "1|2", INT), ("int", "1&2|4", INT),
        ("int", "1&&0", INT), ("int", "1||0", INT), ("int", "!0", INT),
        ("int", "!5", INT), ("int", "!!0", INT),
        ("int", "1<<3", INT), ("int", "16>>2", INT), ("int", "1<<31", INT),
        ("int", "1<<32", INT), ("int", "-1>>1", INT), ("int", "8>>-1", INT),
        ("int", "1+2<<3", INT), ("int", "1<<2+3", INT), ("int", "2^8", INT),
        ("int", "2^31", INT), ("int", "2^0", INT), ("int", "7%3", INT),
        ("int", "1<2", INT), ("int", "1<=1", INT), ("int", "1==1", INT),
        ("int", "1!=1", INT), ("int", "1>2", INT), ("int", "1>=2", INT),
        ("int", "1 and 2", INT), ("int", "1 or 2", INT), ("int", "1 xor 2", INT),
        ("int", "1 shl 2", INT), ("int", "4 shr 1", INT),
        ("int", "0x1F and 0x0F", INT), ("int", "0xFF shl 8", INT),
        ("int", "(1+2)*3", INT), ("int", "-(-(-1))", INT),
        ("int", "1.5", INT), ("int", "1e3", INT),
        ("int", "v1", INT), ("int", "v1+1", VAR_FACTORY | INT),
        ("int", "0x1F+1", INT), ("int", " 42 ", INT),
    ]


def family_bulk() -> list[tuple[str, str, int]]:
    """Bulk mode: config2 bit 0 selects mupEvalBulk -> ParseCmdCodeBulk."""
    exprs = [
        "1+2*3",
        "v1*2+3",
        "v1^2",
        "sin(1)",
        "sum(1,2,3)",
        "min(1,2)",
        "1<2 ? 3 : 4",
        "(1<2)&&(1<2) ? 128 : 255",
        "1 ? 2 : 3 ? 4 : 5",
        "f1(1)+f2(1,2)",
        "abs(-1)+sign(2)",
        "1/0",
        "0/0",
        "v1/v1",
        "1 ? v1 : 2",
        "v1 ? 1 : 2",
        "c1*2+c1",
        "sum(v1,v1,v1,v1)",
        "atan2(v1,c1)",
        "1+2+3+4+5+6+7+8+9+10",
    ]
    return [("bulk", e, 0) for e in exprs] + [
        ("bulk-int", "1 and 2", INT),
        ("bulk-int", "if(1,2,3)", INT),
        ("bulk-int", "0x1F+1", INT),
        ("bulk-int", "1<<3", INT),
        ("bulk-varfactory", "a+b+c", VAR_FACTORY),
    ]


def family_custom() -> list[tuple[str, str, int]]:
    """The operators that only exist behind a config flag."""
    return [
        ("infix", "!1", 0x02),
        ("infix", "!1+2", 0x02),
        ("infix", "!(1<2)", 0x02),
        ("infix", "-!1", 0x02),
        ("postfix", "3!!", 0x04),
        ("postfix", "3!!+1", 0x04),
        ("postfix", "!!3", 0x04),
        ("postfix", "(1+2)!!*3", 0x04),
        ("shr", "1 shr 2", 0x08),
        ("shr", "4 shr 2 shr 1", 0x08),
        ("shr", "(1 shr 2) shr 3", 0x08),
        ("shr", "1+2 shr 3", 0x08),
        ("shr", "v1 shr c1", 0x08),
        ("infix-postfix", "!3!!", 0x02 | 0x04),
        ("all-three", "!1 shr 3!!", 0x02 | 0x04 | 0x08),
    ]


def family_testsuite(path: Path) -> list[tuple[str, str, int]]:
    """muparser's own regression expressions under three configurations.

    0x10 (var factory) is what makes `a`/`b`/`c` resolve, so the suite's
    assignment and ternary cases parse instead of dying in the tokenizer. The
    plain run keeps the error arms of those same expressions.
    """
    out: list[tuple[str, str, int]] = []
    for expr in mine_testsuite(path):
        out.append(("plain", expr, 0))
        out.append(("varfactory", expr, VAR_FACTORY))
        out.append(("bulk", expr, VAR_FACTORY))
    return out


FAMILIES = {
    "testsuite": lambda: family_testsuite(DEFAULT_TESTSUITE),
    "oppair": family_oppair,
    "fold": family_fold,
    "varopt": family_varopt,
    "arity": family_arity,
    "strtok": family_strtok,
    "intdeep": family_intdeep,
    "bulk": family_bulk,
    "custom": family_custom,
}


def main() -> None:
    ap = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", required=True, help="directory to write the seeds to")
    ap.add_argument("--only", default="",
                    help="comma-separated families, e.g. --only fold,varopt "
                         f"(available: {','.join(FAMILIES)})")
    ap.add_argument("--testsuite", type=Path, default=DEFAULT_TESTSUITE,
                    help="path to muparser's muParserTest.cpp")
    ap.add_argument("--also-bulk", action="store_true",
                    help="emit every expression a second time with config2 bit 0 "
                         "set, i.e. through mupEvalBulk/ParseCmdCodeBulk, the "
                         "separate interpreter loop")
    args = ap.parse_args()

    wanted = [f.strip() for f in args.only.split(",") if f.strip()] or list(FAMILIES)
    unknown = [f for f in wanted if f not in FAMILIES]
    if unknown:
        ap.error(f"unknown family/families: {','.join(unknown)}")

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    for stale in out.glob("*.mup"):
        stale.unlink()

    total = 0
    for family in wanted:
        if family == "testsuite":
            items = family_testsuite(args.testsuite)
        else:
            items = FAMILIES[family]()
        n = 0
        for cfgname, expr, config in items:
            config2 = 1 if cfgname.startswith("bulk") else 0
            n += emit(out, family, expr, cfgname, config, config2)
            # The bulk interpreter is a distinct opcode loop: the same expression
            # under config2 bit 0 exercises ParseCmdCodeBulk's arms instead.
            if args.also_bulk and not config2:
                n += emit(out, family, expr, f"{cfgname}-bulk", config, 1)
        total += n
        print(f"  {family:10s} {n:5d} seed(s)")

    print(f"wrote {total} seed(s) to {out}")


if __name__ == "__main__":
    main()
