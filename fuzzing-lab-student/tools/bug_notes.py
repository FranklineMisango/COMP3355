"""Hand-written root-cause notes merged into the draft bug reports.

Keys are "<slug>:<file>:<line>"; a finding matches when its location ends with
"<file>:<line>". (Kept as a .py file because the repo .gitignore drops *.json,
and this file has to reach the Hetzner box through git.)

Line numbers refer to the pinned muparser commit
508cce97d983c4c61099ceacc11c984a60053967 and the pinned libsndfile commit
b9103bd48b6c8fb517ae737fe3baee0c718b804c.
"""

_HARNESS = (
    "Reached through the OSS-Fuzz harness `c_api_fuzzer`: bit 0 of the first "
    "input byte selects `muBASETYPE_INT`, so `mupCreate()` builds a `mu::ParserInt`, "
    "and the first half of the remaining bytes becomes the expression passed to "
    "`mupSetExpr()` and evaluated by `mupEval()`."
)

NOTES = {
    "muparser:muParserInt.h:52": {
        "title": "float-cast-overflow in ParserInt::Round()",
        "root_cause": (
            "`ParserInt::Round(value_type v)` returns `(int)(v + ((v >= 0) ? 0.5 : -0.5))`. "
            "`value_type` is `double`, and nothing checks that `v` fits in `int` before the "
            "cast. Converting a double outside [INT_MIN, INT_MAX] to `int` is undefined "
            "behaviour (C++ [conv.fpint]). Every integer operator in `ParserInt` (Add, Sub, "
            "Mul, Div, Mod, Shl, Shr, BitAnd, comparisons, Abs, Sign, Ite, UnaryMinus) calls "
            "`Round()` on its operands, so any expression whose intermediate value goes past "
            "2^31 - for example `1^2^3^4` (`Pow` returns a double, 2.4e24) or "
            "`2^1000*2^1000` - triggers it. In practice the result is whatever the hardware "
            "conversion gives (0x80000000 on x86), so the parser silently returns a wrong "
            "value. Suggested fix: range-check `v` (and NaN/inf) in `Round()` and raise "
            "`ParserError(ecDOMAIN_ERROR)`, the same way `Div`/`Mod` already reject INT_MIN/-1.\n\n"
            + _HARNESS),
    },
    "muparser:muParserInt.cpp:47": {
        "title": "signed integer overflow in ParserInt::Add()",
        "root_cause": (
            "`ParserInt::Add(v1, v2)` returns `Round(v1) + Round(v2)` using `int` arithmetic "
            "with no overflow check. With the expression `2147483647+1` both operands round "
            "to valid ints, but their sum is not representable in `int`; signed overflow is "
            "undefined behaviour. The library already guards the analogous `Div`/`Mod` "
            "case (INT_MIN / -1 throws ecDOMAIN_ERROR) but not Add. Suggested fix: compute in "
            "`long long` (or use `__builtin_add_overflow`) and throw ecDOMAIN_ERROR on overflow.\n\n"
            + _HARNESS),
    },
    "muparser:muParserInt.cpp:48": {
        "title": "signed integer overflow in ParserInt::Sub()",
        "root_cause": (
            "`ParserInt::Sub(v1, v2)` returns `Round(v1) - Round(v2)` in `int` with no "
            "overflow check. `0-2147483647-2` evaluates `-2147483647 - 2`, which is below "
            "INT_MIN: signed overflow, undefined behaviour. Same missing guard as Add/Mul; "
            "same fix (wider type or `__builtin_sub_overflow` + ecDOMAIN_ERROR).\n\n" + _HARNESS),
    },
    "muparser:muParserInt.cpp:49": {
        "title": "signed integer overflow in ParserInt::Mul()",
        "root_cause": (
            "`ParserInt::Mul(v1, v2)` returns `Round(v1) * Round(v2)` in `int` with no "
            "overflow check. `2147483647*2` (or e.g. `65536*65536`) overflows `int`: "
            "undefined behaviour. Fix with a wider intermediate or `__builtin_mul_overflow` "
            "and ecDOMAIN_ERROR.\n\n" + _HARNESS),
    },
    "muparser:muParserInt.cpp:115": {
        "title": "negation overflow in ParserInt::UnaryMinus()",
        "root_cause": (
            "`ParserInt::UnaryMinus(v)` returns `-Round(v)`. When the operand is INT_MIN "
            "(reachable without any other overflow: `-(0-2147483647-1)`, where the inner "
            "subtraction yields exactly -2147483648), negating it is not representable in "
            "`int`; this is undefined behaviour. `Div` and `Mod` explicitly reject the "
            "INT_MIN / -1 case for the same reason, but UnaryMinus does not. Fix: throw "
            "ecDOMAIN_ERROR when `Round(v) == INT_MIN`.\n\n" + _HARNESS),
    },
}

_MAT4_NOTE = {
    "title": "signed integer overflow in mat4_read_header() due to missing negative dimension checks",
    "root_cause": (
        "In `mat4_read_header()` (`src/mat4.c:208,259,275-285,318-325`), `rows` and `cols` "
        "are signed 32-bit `int` values read directly from the MAT4 header via "
        "`psf_binheader_readf(psf, \"444\", &rows, &cols, &imag)`. Lines 275-282 check "
        "`rows == 0` and `rows > SF_MAX_CHANNELS` but omit `rows < 0` and `cols < 0`, "
        "allowing large negative values into `psf->sf.channels` and `psf->sf.frames`. "
        "Multiplying `psf->sf.channels * psf->sf.frames * psf->bytewidth` (lines 318, 320, 322) "
        "and `(sf_count_t) rows * (sf_count_t) cols * psf->bytewidth` (line 323) then overflows "
        "signed 64-bit `sf_count_t` (e.g., `(-2^31) * (-2^31) * 8 = 2^65 > INT64_MAX`), "
        "triggering signed integer overflow UB and corrupting `psf->dataend` / `psf->datalength`.\n\n"
        "Note: `src/mat4.c:318`, `320`, `322`, and `323` all stem from this single missing "
        "validation in `mat4_read_header()`, so file them together as one consolidated report. "
        "Suggested fix: reject `rows < 1 || rows > SF_MAX_CHANNELS` and `cols < 0` after reading "
        "the header, and check for multiplication overflow before computing `dataend`."
    ),
}
for _ln in (318, 320, 322, 323):
    NOTES[f"libsndfile:src/mat4.c:{_ln}"] = _MAT4_NOTE


def lookup(slug: str, location: str) -> dict:
    for key, note in NOTES.items():
        k_slug, _, k_loc = key.partition(":")
        if k_slug == slug and location.endswith(k_loc):
            return note
    return {}
