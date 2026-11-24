#!/usr/bin/env bash
# verify_findings.sh — empirically confirm or refute each of the five
# suspected logic bugs from CODE_REVIEW_FINDINGS.md Part 1, against the
# pinned sources in source-repos/. These are one-shot checks (no fuzzing),
# designed to run on the cloud box (Hetzner) so nothing heavy runs locally.
#
#   ./tools/verify_findings.sh
#
# Output: work/verify/*.out (raw evidence) and
#         work/verify/VERIFICATION_REPORT.md (verdict summary).
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"

V=work/verify
mkdir -p "$V"
CC=gcc
CXX=g++

log() { echo "[verify] $*"; }

verdict() { # verdict bug<n> <confirmed|refuted|partial> <one-liner>
  echo "VERDICT $*" | tee -a "$V/verdicts.txt"
}

: > "$V/verdicts.txt"

# ===========================================================================
# Bug 1 — tinyxml2: duplicate attributes (XMLElement::ParseAttributes)
# ===========================================================================
log "Bug 1: tinyxml2 duplicate-attribute handling"
cat > "$V/check_tinyxml2_dup.cpp" <<'EOF'
#include <cstdio>
#include "tinyxml2.h"
using namespace tinyxml2;

static const char* errName(int e) {
    switch (e) {
        case XML_SUCCESS:                 return "XML_SUCCESS";
        case XML_ERROR_PARSING_ATTRIBUTE: return "XML_ERROR_PARSING_ATTRIBUTE";
        case XML_ERROR_MISMATCHED_ELEMENT:return "XML_ERROR_MISMATCHED_ELEMENT";
        case XML_ERROR_PARSING_ELEMENT:   return "XML_ERROR_PARSING_ELEMENT";
        default:                          return "other";
    }
}

static void runCase(const char* label, const char* xml) {
    XMLDocument doc;
    XMLError err = doc.Parse(xml);
    printf("[%s] parse=%d (%s) errorStr='%s'\n", label, (int)err, errName(err),
           err == XML_SUCCESS ? "n/a" : doc.ErrorStr());
    XMLElement* root = doc.RootElement();
    if (root) {
        int count = 0;
        for (const XMLAttribute* a = root->FirstAttribute(); a; a = a->Next()) {
            count++;
            printf("    attr[%d] name='%s' value='%s'\n", count, a->Name(), a->Value());
        }
        printf("    total attrs=%d\n", count);
    }
}

int main() {
    runCase("dup-exact", "<root a=\"1\" a=\"2\"/>");
    runCase("dup-3",     "<root a=\"1\" b=\"2\" a=\"3\"/>");
    runCase("dup-case",  "<root a=\"1\" A=\"2\"/>");
    runCase("unique-2",  "<root a=\"1\" b=\"2\"/>");

    // Verdict: the finding claims the duplicate is silently doubly linked.
    XMLDocument d;
    XMLError e = d.Parse("<root a=\"1\" a=\"2\"/>");
    if (e == XML_ERROR_PARSING_ATTRIBUTE) {
        printf("RESULT: duplicate IS detected and rejected (comment in source is stale)\n");
    } else {
        printf("RESULT: duplicate NOT detected — parse=%d (%s)\n", (int)e, errName(e));
    }
    return 0;
}
EOF
TINC=""
for cand in source-repos/tinyxml2/tinyxml2.h source-repos/tinyxml2/include/tinyxml2.h; do
  if [[ -f "$cand" ]]; then TINC="$(dirname "$cand")"; break; fi
done
[[ -n "$TINC" ]] || { echo "tinyxml2.h not found" >&2; exit 2; }
"$CXX" -O0 -g -I "$TINC" "$V/check_tinyxml2_dup.cpp" source-repos/tinyxml2/tinyxml2.cpp -o "$V/check_tinyxml2_dup"
"$V/check_tinyxml2_dup" | tee "$V/bug1_tinyxml2_dup.out"

if grep -q "duplicate IS detected" "$V/bug1_tinyxml2_dup.out"; then
  verdict bug1 refuted "tinyxml2 detects duplicate attributes and rejects the document; the 'doubly added' comment is stale"
else
  verdict bug1 confirmed "tinyxml2 silently doubly-links a duplicate attribute"
fi

# ===========================================================================
# Bug 2 — cJSON: parse_string scan-loop boundary vs copy pass
# ===========================================================================
log "Bug 2: cJSON parse_string scan/copy divergence"
cat > "$V/check_cjson_strings.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include "cJSON.h"

static int failures = 0;

/* Parse exactly the given bytes with require_null_terminated=0 (harness
 * default) and compare success + string value against expectation. */
static void expect(const char* label, const unsigned char* in, size_t len,
                   int want_ok, const char* want_value) {
    char* buf = (char*)in; /* ParseWithOpts needs a NUL somewhere; cases pass
                              explicit length only through the content, so we
                              rely on the caller appending a NUL. */
    cJSON* v = cJSON_ParseWithOpts(buf, NULL, 0);
    const char* got = (v && cJSON_IsString(v)) ? v->valuestring : NULL;
    int ok = (v != NULL);
    int pass = (ok == want_ok);
    if (pass && want_value) pass = (got && strcmp(got, want_value) == 0);
    printf("%s [%s]: ok=%d value=", pass ? "PASS" : "FAIL", label, ok);
    if (got) { printf("\""); for (const char* p = got; *p; p++) printf("\\x%02x", (unsigned char)*p); printf("\""); }
    else printf("(none)");
    if (!pass) {
        printf("   expected ok=%d", want_ok);
        if (want_value) printf(" value=\"%s\"", want_value);
        failures++;
    }
    printf("\n");
    if (v) cJSON_Delete(v);
}

/* Raw bytes, each NUL-terminated by the initialiser. */
static const unsigned char A[] = {0x22,0x5C,0x5C,0x22,0x22,0x00};                 /* "\\""    -> string "\"  */
static const unsigned char B[] = {0x22,0x5C,0x5C,0x5C,0x22,0x22,0x00};           /* "\\\""   -> string "\"" */
static const unsigned char C[] = {0x22,0x61,0x5C,0x5C,0x22,0x00};                /* "a\\"    -> string "a\" */
static const unsigned char D[] = {0x22,0x61,0x5C,0x22,0x22,0x00};                /* "a\""    -> string "a"" */
static const unsigned char E[] = {0x22,0x5C,0x75,0x30,0x30,0x34,0x31,0x22,0x00};/* "\u0041" -> "A"         */
static const unsigned char F[] = {0x22,0x5C,0x75,0x64,0x38,0x33,0x64,0x5C,0x75,0x64,0x65,0x30,0x30,0x22,0x00};
                                                              /* "\ud83d\ude00" -> U+1F600 */
static const unsigned char G[] = {0x22,0x5C,0x75,0x64,0x38,0x33,0x64,0x22,0x00};/* lone high surrogate   */
static const unsigned char H[] = {0x22,0x5C,0x75,0x64,0x65,0x30,0x30,0x22,0x00};/* lone low surrogate    */
static const unsigned char I[] = {0x22,0x5C,0x75,0x31,0x32,0x67,0x34,0x22,0x00};/* invalid hex digit     */
static const unsigned char J[] = {0x22,0x61,0x01,0x62,0x22,0x00};                /* raw control char     */
static const unsigned char K[] = {0x22,0x61,0x62,0x63,0x5C,0x00};                /* trailing backslash   */
static const unsigned char L[] = {0x22,0x61,0x62,0x22,0x78,0x00};                /* "ab" + trailing junk */
static const unsigned char M[] = {0x22,0x5C,0x5C,0x75,0x30,0x30,0x34,0x31,0x22,0x00};
                                                              /* "\\u0041" -> literal "\u0041" */

int main(void) {
    printf("cJSON linked from pinned sources\n");
    expect("A quote-backslash-quote",        A, sizeof A, 1, "\\");
    expect("B backslash+escaped-quote",      B, sizeof B, 1, "\\\"");
    expect("C a-escaped-backslash",          C, sizeof C, 1, "a\\");
    expect("D a-escaped-quote",              D, sizeof D, 1, "a\"");
    expect("E u0041",                        E, sizeof E, 1, "A");
    expect("F surrogate pair U+1F600",       F, sizeof F, 1, "\xF0\x9F\x98\x80");
    expect("G lone high surrogate",          G, sizeof G, 0, NULL);
    expect("H lone low surrogate",           H, sizeof H, 0, NULL);
    expect("I invalid hex in \\u escape",    I, sizeof I, 1, NULL);
    expect("J raw control char",             J, sizeof J, 1, "a\x01" "b");
    expect("K trailing lone backslash",      K, sizeof K, 0, NULL);
    expect("L trailing junk after string",   L, sizeof L, 1, "ab");
    expect("M escaped-backslash before \\u", M, sizeof M, 1, "\\u0041");

    printf(failures ? "RESULT: %d case(s) DIVERGED from expected\n"
                    : "RESULT: scan/copy boundary logic consistent on all tested cases\n",
           failures);
    return failures ? 1 : 0;
}
EOF
"$CC" -O0 -g -fsanitize=address -I source-repos/cjson \
  "$V/check_cjson_strings.c" source-repos/cjson/cJSON.c -o "$V/check_cjson_strings"
ASAN_OPTIONS=detect_leaks=0 "$V/check_cjson_strings" | tee "$V/bug2_cjson_strings.out" || true
if grep -q "RESULT: scan/copy boundary logic consistent" "$V/bug2_cjson_strings.out"; then
  verdict bug2 refuted "scan pass and copy pass agree on string boundaries in all backslash/quote/unterminated cases"
else
  verdict bug2 confirmed "cJSON scan pass mis-identifies the string boundary (see diverging case)"
fi

# ===========================================================================
# Bug 3 — cJSON: cJSON_SetValuestring self-assignment returns NULL
# ===========================================================================
log "Bug 3: cJSON_SetValuestring self-assignment"
cat > "$V/check_cjson_selfassign.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include "cJSON.h"

int main(void) {
    cJSON* obj = cJSON_CreateString("hello");
    if (!obj) { printf("CreateString failed\n"); return 2; }
    char* before = obj->valuestring;

    /* No-op self-assignment: should succeed and return the same string. */
    char* r1 = cJSON_SetValuestring(obj, obj->valuestring);
    printf("self-assign: before=%p '%.*s' -> %p %s\n",
           (void*)before, (int)strlen(before), before, (void*)r1,
           r1 ? "ok" : "NULL");

    /* Control: shrink in place (v1_len <= v2_len, non-overlapping). */
    char* r2 = cJSON_SetValuestring(obj, "hi");
    printf("shrink:      -> %p %s value='%s'\n", (void*)r2, r2 ? "ok" : "NULL",
           obj->valuestring ? obj->valuestring : "(null)");

    /* Control: grow (realloc path). */
    char* r3 = cJSON_SetValuestring(obj, "this is a much longer string");
    printf("grow:        -> %p %s value='%s'\n", (void*)r3, r3 ? "ok" : "NULL",
           obj->valuestring ? obj->valuestring : "(null)");

    if (r1 == NULL && before != NULL && obj->valuestring != NULL)
        printf("RESULT: self-assignment rejected with NULL on a valid no-op\n");
    else
        printf("RESULT: self-assignment accepted (no bug)\n");
    cJSON_Delete(obj);
    return 0;
}
EOF
"$CC" -O0 -g -I source-repos/cjson \
  "$V/check_cjson_selfassign.c" source-repos/cjson/cJSON.c -o "$V/check_cjson_selfassign"
"$V/check_cjson_selfassign" | tee "$V/bug3_cjson_selfassign.out" || true
if grep -q "RESULT: self-assignment rejected" "$V/bug3_cjson_selfassign.out"; then
  verdict bug3 confirmed "cJSON_SetValuestring(obj, obj->valuestring) returns NULL on a valid no-op self-assignment"
else
  verdict bug3 refuted "self-assignment succeeds"
fi

# ===========================================================================
# Bug 4 — cJSON_Utils: decode_array_index_from_pointer integer overflow
# ===========================================================================
log "Bug 4: cJSON_Utils JSON-pointer array-index overflow"
cat > "$V/check_cjson_utils_index.c" <<'EOF'
#include <stdio.h>
#include <string.h>
#include "cJSON.h"
#include "cJSON_Utils.h"

int main(void) {
    printf("size_t width: %zu bits\n", sizeof(size_t) * 8);
    cJSON* arr = cJSON_Parse("[100,200,300]");
    if (!arr) { printf("parse failed\n"); return 2; }

    static const char* pointers[] = {
        "/0",                        /* control: element 0        */
        "/3",                        /* control: out of range     */
        "/18446744073709551616",     /* 2^64      wraps to 0      */
        "/18446744073709551617",     /* 2^64 + 1  wraps to 1      */
        "/99999999999999999999999",  /* huge      wraps           */
    };
    size_t n = sizeof(pointers) / sizeof(pointers[0]);
    int bug = 0;
    for (size_t i = 0; i < n; i++) {
        cJSON* r = cJSONUtils_GetPointer(arr, pointers[i]);
        printf("pointer %-24s -> %s\n", pointers[i],
               r ? "ELEMENT" : "NULL");
        if (r && cJSON_IsNumber(r))
            printf("    value=%d (index wrapped!)\n", r->valueint);
        if ((i >= 3) && r) bug = 1; /* wrapped huge indexes must not resolve */
    }
    printf(bug ? "RESULT: huge pointer index overflows size_t and resolves to a WRONG element\n"
               : "RESULT: overflow does not resolve to an element (no observable bug)\n");
    cJSON_Delete(arr);
    return 0;
}
EOF
"$CC" -O0 -g -I source-repos/cjson \
  "$V/check_cjson_utils_index.c" source-repos/cjson/cJSON.c source-repos/cjson/cJSON_Utils.c \
  -o "$V/check_cjson_utils_index"
"$V/check_cjson_utils_index" | tee "$V/bug4_cjson_utils_index.out" || true
if grep -q "RESULT: huge pointer index overflows" "$V/bug4_cjson_utils_index.out"; then
  verdict bug4 confirmed "decode_array_index_from_pointer wraps on overflow and resolves /2^64/ to element 0"
else
  verdict bug4 refuted "no observable overflow effect on this architecture"
fi

# ===========================================================================
# Bug 5 — pugixml: latin-1 encoding alias gap in guess_buffer_encoding
# ===========================================================================
log "Bug 5: pugixml latin-1 alias handling"
cat > "$V/check_pugixml_enc.cpp" <<'EOF'
#include <cstdio>
#include <cstring>
#include "pugixml.hpp"

static void hexdump(const char* s) {
    for (; *s; s++) printf("%02x ", (unsigned char)*s);
}

static void runCase(const char* label, const char* enc) {
    char decl[256];
    /* 0xE9 = 'e-acute' in latin1; byte is INVALID as standalone UTF-8. */
    snprintf(decl, sizeof decl, "<?xml version=\"1.0\" encoding=\"%s\"?><r>\xe9</r>", enc);
    pugi::xml_document doc;
    pugi::xml_parse_result res =
        doc.load_buffer(decl, strlen(decl), pugi::parse_default, pugi::encoding_auto);
    const char* t = doc.child("r").text().as_string();
    printf("[%-12s] status=%s text-bytes=", label, res ? "ok" : res.description());
    hexdump(t);
    printf("\n");
}

int main(void) {
    runCase("iso-8859-1", "iso-8859-1");
    runCase("latin1",     "latin1");
    runCase("latin-1",    "latin-1");
    runCase("ISO-8859-15","ISO-8859-15");
    runCase("iso-8859-15","iso-8859-15");
    runCase("us-ascii",   "us-ascii");
    runCase("(none)",     "");
    return 0;
}
EOF
"$CXX" -O0 -g -std=c++11 -I source-repos/pugixml/src \
  "$V/check_pugixml_enc.cpp" source-repos/pugixml/src/pugixml.cpp -o "$V/check_pugixml_enc"
"$V/check_pugixml_enc" | tee "$V/bug5_pugixml_enc.out" || true
if grep -q "iso-8859-1.*text-bytes=c3 a9" "$V/bug5_pugixml_enc.out" \
   && grep -q "latin1.*text-bytes=c3 a9" "$V/bug5_pugixml_enc.out" \
   && ! grep -q "latin-1.*text-bytes=c3 a9" "$V/bug5_pugixml_enc.out"; then
  verdict bug5 confirmed "recognised aliases (iso-8859-1, latin1) transcode 0xE9 to UTF-8 (c3 a9), while 'latin-1' falls through to UTF-8 and mis-decodes"
else
  verdict bug5 partial "alias behaviour differs from prediction — inspect bug5_pugixml_enc.out"
fi

# ===========================================================================
# Summary
# ===========================================================================
log "Writing verification report"
{
  echo "# Findings Verification Report — $(date -u +"%Y-%m-%d %H:%M UTC")"
  echo
  echo "Checks run against the pinned sources in \`source-repos/\` on $(hostname) ($(uname -m))."
  echo
  echo "| Bug | Status | Evidence |"
  echo "|-----|--------|----------|"
  while read -r line; do
    [[ "$line" == VERDICT* ]] || continue
    set -- $line
    echo "| $2 | $3 | ${line#VERDICT $2 $3 } |"
  done < "$V/verdicts.txt"
  echo
  echo "Raw outputs:"
  echo
  for f in "$V"/bug*.out; do
    echo "- [$(basename "$f")](verify/$(basename "$f"))"
  done
} > "$V/VERIFICATION_REPORT.md"

echo
echo "=== Verdicts ==="
cat "$V/verdicts.txt"
echo
echo "Report: $V/VERIFICATION_REPORT.md"
