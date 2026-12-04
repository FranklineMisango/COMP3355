#!/usr/bin/env bash
# obscure_campaign.sh — run the "Subtle Logic Bugs & Obscure Code Paths" work
# from CODE_REVIEW_FINDINGS.md on the cloud box (Hetzner), end to end:
#
#   1. verify/refute each suspected logic bug (tools/verify_findings.sh)
#   2. triage the crash artifacts already sitting in work/<slug>/cloud/crashes
#   3. per target (cjson, pugixml, tinyxml2, muparser):
#        generate structure-aware seeds -> fuzz -> minimise by gcov *branch*
#        coverage -> pack -> submit
#   4. build ASan+UBSan binaries and run a short bug hunt over the new corpora,
#      then triage the artifacts into confirmable-vs-noise
#
#   ./scripts/obscure_campaign.sh [--submit] [--fuzz-minutes 30] [--skip-verify]
#
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$LAB_ROOT"

# Credentials come from the environment or the gitignored .flab-creds file in
# the lab root; never hardcode them (they must not end up in git history).
if [[ -z "${FLAB_USER:-}" || -z "${FLAB_PASSWORD:-}" ]]; then
  if [[ -f "$LAB_ROOT/.flab-creds" ]]; then
    # shellcheck disable=SC1091
    . "$LAB_ROOT/.flab-creds"
  fi
fi
if [[ -z "${FLAB_USER:-}" || -z "${FLAB_PASSWORD:-}" ]]; then
  echo "Set FLAB_USER/FLAB_PASSWORD (env or $LAB_ROOT/.flab-creds) before running." >&2
  exit 2
fi
export FLAB_USER FLAB_PASSWORD

do_submit=0
fuzz_minutes=30
skip_verify=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    --submit)       do_submit=1; shift ;;
    --skip-verify)  skip_verify=1; shift ;;
    --fuzz-minutes) fuzz_minutes="${2:-30}"; shift 2 ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

# Hetzner box: 2 cores / ~3.7 GiB — keep the fuzzers well inside the RAM.
export FLAB_DOCKER=0
export FLAB_WORKERS="${FLAB_WORKERS:-2}"
export FLAB_MAX_LEN="${FLAB_MAX_LEN:-4096}"
export FLAB_RSS_MB="${FLAB_RSS_MB:-1024}"
export FLAB_MALLOC_MB="${FLAB_MALLOC_MB:-512}"
export FLAB_BUILD_JOBS="${FLAB_BUILD_JOBS:-2}"
export FLAB_URL="${FLAB_URL:-https://comp3355-fuzzing.lantern.cool}"

TARGETS=(cjson pugixml tinyxml2 muparser)
LOG=work/obscure_campaign.log

log() { echo "[$(date -u +"%H:%M:%S UTC")] $*" | tee -a "$LOG"; }

# --------------------------------------------------------------------------
# Phase 1: verify the suspected logic bugs against the pinned sources
# --------------------------------------------------------------------------
if [[ "$skip_verify" == "0" ]]; then
  log "=== Phase 1: verifying suspected logic bugs ==="
  bash tools/verify_findings.sh 2>&1 | tee -a "$LOG"
else
  log "=== Phase 1: skipped (--skip-verify) ==="
fi

# --------------------------------------------------------------------------
# Phase 2: triage the crash artifacts from earlier campaigns
# --------------------------------------------------------------------------
log "=== Phase 2: triaging existing crash artifacts ==="
for slug in "${TARGETS[@]}"; do
  crash_dir="work/$slug/cloud/crashes"
  if [[ -d "$crash_dir" ]] && [[ -n "$(find "$crash_dir" -maxdepth 1 -type f | head -1)" ]]; then
    python3 tools/triage_bugs.py "$slug" "$crash_dir" 2>&1 | tee -a "$LOG" || true
  else
    log "$slug: no crash artifacts"
  fi
done

# --------------------------------------------------------------------------
# Phase 3: per-target smart campaign (gen -> fuzz -> gcov-min -> pack -> submit)
# --------------------------------------------------------------------------
submit_slug() { # submit_slug <slug> — retry while the single-slot queue is busy
  local slug="$1" attempt=0
  local files=(work/"$slug"/submission/*)
  if [[ ! -e "${files[0]:-}" ]]; then
    log "SKIP submit $slug: nothing packed"
    return 0
  fi
  while :; do
    attempt=$((attempt + 1))
    if ./scripts/submit-seeds.sh "$slug" "${files[@]}" >> "$LOG" 2>&1; then
      log "SUBMITTED $slug (${#files[@]} seed(s)) on attempt $attempt"
      return 0
    fi
    log "submit $slug attempt $attempt failed (queue busy?) — waiting 10m"
    sleep 600
  done
}

log "=== Phase 3: smart campaigns ==="
for slug in "${TARGETS[@]}"; do
  log "--- campaign start: $slug (${fuzz_minutes}m) ---"
  # Pass 0 so smart_campaign packs without submitting; submit_slug handles
  # single-slot queue retries cleanly without submitting the same batch twice.
  bash scripts/smart_campaign.sh "$slug" "$fuzz_minutes" 0 2>&1 | tee -a "$LOG" || true
  if [[ "$do_submit" == "1" ]]; then
    submit_slug "$slug"
  fi
  log "--- campaign done: $slug ---"
done

# --------------------------------------------------------------------------
# Phase 4: ASan+UBSan bug hunt over the new corpora
# --------------------------------------------------------------------------
build_ubsan() {
  local slug="$1" src="source-repos/$slug"
  local entry
  entry="$(python3 -c "import json;print(json.load(open('targets/$slug/manifest.json'))['entry'].split('@')[0])")"
  local out="build/$slug/ubsan"
  mkdir -p "$out"
  [[ -x "$out/$entry" ]] && return 0
  log "building $slug with address+undefined sanitizers"
  case "$slug" in
    cjson)
      clang -O1 -g -fsanitize=fuzzer,address,undefined \
        -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -I "$src" \
        "$src/fuzzing/cjson_read_fuzzer.c" "$src/cJSON.c" -o "$out/$entry" ;;
    pugixml)
      clang++ -O1 -g -std=c++11 -fsanitize=fuzzer,address,undefined \
        -I "$src/src" "$src/tests/fuzz_parse.cpp" "$src/src/pugixml.cpp" \
        -o "$out/$entry" ;;
    tinyxml2)
      clang++ -O1 -g -std=c++11 -fsanitize=fuzzer,address,undefined \
        -I "build/$slug/include-shim" -I "$src/include" -I "$src" \
        "targets/$slug/oss-fuzz/xmltest2.cpp" "$src/tinyxml2.cpp" \
        -o "$out/$entry" ;;
    muparser)
      [[ -f "build/$slug/cmake/libmuparser.a" ]] || \
        ./scripts/build-target.sh "$slug" libfuzzer --native >/dev/null 2>&1 || true
      clang++ -O1 -g -std=c++11 -fsanitize=fuzzer,address,undefined \
        -I "$src/include" "targets/$slug/oss-fuzz/$entry.cc" \
        "build/$slug/cmake/libmuparser.a" -o "$out/$entry" ;;
    *) return 0 ;;
  esac
}

log "=== Phase 4: ASan+UBSan bug hunt (10m per target) ==="
for slug in "${TARGETS[@]}"; do
  build_ubsan "$slug" || { log "ubsan build failed for $slug"; continue; }
  entry="$(python3 -c "import json;print(json.load(open('targets/$slug/manifest.json'))['entry'].split('@')[0])")"
  bin="build/$slug/ubsan/$entry"
  corpus="work/$slug/cloud/bugcorpus"
  arts="work/$slug/cloud/bugs"
  rm -rf "$corpus" "$arts"
  mkdir -p "$corpus" "$arts"
  for d in work/"$slug"/cloud/min work/"$slug"/gen_seeds targets/"$slug"/seeds; do
    [[ -d "$d" ]] || continue
    find "$d" -maxdepth 1 -type f -exec cp -n {} "$corpus/" \; 2>/dev/null || true
  done
  n=$(find "$corpus" -maxdepth 1 -type f | wc -l)
  log "hunting $slug: $n seed(s), 600s, 2 workers"
  halt_ubsan="${FLAB_UBSAN_HALT:-0}"
  UBSAN_OPTIONS="halt_on_error=$halt_ubsan:print_stacktrace=1" \
  ASAN_OPTIONS=abort_on_error=1:detect_leaks=0:allocator_may_return_null=1 \
    ./"$bin" "$corpus" -fork="$FLAB_WORKERS" -max_total_time=600 \
    -use_value_profile=1 -max_len="$FLAB_MAX_LEN" \
    -rss_limit_mb="$FLAB_RSS_MB" -malloc_limit_mb="$FLAB_MALLOC_MB" \
    -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
    -artifact_prefix="$arts/" -print_final_stats=1 >> "$LOG" 2>&1 || true
  log "$slug: $(find "$arts" -maxdepth 1 -type f | wc -l) artifact(s)"
  python3 tools/triage_bugs.py "$slug" "$arts" --binary "$bin" 2>&1 | tee -a "$LOG" || true
done

log "=== OBSCURE CAMPAIGN COMPLETE ==="
log "Verdicts: work/verify/VERIFICATION_REPORT.md"
log "Triage:   work/<slug>/cloud/triaged/ (confirmable findings + reproducers)"
log "Scores:   FLAB_USER=... FLAB_PASSWORD=... ./tools/flab_api.py score"
