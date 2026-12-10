#!/usr/bin/env bash
# hetzner_libsndfile_hunt.sh — Dedicated libsndfile OSS-Fuzz UBSan diagnostic
# and 4-hour ASan+UBSan bug-hunting campaign for Hetzner (2 cores / 3.7 GiB RAM).
#
#   ./scripts/hetzner_libsndfile_hunt.sh
#   ./scripts/hetzner_libsndfile_hunt.sh --asan-secs 7200 --ubsan-secs 7200
#   ./scripts/hetzner_libsndfile_hunt.sh --skip-ossfuzz-diag
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$LAB_ROOT"

if [[ -f /home/misango/anaconda3/bin/activate ]]; then
  # shellcheck disable=SC1091
  source /home/misango/anaconda3/bin/activate research_env
fi
export CC="${CC:-clang}"
export CXX="${CXX:-clang++}"

export FLAB_DOCKER=0
export FLAB_WORKERS="${FLAB_WORKERS:-2}"
export FLAB_RSS_MB="${FLAB_RSS_MB:-768}"
export FLAB_MALLOC_MB="${FLAB_MALLOC_MB:-512}"
export FLAB_MAX_LEN="${FLAB_MAX_LEN:-65536}"

asan_secs=7200
ubsan_secs=7200
skip_ossfuzz_diag=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --asan-secs)         asan_secs="$2"; shift 2 ;;
    --ubsan-secs)        ubsan_secs="$2"; shift 2 ;;
    --skip-ossfuzz-diag) skip_ossfuzz_diag=1; shift ;;
    -h|--help)
      sed -n '2,7p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

log() { echo "[$(date -u +"%H:%M:%S UTC")] $*"; }

log "=== Hetzner libsndfile Bug Hunt ==="
log "Arch: $(uname -m)  Workers: $FLAB_WORKERS  RSS limit: ${FLAB_RSS_MB}MB  max_len: $FLAB_MAX_LEN"
log "ASan pass: ${asan_secs}s  UBSan pass: ${ubsan_secs}s"

if [[ ! -d "source-repos/libsndfile" ]]; then
  log "Fetching libsndfile source..."
  ./scripts/fetch-sources.sh libsndfile
fi

# -------------------------------------------------------------------------- #
# Phase 1: OSS-Fuzz UBSan diagnostic (unsigned-integer-overflow)
# -------------------------------------------------------------------------- #
if [[ "$skip_ossfuzz_diag" == "0" ]]; then
  ossfuzz_bin="build/libsndfile/ubsan-ossfuzz/sndfile_fuzzer"
  if [[ ! -x "$ossfuzz_bin" ]] || ! "$ossfuzz_bin" -help=1 >/dev/null 2>&1; then
    log "=== Phase 1: Building OSS-Fuzz UBSan diagnostic binary (+unsigned-integer-overflow) ==="
    (
      cd "$LAB_ROOT/source-repos/libsndfile"
      cflags='-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined,unsigned-integer-overflow'
      export CC="${CC:-clang}" CXX="${CXX:-clang++}"
      export CFLAGS="$cflags" CXXFLAGS="$cflags"
      export LDFLAGS="-fsanitize=address,undefined,unsigned-integer-overflow"
      export LIB_FUZZING_ENGINE="-fsanitize=fuzzer"
      [[ -x ./configure ]] || autoreconf -vif >/dev/null 2>&1
      [[ -f Makefile ]] && make clean >/dev/null 2>&1 || true
      ./configure --disable-shared --enable-static --enable-ossfuzzers >/dev/null
      make -j"$FLAB_WORKERS" src/libsndfile.la >/dev/null
      make -j"$FLAB_WORKERS" ossfuzz/sndfile_fuzzer >/dev/null
    )
    mkdir -p "$LAB_ROOT/build/libsndfile/ubsan-ossfuzz"
    cp "$LAB_ROOT/source-repos/libsndfile/ossfuzz/sndfile_fuzzer" "$ossfuzz_bin"
  else
    log "=== Phase 1: Reusing existing $ossfuzz_bin ==="
  fi

  if [[ -d "work/libsndfile/submission" ]]; then
    log "Replaying work/libsndfile/submission through OSS-Fuzz UBSan diagnostic binary..."
    python3 tools/triage_bugs.py libsndfile work/libsndfile/submission \
      --binary "$ossfuzz_bin" --jobs "$FLAB_WORKERS" \
      --out work/libsndfile/triage-ossfuzz || true
  else
    log "WARN: work/libsndfile/submission not found; skipping Phase 1 replay"
  fi
fi

# -------------------------------------------------------------------------- #
# Phase 2: Dedicated ASan + UBSan bug-hunt passes
# -------------------------------------------------------------------------- #
ubsan_bin="build/libsndfile/ubsan/sndfile_fuzzer"
if [[ ! -f "build/libsndfile/ubsan/.ubsan-v2" ]] || [[ ! -x "$ubsan_bin" ]] || ! "$ubsan_bin" -help=1 >/dev/null 2>&1; then
  log "Building build/libsndfile/ubsan/sndfile_fuzzer..."
  tools/cloud_fuzz.sh build-ubsan libsndfile
fi

corpus="work/libsndfile/cloud/bugs-corpus"
asan_arts="work/libsndfile/cloud/bugs-asan"
ubsan_arts="work/libsndfile/cloud/bugs-ubsan"
mkdir -p "$corpus" "$asan_arts" "$ubsan_arts"

log "=== Phase 2: Assembling seed corpus into $corpus ==="
for d in \
  "work/libsndfile/submission" \
  "work/libsndfile/cloud/min" \
  "work/libsndfile/cloud/libfuzzer" \
  "work/libsndfile/corpus-hunt" \
  "work/libsndfile/corpus-alt" \
  work/libsndfile/gen* \
  "targets/libsndfile/seeds"; do
  [[ -d "$d" ]] || continue
  find "$d" -maxdepth 1 -type f -exec cp -n {} "$corpus/" \; 2>/dev/null || true
done
seed_count=$(find "$corpus" -maxdepth 1 -type f | wc -l)
log "Corpus size: $seed_count seed(s)"

rm -f /tmp/libFuzzerTemp.* 2>/dev/null || true
log "=== Pass 2a: ASan memory-error hunt (${asan_secs}s, halt_ubsan=0) ==="
UBSAN_OPTIONS="print_stacktrace=0:halt_on_error=0" \
ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:allocator_may_return_null=1:symbolize=1" \
  ./"$ubsan_bin" "$corpus" -fork="$FLAB_WORKERS" -max_total_time="$asan_secs" \
    -use_value_profile=1 -max_len="$FLAB_MAX_LEN" \
    -rss_limit_mb="$FLAB_RSS_MB" -malloc_limit_mb="$FLAB_MALLOC_MB" \
    -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
    -artifact_prefix="$asan_arts/" -print_final_stats=1 || true

rm -f /tmp/libFuzzerTemp.* 2>/dev/null || true
log "=== Pass 2b: UBSan defect hunt (${ubsan_secs}s, halt_ubsan=1) ==="
UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:allocator_may_return_null=1:symbolize=1" \
  ./"$ubsan_bin" "$corpus" -fork="$FLAB_WORKERS" -max_total_time="$ubsan_secs" \
    -use_value_profile=1 -max_len="$FLAB_MAX_LEN" \
    -rss_limit_mb="$FLAB_RSS_MB" -malloc_limit_mb="$FLAB_MALLOC_MB" \
    -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
    -artifact_prefix="$ubsan_arts/" -print_final_stats=1 || true

rm -f /tmp/libFuzzerTemp.* 2>/dev/null || true

# -------------------------------------------------------------------------- #
# Phase 3: Triage all discovered artifacts + updated corpus
# -------------------------------------------------------------------------- #
log "=== Phase 3: Triaging discovered artifacts and updated corpus ==="
python3 tools/triage_bugs.py libsndfile \
  "$asan_arts" "$ubsan_arts" "$corpus" \
  --binary "$ubsan_bin" --jobs "$FLAB_WORKERS" \
  --out work/libsndfile/triage-hunt || true

log "=== DONE ==="
log "OSS-Fuzz UBSan diagnostic summary: work/libsndfile/triage-ossfuzz/SUMMARY.md"
log "ASan+UBSan hunt triage summary:    work/libsndfile/triage-hunt/SUMMARY.md"
