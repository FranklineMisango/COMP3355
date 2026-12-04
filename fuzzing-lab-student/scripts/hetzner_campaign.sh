#!/usr/bin/env bash
# hetzner_campaign.sh — Native fuzzing campaign on Hetzner (ARM64/x86_64, no Docker).
#
# Builds, fuzzes, merges, packs, and optionally submits ALL 10 lab targets,
# plus an ASan+UBSan bug-hunting pass on targets with known sanitizer candidates.
#
#   ./scripts/hetzner_campaign.sh                        # fuzz all, no submit
#   ./scripts/hetzner_campaign.sh --submit               # fuzz all + submit
#   ./scripts/hetzner_campaign.sh --submit --bugs        # fuzz + bug-hunt + submit
#   ./scripts/hetzner_campaign.sh --target libsndfile     # single target
#   ./scripts/hetzner_campaign.sh --target libsndfile --bugs --submit
#   ./scripts/hetzner_campaign.sh --duration 2h          # override every duration
#
# Per-target default durations (tuned to branch-universe size and score gap):
#   libsndfile   8h   (biggest coverage gap + 69 bug candidates)
#   libjpeg-turbo 8h  (56 834 branches, nearly untouched)
#   libvpx       8h   (41 637 branches, nearly untouched)
#   mpg123       4h   (12 383 branches)
#   muparser     4h   (11 834 branches + 17 bug candidates)
#   libwebp      2h   (20 622 branches, already at 35%)
#   giflib       2h   (3 207 branches, small target)
#   cjson        2h   (878 branches, near ceiling)
#   pugixml      2h   (5 054 branches)
#   tinyxml2     2h   (1 011 branches, near ceiling)
#
# The script resumes existing corpora (work/<slug>/cloud/libfuzzer/), so it can
# be re-run safely — interrupted campaigns pick up where they left off.
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$LAB_ROOT"

# -------------------------------------------------------------------------- #
# Toolchain: prefer the conda clang from research_env when it exists (the local
# workstation), otherwise fall back to the system clang (the Hetzner box ships
# Ubuntu clang 21). Resolved at run time so the same script works on x86_64
# (workstation) and aarch64 (Hetzner).
# -------------------------------------------------------------------------- #
if [[ -f /home/misango/anaconda3/bin/activate ]]; then
  # shellcheck disable=SC1091
  source /home/misango/anaconda3/bin/activate research_env
fi
export CC="${CC:-clang}"
export CXX="${CXX:-clang++}"
# Some clang versions need gcc's libstdc++ headers exposed explicitly,
# otherwise the linker cannot find -lstdc++ (common with conda clang).
GCC_MAJOR="$(gcc -dumpversion 2>/dev/null | cut -d. -f1 || true)"
GCC_DIR="$(gcc -print-multiarch 2>/dev/null || true)"
if [[ -n "$GCC_MAJOR" && -d "/usr/lib/gcc/$GCC_DIR/$GCC_MAJOR" ]]; then
  export LIBRARY_PATH="/usr/lib/gcc/$GCC_DIR/$GCC_MAJOR:${LIBRARY_PATH:-}"
  export CPLUS_INCLUDE_PATH="/usr/include/c++/$GCC_MAJOR:/usr/include/$GCC_DIR/c++/$GCC_MAJOR:${CPLUS_INCLUDE_PATH:-}"
  export C_INCLUDE_PATH="/usr/include/$GCC_DIR:${C_INCLUDE_PATH:-}"
fi

export FLAB_URL="${FLAB_URL:-https://comp3355-fuzzing.lantern.cool}"

# Credentials from the environment or the gitignored .flab-creds file in the
# lab root; never hardcode them (they must not end up in git history).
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
export FLAB_DOCKER=0  # Native mode on Hetzner / workstation

# Resource limits (tune via environment)
export FLAB_WORKERS="${FLAB_WORKERS:-$(nproc)}"
export FLAB_MAX_LEN="${FLAB_MAX_LEN:-4096}"
export FLAB_RSS_MB="${FLAB_RSS_MB:-4096}"
export FLAB_MALLOC_MB="${FLAB_MALLOC_MB:-2048}"

# -------------------------------------------------------------------------- #
# Argument parsing
# -------------------------------------------------------------------------- #
do_submit=0
do_bugs=0
single_target=""
override_duration=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --submit) do_submit=1; shift ;;
    --bugs)   do_bugs=1; shift ;;
    --target) single_target="$2"; shift 2 ;;
    --duration) override_duration="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

log() { echo "[$(date -u +"%H:%M:%S UTC")] $*"; }

# -------------------------------------------------------------------------- #
# Target definitions: slug|default_fuzz_duration|bug_hunt_duration
# bug_hunt_duration is empty for targets we don't bug-hunt.
# -------------------------------------------------------------------------- #
ALL_TARGETS=(
  "libsndfile|8h|30m"
  "libjpeg-turbo|8h|"
  "libvpx|8h|"
  "mpg123|4h|"
  "muparser|4h|30m"
  "libwebp|2h|"
  "giflib|2h|"
  "cjson|2h|"
  "pugixml|2h|"
  "tinyxml2|2h|"
)

# -------------------------------------------------------------------------- #
# Helpers
# -------------------------------------------------------------------------- #
manifest_entry() {
  python3 -c "import json;print(json.load(open('targets/$1/manifest.json'))['entry'].split('@')[0])"
}

ensure_source() {
  local slug="$1"
  if [[ ! -d "source-repos/$slug" ]]; then
    log "  Fetching source for $slug ..."
    ./scripts/fetch-sources.sh "$slug" 2>&1 | tail -2 || true
  fi
}

build_target() {
  local slug="$1" entry bin cand
  entry="$(manifest_entry "$slug")"
  bin="build/$slug/libfuzzer/$entry"
  for cand in "$bin" "${bin}2" "${bin}_exec" "${bin}_copy"; do
    if [[ -x "$cand" ]]; then
      log "  Binary already built: $cand"
      return 0
    fi
  done
  ensure_source "$slug"
  log "  Building $slug (native) ..."
  if ./scripts/build-target.sh "$slug" libfuzzer --native 2>&1 | tail -5; then
    log "  Build OK: $bin"
  else
    log "  WARN: native build failed for $slug — falling back to OSS-Fuzz route"
    if command -v docker >/dev/null 2>&1; then
      ./scripts/build-target.sh "$slug" libfuzzer 2>&1 | tail -5 || {
        log "  ERROR: both native and OSS-Fuzz builds failed for $slug"
        return 1
      }
    else
      log "  ERROR: Docker not available for OSS-Fuzz fallback; skipping $slug"
      return 1
    fi
  fi
}

run_bughunt() {
  local slug="$1" dur="$2" entry bin
  entry="$(manifest_entry "$slug")"
  bin="build/$slug/libfuzzer/$entry"
  local arts="work/$slug/cloud/bugs"
  mkdir -p "$arts"

  log "  Bug-hunting $slug for $dur ..."
  if [[ "$slug" == "libsndfile" ]]; then
    # cloud_fuzz.sh has a dedicated ASan+UBSan build for libsndfile.
    tools/cloud_fuzz.sh run "$slug" bugs "$dur" 2>&1 | tail -6 || true
  else
    # For other targets the libfuzzer binary already has ASan. Run it with
    # -ignore_crashes=1 so it saves crash artifacts and keeps going.
    if [[ ! -x "$bin" ]]; then
      log "  SKIP bug-hunt: no binary for $slug"
      return 0
    fi
    local corpus="work/$slug/cloud/bugs-corpus"
    mkdir -p "$corpus"
    for d in "work/$slug/cloud/min" "work/$slug/submission" "targets/$slug/seeds"; do
      [[ -d "$d" ]] && find "$d" -maxdepth 1 -type f -exec cp -n {} "$corpus/" \; 2>/dev/null || true
    done
    local halt_ubsan="${FLAB_UBSAN_HALT:-0}"
    ASAN_OPTIONS="detect_leaks=0:abort_on_error=1:symbolize=1:allocator_may_return_null=1" \
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=$halt_ubsan" \
      ./"$bin" "$corpus" -max_total_time="$(( ${dur%m} * 60 ))" \
        -ignore_crashes=1 -ignore_ooms=1 -ignore_timeouts=1 \
        -rss_limit_mb="$FLAB_RSS_MB" -malloc_limit_mb="$FLAB_MALLOC_MB" \
        -artifact_prefix="$arts/" -print_final_stats=1 2>&1 | tail -6 || log "  WARN: bug-hunt run exited non-zero for $slug"
  fi

  local n; n=$(find "$arts" -type f 2>/dev/null | wc -l)
  log "  Bug-hunt artifacts: $n"
  if [[ "$n" -gt 0 ]]; then
    log "  Triaging $slug crash artifacts ..."
    python3 tools/triage_bugs.py "$slug" "$arts" --binary "$bin" 2>&1 | tail -15 || true
  fi
}

# -------------------------------------------------------------------------- #
# Main
# -------------------------------------------------------------------------- #
log "=== Hetzner Native Fuzzing Campaign ==="
log "Architecture: $(uname -m)  CPUs: $(nproc)  Workers: $FLAB_WORKERS"
log "Clang: $(clang --version 2>&1 | head -1)"
log "Submit: $([[ $do_submit == 1 ]] && echo yes || echo no)  Bug-hunt: $([[ $do_bugs == 1 ]] && echo yes || echo no)"
if [[ -n "$single_target" ]]; then log "Single target: $single_target"; fi
log ""

# Build the work list
targets=()
for spec in "${ALL_TARGETS[@]}"; do
  IFS='|' read -r slug dur bug_dur <<< "$spec"
  if [[ -n "$single_target" && "$slug" != "$single_target" ]]; then continue; fi
  if [[ -n "$override_duration" ]]; then dur="$override_duration"; fi
  targets+=("$slug|$dur|$bug_dur")
done

if [[ ${#targets[@]} -eq 0 ]]; then
  log "No targets matched."
  exit 1
fi

total=${#targets[@]}
idx=0
for spec in "${targets[@]}"; do
  IFS='|' read -r slug dur bug_dur <<< "$spec"
  idx=$((idx + 1))
  log "================================================================"
  log "=== [$idx/$total] $slug  (fuzz $dur${bug_dur:+, bugs $bug_dur}) ==="
  log "================================================================"

  # 1. Build
  if ! build_target "$slug"; then
    log "  SKIP $slug (build failed)"
    continue
  fi

  # 2. Fuzz (libFuzzer / FuzzTest, resumes existing corpus)
  log "  Fuzzing $slug for $dur (resuming corpus) ..."
  if ! tools/cloud_fuzz.sh run "$slug" libfuzzer "$dur" 2>&1 | tail -5; then
    log "  WARN: fuzz run failed for $slug (continuing with existing corpus)"
  fi

  # 3. Merge
  log "  Merging $slug ..."
  if ! tools/cloud_fuzz.sh merge "$slug" 2>&1 | tail -3; then
    log "  WARN: merge failed for $slug; copying raw corpus as fallback"
    mkdir -p "work/$slug/cloud/min"
    cp -n "work/$slug/cloud/libfuzzer/"* "work/$slug/cloud/min/" 2>/dev/null || true
  fi

  # 4. Pack
  log "  Packing $slug ..."
  if ! FLAB_USER= FLAB_PASSWORD= tools/cloud_fuzz.sh pack "$slug" 2>&1 | tail -2; then
    log "  WARN: pack failed for $slug"
  fi
  local_pack_count=$(find "work/$slug/submission" -type f 2>/dev/null | wc -l)
  log "  Packed $local_pack_count seed(s) for $slug"

  # 5. Bug-hunt (optional)
  if [[ "$do_bugs" == "1" && -n "$bug_dur" ]]; then
    run_bughunt "$slug" "$bug_dur"
  fi

  # 6. Submit (optional)
  if [[ "$do_submit" == "1" && "$local_pack_count" -gt 0 ]]; then
    log "  Submitting $slug ..."
    attempt=0
    while true; do
      attempt=$((attempt + 1))
      output=$(FLAB_USER="$FLAB_USER" FLAB_PASSWORD="$FLAB_PASSWORD" \
        ./scripts/submit-seeds.sh "$slug" work/"$slug"/submission/* 2>&1) || true
      if echo "$output" | grep -q "Queued:"; then
        log "  $slug QUEUED"
        break
      elif echo "$output" | grep -q "still busy"; then
        log "  $slug busy (409), retry $attempt in 30s ..."
        [[ $attempt -ge 10 ]] && { log "  $slug giving up after 10 attempts"; break; }
        sleep 30
      elif echo "$output" | grep -q "Login failed\|401\|csrf\|must_change"; then
        log "  $slug auth failed — check FLAB_USER/FLAB_PASSWORD"
        break
      else
        log "  $slug submit failed: $(echo "$output" | tail -1)"
        break
      fi
    done
  else
    log "  Skipping submit (use --submit to send)"
  fi

  log "=== $slug DONE ==="
  sleep 5
done

log ""
log "=== HETZNER CAMPAIGN COMPLETE ==="
log "Targets processed: $total"
log "Check https://comp3355-fuzzing.lantern.cool/ for evaluation results."
if [[ "$do_bugs" == "1" ]]; then
  log ""
  log "Bug-hunt artifacts are in work/<slug>/cloud/bugs/ and triaged reports"
  log "in work/<slug>/triaged/. Email each confirmable finding to the tutor"
  log "(use tools/bug_report_TEMPLATE.md) to claim the +10 bug bonus."
fi
