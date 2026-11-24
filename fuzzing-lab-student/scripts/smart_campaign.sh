#!/usr/bin/env bash
# smart_campaign.sh — Creative fuzzing: find uncovered branches, generate
# targeted seeds, keep only those that add marginal coverage, then submit.
#
#   ./scripts/smart_campaign.sh <slug> [--fuzz-minutes 60] [--submit]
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

slug="${1:-}"
fuzz_minutes="${2:-60}"
do_submit="${3:-0}"

if [[ -z "$slug" ]]; then
  echo "Usage: $0 <slug> [--fuzz-minutes 60] [--submit]" >&2
  echo "Known targets: cjson pugixml tinyxml2 giflib libjpeg-turbo libsndfile libvpx mpg123 muparser libwebp" >&2
  exit 2
fi
[[ -f "targets/$slug/manifest.json" ]] || { echo "unknown target: $slug" >&2; exit 2; }

log() { echo "[$(date -u +"%H:%M:%S UTC")] $*"; }

entry="$(python3 -c "import json;print(json.load(open('targets/$slug/manifest.json'))['entry'].split('@')[0])")"
bin="build/$slug/libfuzzer/$entry"
if [[ ! -x "$bin" ]]; then
  log "Binary $bin missing — building first..."
  ./scripts/build-target.sh "$slug" libfuzzer --native || ./scripts/build-target.sh "$slug" libfuzzer --oss-fuzz
fi
# --------------------------------------------------------------------------
# Step 1: Build coverage binary + measure current corpus coverage
# --------------------------------------------------------------------------
log "Step 1: Building coverage binary for $slug ..."
./tools/seed_coverage.sh "$slug" work/"$slug"/cloud/libfuzzer/* 2>&1 | tail -3 || true

echo ""
log "Step 2: Finding uncovered branches (gcov) ..."
cov_dir="build/$slug/bin-gcov"
gcov_file=$(find "$cov_dir" -name "*.gcov" | head -1)
if [[ -n "$gcov_file" && -f "$gcov_file" ]]; then
  log "Uncovered branches in $slug:"
  python3 tools/uncovered.py "$gcov_file" --top 15 || true
else
  log "No gcov file found yet — coverage binary may need manual build."
fi

# --------------------------------------------------------------------------
# Step 2b: Run seed generators for this target (structured inputs)
# --------------------------------------------------------------------------
log "Step 2b: Running seed generators for $slug ..."
gen_dir="work/$slug/gen_seeds"
mkdir -p "$gen_dir"

case "$slug" in
  cjson)
    python3 tools/seedgen_cjson.py --out "$gen_dir" 2>/dev/null || true
    ;;
  pugixml|tinyxml2)
    python3 tools/seedgen_xml.py --out "$gen_dir" 2>/dev/null || true
    python3 tools/seedgen_xml_edges.py --out "$gen_dir" 2>/dev/null || true
    ;;
  libjpeg-turbo)
    python3 tools/seedgen_jpeg.py --out "$gen_dir" 2>/dev/null || true
    ;;
  libsndfile)
    python3 tools/seedgen_sndfile.py --out "$gen_dir" 2>/dev/null || true
    python3 tools/seedgen_sndfile_meta.py --out "$gen_dir" 2>/dev/null || true
    python3 tools/seedgen_sndfile_fields.py --out "$gen_dir" 2>/dev/null || true
    python3 tools/seedgen_sndfile_blocks.py --out "$gen_dir" 2>/dev/null || true
    python3 tools/seedgen_sndfile_legacy.py --out "$gen_dir" 2>/dev/null || true
    python3 tools/seedgen_sndfile_meta2.py --out "$gen_dir" 2>/dev/null || true
    ;;
  muparser)
    python3 tools/seedgen_muparser.py --out "$gen_dir" 2>/dev/null || true
    python3 tools/seedgen_muparser_deep.py --out "$gen_dir" 2>/dev/null || true
    ;;
  libvpx)
    python3 tools/seedgen_vpx.py --out "$gen_dir" 2>/dev/null || true
    ;;
  libwebp)
    python3 tools/seedgen_webp.py --out "$gen_dir" 2>/dev/null || true
    ;;
  mpg123)
    python3 tools/seedgen_mpg123.py --out "$gen_dir" 2>/dev/null || true
    ;;
  giflib)
    python3 tools/seedgen_giflib.py --out "$gen_dir" 2>/dev/null || true
    ;;
esac

gen_count=$(find "$gen_dir" -type f 2>/dev/null | wc -l)
log "Generated $gen_count new seed(s) for $slug"
# --------------------------------------------------------------------------
# Step 3: Fuzz with libFuzzer (resume existing corpus)
# --------------------------------------------------------------------------
log "Step 3: Fuzzing $slug for ${fuzz_minutes}m (resuming corpus) ..."
fuzz_secs=$((fuzz_minutes * 60))
seed_args=(work/"$slug"/gen_seeds)
if [[ -d work/"$slug"/cloud/min ]] && [[ -n "$(find work/"$slug"/cloud/min -maxdepth 1 -type f | head -1)" ]]; then
  seed_args+=(work/"$slug"/cloud/min)
fi
tools/cloud_fuzz.sh run "$slug" libfuzzer "$fuzz_secs" "${seed_args[@]}" 2>&1 | tail -5 || true

# --------------------------------------------------------------------------
# Step 4: Merge + measure per-seed marginal coverage
# --------------------------------------------------------------------------
log "Step 4: Minimise the raw corpus by gcov *branch* coverage (the evaluator's metric) ..."
mkdir -p work/"$slug"/cloud/min
min_args=(work/"$slug"/cloud/libfuzzer work/"$slug"/gen_seeds)
if [[ -d work/"$slug"/cloud/min ]] && [[ -n "$(find work/"$slug"/cloud/min -maxdepth 1 -type f | head -1)" ]]; then
  min_args+=(work/"$slug"/cloud/min)
fi
python3 tools/gcov_min.py "$slug" work/"$slug"/cloud/min "${min_args[@]}" 2>&1 | tail -4 || \
  { echo "== gcov_min failed; falling back to LLVM -merge=1" >&2; \
    tools/cloud_fuzz.sh merge "$slug" work/"$slug"/cloud/min || true; }

log "Step 4b: done — kept $(find work/"$slug"/cloud/min -type f 2>/dev/null | wc -l) gcov-unique seeds"

# --------------------------------------------------------------------------
# Step 5b: Pack submission (20 MiB cap) — only unique, smallest-first
# --------------------------------------------------------------------------
log "Step 5b: Packing submission for $slug ..."
FLAB_USER= FLAB_PASSWORD= tools/cloud_fuzz.sh pack "$slug" || true

pack_count=$(find "work/$slug/submission" -type f 2>/dev/null | wc -l)
log "Packed $pack_count seed(s) for $slug"

# --------------------------------------------------------------------------
# Step 6: Submit
# --------------------------------------------------------------------------
if [[ "$do_submit" == "1" ]]; then
  log "Step 6: Submitting $slug ..."
  if [[ "$pack_count" -gt 0 ]]; then
    if [[ -z "${FLAB_USER:-}" || -z "${FLAB_PASSWORD:-}" ]]; then
      log "WARN: FLAB_USER/FLAB_PASSWORD not set — add them to $LAB_ROOT/.flab-creds"
    else
      ./scripts/submit-seeds.sh "$slug" work/"$slug"/submission/* || \
        log "WARN: submit failed for $slug (queue busy? retry manually)"
    fi
  else
    log "SKIP submit: no seeds packed for $slug"
  fi
else
  log "Step 6: Skipping submit (use --submit to actually send)"
  log "Submit manually with:"
  log "  FLAB_USER=... FLAB_PASSWORD=... ./scripts/submit-seeds.sh $slug work/$slug/submission/*"
fi

log "=== $slug smart campaign complete ==="