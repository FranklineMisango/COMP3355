#!/usr/bin/env bash
# hetzner_campaign.sh — Native fuzzing campaign on Hetzner (ARM64/x86_64, no Docker).
#
# Builds + fuzzes native targets (cjson, pugixml, tinyxml2) using clang from conda,
# then merge/pack/submit each campaign.
#
#   ./scripts/hetzner_campaign.sh [--submit]
#
set -euo pipefail

LAB_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$LAB_ROOT"

# Toolchain: prefer the conda clang from research_env when it exists (the
# local workstation), otherwise fall back to the system clang (the Hetzner
# box ships Ubuntu clang 21). All paths are resolved at run time so the same
# script works on x86_64 (workstation) and aarch64 (Hetzner).
if [[ -f /home/misango/anaconda3/bin/activate ]]; then
  # shellcheck disable=SC1091
  source /home/misango/anaconda3/bin/activate research_env
fi
export CC="${CC:-clang}"
export CXX="${CXX:-clang++}"
# Some clang versions need gcc's libstdc++ headers exposed explicitly.
GCC_MAJOR="$(gcc -dumpversion 2>/dev/null | cut -d. -f1 || true)"
GCC_DIR="$(gcc -print-multiarch 2>/dev/null || true)"
if [[ -n "$GCC_MAJOR" && -d "/usr/lib/gcc/$GCC_DIR/$GCC_MAJOR" ]]; then
  export LIBRARY_PATH="/usr/lib/gcc/$GCC_DIR/$GCC_MAJOR:${LIBRARY_PATH:-}"
  export CPLUS_INCLUDE_PATH="/usr/include/c++/$GCC_MAJOR:/usr/include/$GCC_DIR/c++/$GCC_MAJOR:${CPLUS_INCLUDE_PATH:-}"
  export C_INCLUDE_PATH="/usr/include/$GCC_DIR:${C_INCLUDE_PATH:-}"
fi

export FLAB_URL="${FLAB_URL:-https://comp3355-fuzzing.lantern.cool}"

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
export FLAB_DOCKER=0  # Native mode on Hetzner

do_submit="${1:-0}"

log() { echo "[$(date -u +"%H:%M:%S UTC")] $*"; }

log "=== Hetzner Native Fuzzing Campaign ==="
log "Architecture: $(uname -m)"
log "Clang: $(clang --version 2>&1 | head -1)"
log ""

targets=(
  "cjson|45m"
  "pugixml|45m"
  "tinyxml2|45m"
  "muparser|45m"
)

for spec in "${targets[@]}"; do
  IFS='|' read -r slug dur <<< "$spec"

  entry="$(python3 -c "import json;print(json.load(open('targets/$slug/manifest.json'))['entry'].split('@')[0])")"
  bin="build/$slug/libfuzzer/$entry"
  if [[ ! -x "$bin" ]]; then
    log "Building $slug natively..."
    ./scripts/build-target.sh "$slug" libfuzzer --native 2>&1 | tail -3
  fi

  log "=== Fuzzing $slug for $dur (native, resuming corpus) ==="
  tools/cloud_fuzz.sh run "$slug" libfuzzer "$dur" 2>&1 | tail -5

  log "=== Merging $slug ==="
  tools/cloud_fuzz.sh merge "$slug" || {
    mkdir -p work/"$slug"/cloud/min
    cp -n work/"$slug"/cloud/libfuzzer/* work/"$slug"/cloud/min/ 2>/dev/null || true
  }

  log "=== Packing $slug ==="
  FLAB_USER= FLAB_PASSWORD= tools/cloud_fuzz.sh pack "$slug" || true

  pack_count=$(find "work/$slug/submission" -type f 2>/dev/null | wc -l)
  log "Packed $pack_count seed(s) for $slug"

  if [[ "$do_submit" == "1" && "$pack_count" -gt 0 ]]; then
    log "=== Submitting $slug ==="
    FLAB_USER="$FLAB_USER" FLAB_PASSWORD="$FLAB_PASSWORD" \
      ./scripts/submit-seeds.sh "$slug" work/"$slug"/submission/* || \
      log "WARN: submit failed for $slug (queue busy? retry manually)"
  else
    log "Step: Skipping submit (use --submit to actually send)"
  fi

  log "=== $slug DONE ==="
  sleep 5
done

log "=== HETZNER CAMPAIGN COMPLETE ==="
log "Check https://comp3355-fuzzing.lantern.cool/ for evaluation results."
