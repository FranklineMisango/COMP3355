#!/usr/bin/env bash
# One command to get this lab ready on your machine.
#
#   ./scripts/setup-lab.sh                 # every target, libFuzzer builds
#   ./scripts/setup-lab.sh cjson pugixml   # only these targets
#   ./scripts/setup-lab.sh --engine afl    # build the AFL++ binaries instead
#   ./scripts/setup-lab.sh --engine both   # build both engines
#
# It downloads the pinned source of each target and compiles the target for the
# fuzzers you asked for, so you can immediately start fuzzing:
#
#   ./scripts/fuzz-target.sh cjson libfuzzer 300
#   FLAB_USER=u1234 FLAB_PASSWORD='<your password>' ./scripts/submit-seeds.sh cjson <seed files>
#
# Nothing here needs root; Docker is used only when a target must be built with
# the OSS-Fuzz toolchain (the big targets) or when you fuzz on macOS/Windows.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"

engine="libfuzzer"
targets=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --engine) engine="$2"; shift 2 ;;
    --engine=*) engine="${1#*=}"; shift ;;
    -h|--help) sed -n '2,18p' "$0"; exit 0 ;;
    -*) echo "unknown option: $1" >&2; exit 2 ;;
    *) targets+=("$1"); shift ;;
  esac
done

if [[ ${#targets[@]} -eq 0 ]]; then
  mapfile -t targets < <(ls targets | grep -v '^README' | sort)
fi

case "$engine" in
  libfuzzer|afl) engines=("$engine") ;;
  both) engines=(libfuzzer afl) ;;
  *) echo "--engine must be libfuzzer, afl or both" >&2; exit 2 ;;
esac

command -v python3 >/dev/null || { echo "python3 is required" >&2; exit 1; }
have_docker=0
if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  have_docker=1
fi

echo "Fuzzing lab setup"
echo "  targets : ${targets[*]}"
echo "  engines : ${engines[*]}"
if [[ "$have_docker" == "1" ]]; then
  echo "  docker  : available (used for targets that need the OSS-Fuzz toolchain)"
else
  echo "  docker  : not available (native builds only: cjson, pugixml, tinyxml2)"
fi
echo

# 1. Pinned source for every target that upstream publishes as a git revision.
echo "== fetching pinned sources =="
./scripts/fetch-sources.sh "${targets[@]}" || echo "(some targets have no git pin; see the messages above)"

# 2. Compile the target for each requested engine.
native_ok() {
  case "$1" in
    cjson|pugixml|tinyxml2) return 0 ;;
    *) return 1 ;;
  esac
}

declare -a built=() failed=()
for slug in "${targets[@]}"; do
  for chosen in "${engines[@]}"; do
    if native_ok "$slug"; then
      echo "== building $slug ($chosen, native) =="
      if ./scripts/build-target.sh "$slug" "$chosen" --native; then
        built+=("$slug/$chosen")
        continue
      fi
      echo "-- native build failed, falling back to the container toolchain --" >&2
    fi
    if [[ "$have_docker" != "1" ]]; then
      echo "   skipping $slug ($chosen): needs Docker" >&2
      failed+=("$slug/$chosen")
      continue
    fi
    echo "== building $slug ($chosen, OSS-Fuzz container) =="
    if ./scripts/build-target.sh "$slug" "$chosen" --oss-fuzz; then
      built+=("$slug/$chosen")
    else
      failed+=("$slug/$chosen")
    fi
  done
done

# 3. Summary.
echo
echo "================= ready ================="
for slug in "${targets[@]}"; do
  for chosen in "${engines[@]}"; do
    entry="$(python3 -c "import json;print(json.load(open('targets/$slug/manifest.json'))['entry'].split('@')[0])")"
    binary="build/$slug/$chosen/$entry"
    if [[ -x "$binary" ]]; then
      printf '  %-14s %-10s %s\n' "$slug" "$chosen" "$binary"
    fi
  done
done

if [[ ${#failed[@]} -gt 0 ]]; then
  echo
  echo "Not built: ${failed[*]}" >&2
  echo "Targets with dependencies outside the native set need Docker." >&2
fi

cat <<'EOF'

Next steps
  1. fuzz:    ./scripts/fuzz-target.sh <slug> <libfuzzer|afl> 300
  2. submit:  FLAB_USER=<id> FLAB_PASSWORD=<pw> \
                ./scripts/submit-seeds.sh <slug> build/<slug>/libfuzzer/corpus/*
  3. review:  open the lab website, "My report" on the target card

Documents: README.md, docs/workflow.md, docs/fuzzers.md, docs/build-locally.md
EOF
