#!/usr/bin/env bash
# Run a fuzzing campaign against a target you built yourself.
#
#   ./scripts/fuzz-target.sh <slug> <libfuzzer|afl> [seconds]
#
# libFuzzer: starts from the preliminary corpus, mutates, and keeps inputs that
#            reach new coverage. Interesting inputs land in
#            build/<slug>/libfuzzer/corpus/.
# AFL++:     runs afl-fuzz against the AFL-instrumented binary and writes
#            findings to build/<slug>/afl/out/.
#
# The target binaries are Linux executables. On Linux they run directly; on
# macOS/Windows the script runs the campaign inside Docker, preferring the
# OSS-Fuzz project image (which has the right runtime libraries) and falling
# back to ubuntu:24.04. Override with FLAB_FUZZ_IMAGE=<image>.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"

slug="${1:-}"
engine="${2:-libfuzzer}"
seconds="${3:-60}"

if [[ -z "$slug" || ! -f "targets/$slug/manifest.json" ]]; then
  echo "Usage: $0 <slug> [libfuzzer|afl] [seconds]" >&2
  echo "Known targets: $(ls targets | grep -v README | tr '\n' ' ')" >&2
  exit 2
fi
if [[ "$engine" != "libfuzzer" && "$engine" != "afl" ]]; then
  echo "Unknown engine: $engine (expected libfuzzer or afl)" >&2
  exit 2
fi

entry="$(python3 -c "import json;print(json.load(open('targets/$slug/manifest.json'))['entry'].split('@')[0])")"
project="$(python3 -c "import json;print(json.load(open('targets/$slug/manifest.json')).get('oss_fuzz_project') or '')")"
out="build/$slug/$engine"
target="$out/$entry"

if [[ ! -x "$target" ]]; then
  echo "$target not found; run ./scripts/build-target.sh $slug $engine first." >&2
  exit 1
fi

default_platform() {
  case "$(uname -m)" in
    arm64|aarch64) echo linux/arm64 ;;
    *) echo linux/amd64 ;;
  esac
}

fuzz_image() {
  if [[ -n "${FLAB_FUZZ_IMAGE:-}" ]]; then
    echo "$FLAB_FUZZ_IMAGE"
    return
  fi
  if [[ -n "$project" ]] && docker image inspect "gcr.io/oss-fuzz/$project" >/dev/null 2>&1; then
    echo "gcr.io/oss-fuzz/$project"
  else
    echo "ubuntu:24.04"
  fi
}

# Run a shell command against the built binaries; natively on Linux, in Docker
# everywhere else.
run_campaign() {
  if [[ "$(uname -s)" == "Linux" ]]; then
    bash -c "cd '$here' && $1"
    return
  fi
  if ! command -v docker >/dev/null; then
    echo "Docker is required to run Linux target binaries on $(uname -s)." >&2
    exit 1
  fi
  docker run --rm --platform "${FLAB_PLATFORM:-$(default_platform)}" \
    -v "$here:/work" -w /work \
    -e AFL_SKIP_CPUFREQ=1 \
    -e AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
    -e AFL_AUTORESUME=1 \
    "$(fuzz_image)" /bin/bash -c "$1"
}

if [[ "$engine" == "libfuzzer" ]]; then
  mkdir -p "$out/corpus"
  cp -n targets/"$slug"/seeds/* "$out/corpus/" 2>/dev/null || true
  dict=""
  [[ -f "$out/$entry.dict" ]] && dict="-dict=$out/$entry.dict"
  echo "Fuzzing $entry with libFuzzer for ${seconds}s (corpus: $out/corpus)"
  run_campaign "./$target $out/corpus -max_total_time=$seconds $dict -print_final_stats=1"
  echo
  echo "Corpus contents now:"
  ls -la "$out/corpus" | tail -n +2
  exit 0
fi

mkdir -p "$out/in" "$out/out"
cp -n targets/"$slug"/seeds/* "$out/in/" 2>/dev/null || true
echo "Fuzzing $entry with AFL++ for ${seconds}s (output: $out/out)"
run_campaign "command -v afl-fuzz >/dev/null || { echo 'afl-fuzz not found in the container; set FLAB_FUZZ_IMAGE=aflplusplus/aflplusplus' >&2; exit 1; }; \
  afl-fuzz -i '$out/in' -o '$out/out' -m none -V $seconds -- './$target' @@"
