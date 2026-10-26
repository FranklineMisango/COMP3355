#!/usr/bin/env bash
# Build one lab target from its pinned source, on your own machine.
#
#   ./scripts/build-target.sh <slug> [libfuzzer|afl] [--oss-fuzz|--native]
#
# The lab does not hand out binaries: you compile the target yourself. Two
# routes exist and they produce the same harness code:
#
#   --oss-fuzz (default)  Reproduce the tutor build exactly. Uses a Docker
#                         container with the official OSS-Fuzz project image,
#                         checks out the pinned commit, and compiles with the
#                         engine you asked for. Works for all ten targets.
#   --native              Build directly on this machine with your own
#                         toolchain. Available for targets without extra
#                         dependencies (cjson, pugixml, tinyxml2).
#
# Output (both routes):
#   build/<slug>/<engine>/<entry>        the fuzz target binary
#   build/<slug>/<engine>/seeds/         a copy of the preliminary corpus
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"

# Container architecture: match the host so the OSS-Fuzz image that is already
# present locally can be used without re-downloading an emulated one.
default_platform() {
  case "$(uname -m)" in
    arm64|aarch64) echo linux/arm64 ;;
    *) echo linux/amd64 ;;
  esac
}

slug="${1:-}"
engine="${2:-libfuzzer}"
route="${3:---oss-fuzz}"

if [[ -z "$slug" || ! -f "targets/$slug/manifest.json" ]]; then
  echo "Usage: $0 <slug> [libfuzzer|afl] [--oss-fuzz|--native]" >&2
  echo "Known targets: $(ls targets | grep -v README | tr '\n' ' ')" >&2
  exit 2
fi
if [[ "$engine" != "libfuzzer" && "$engine" != "afl" ]]; then
  echo "Unknown engine: $engine (expected libfuzzer or afl)" >&2
  exit 2
fi

read_manifest() {
  python3 -c "import json;print(json.load(open('targets/$slug/manifest.json')).get('$1') or '')"
}

entry="$(read_manifest entry)"
entry="${entry%%@*}"
project="$(read_manifest oss_fuzz_project)"
repo="$(read_manifest repository)"
commit="$(read_manifest source_commit)"
source_path="$(read_manifest source_path)"
language="$(read_manifest input_type)"

out="build/$slug/$engine"
mkdir -p "$out"
cp -r targets/"$slug"/seeds "$out"/seeds 2>/dev/null || true

# --------------------------------------------------------------------------
# Route 1: native build with the local compiler.
# --------------------------------------------------------------------------
native_build() {
  local src="source-repos/$slug"
  if [[ ! -d "$src" ]]; then
    echo "Run ./scripts/fetch-sources.sh $slug first." >&2
    exit 1
  fi
  local cflags=()
  if [[ "$engine" == "libfuzzer" ]]; then
    cflags=(-fsanitize=fuzzer,address)
  fi
  local jobs
  jobs="$( (nproc 2>/dev/null || sysctl -n hw.ncpu 2>/dev/null || echo 4) )"
  case "$slug" in
    cjson)
      local cc="${CC:-clang}"
      if [[ "$engine" == "afl" ]]; then cc="${AFL_CC:-afl-clang-fast}"; fi
      # cJSON is two files; no build system needed.
      "$cc" -O1 -g ${cflags[@]+"${cflags[@]}"} \
        -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION -I "$src" \
        "$src/fuzzing/cjson_read_fuzzer.c" "$src/cJSON.c" \
        -o "$out/$entry"
      ;;
    pugixml)
      local cxx="clang++"
      [[ "$engine" == "afl" ]] && cxx="${AFL_CXX:-afl-clang-fast++}"
      "$cxx" -O1 -g -std=c++11 ${cflags[@]+"${cflags[@]}"} \
        -I "$src/src" "$src/tests/fuzz_parse.cpp" "$src/src/pugixml.cpp" \
        -o "$out/$entry"
      ;;
    tinyxml2)
      local cxx="clang++"
      [[ "$engine" == "afl" ]] && cxx="${AFL_CXX:-afl-clang-fast++}"
      "$cxx" -O1 -g -std=c++11 ${cflags[@]+"${cflags[@]}"} \
        -I "$src/include" "targets/$slug/oss-fuzz/xmltest2.cpp" "$src/tinyxml2.cpp" \
        -o "$out/$entry"
      ;;
    *)
      echo "No native recipe for '$slug' (it needs extra libraries)." >&2
      echo "Use the default --oss-fuzz route instead." >&2
      exit 2
      ;;
  esac
}

# --------------------------------------------------------------------------
# Route 2: the exact OSS-Fuzz container build, pinned to the lab commit.
# --------------------------------------------------------------------------
ossfuzz_build() {
  if ! command -v docker >/dev/null; then
    echo "The --oss-fuzz route needs Docker." >&2
    exit 1
  fi
  if [[ ! -d oss-fuzz/.git ]]; then
    ./scripts/setup-oss-fuzz.sh
  fi
  image="gcr.io/oss-fuzz/$project"
  if ! docker image inspect "$image" >/dev/null 2>&1; then
    echo "Building the OSS-Fuzz image for $project (this downloads a lot)..."
    python3 oss-fuzz/infra/helper.py build_image "$project"
  fi

  local sanitizer="address"
  local fuzz_engine="$engine"
  local out_dir="$here/$out"
  local work_dir="$here/build/$slug/work"
  mkdir -p "$out_dir" "$work_dir"

  local checkout=""
  if [[ -n "$commit" && -n "$source_path" ]]; then
    checkout="(cd $source_path && git checkout --force $commit);"
  fi

  # c/c++ split matters to the OSS-Fuzz `compile` entrypoint.
  local lang="c++"
  case "$slug" in
    cjson|libjpeg-turbo|libsndfile|mpg123) lang="c" ;;
  esac

  # Cap the build parallelism by the RAM Docker can see. The projects build with
  # `make -j$(nproc)`, and `nproc` counts every host CPU; on a small machine (an
  # 8 GB laptop, a 2 vCPU VM) that is enough concurrent C++ compiles to hit the
  # OOM killer and abort the build (libwebp's FuzzTest targets are the worst).
  # `--cpuset-cpus` makes `nproc` inside the container return the capped count.
  # FLAB_BUILD_JOBS overrides the choice; 0 keeps every CPU.
  local build_jobs="${FLAB_BUILD_JOBS:-}"
  if [[ -z "$build_jobs" ]]; then
    local info mem_total cpu_total
    info="$(docker info --format '{{.MemTotal}} {{.NCPU}}' 2>/dev/null || true)"
    mem_total="${info%% *}"; cpu_total="${info##* }"
    if [[ "$mem_total" =~ ^[0-9]+$ && "$cpu_total" =~ ^[0-9]+$ ]]; then
      build_jobs=$(( mem_total / 2147483648 ))
      (( build_jobs < 1 )) && build_jobs=1
      (( build_jobs > cpu_total )) && build_jobs="$cpu_total"
    fi
  fi
  local cpuset=()
  if [[ -n "$build_jobs" && "$build_jobs" =~ ^[0-9]+$ && "$build_jobs" -gt 0 ]]; then
    cpuset=(--cpuset-cpus "0-$((build_jobs - 1))")
  fi

  docker run --rm --platform "${FLAB_PLATFORM:-$(default_platform)}" \
    "${cpuset[@]+"${cpuset[@]}"}" \
    -e SANITIZER="$sanitizer" \
    -e FUZZING_ENGINE="$fuzz_engine" \
    -e ARCHITECTURE=x86_64 \
    -e FUZZING_LANGUAGE="$lang" \
    -e OUT=/out -e SRC=/src -e WORK=/work \
    -v "$out_dir:/out" -v "$work_dir:/work" \
    "$image" /bin/bash -c "$checkout compile"
}

if [[ "$route" == "--native" ]]; then
  echo "Building $slug ($engine) natively from $repo"
  native_build
else
  echo "Building $slug ($engine) with the OSS-Fuzz toolchain"
  ossfuzz_build
fi

if [[ "$engine" == "libfuzzer" ]]; then
  # `compile` also drops its own seed corpus and dictionary into the output.
  if [[ -f "$out/${entry}_seed_corpus.zip" ]]; then
    mkdir -p "$out/oss-fuzz-seeds"
    ( cd "$out/oss-fuzz-seeds" && unzip -oq "../${entry}_seed_corpus.zip" || true )
  fi
fi

if [[ ! -f "$out/$entry" ]]; then
  echo "Build finished but $out/$entry is missing." >&2
  ls -la "$out" >&2
  exit 1
fi
chmod +x "$out/$entry"
echo
echo "Ready: $out/$entry"
