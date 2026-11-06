#!/usr/bin/env bash
# Run any command inside the lab fuzzing toolchain container.
#
#   ./scripts/in-container.sh clang --version
#   ./scripts/in-container.sh bash            # interactive shell
#   ./scripts/in-container.sh 'cmake --version && afl-fuzz --help | head -1'
#
# Why this exists: the host has no clang/cmake/AFL++ and no passwordless sudo.
# The image (docker/fuzz-toolchain.dockerfile) carries the whole toolchain, the
# handout is mounted at /work, and the command runs as *your* UID/GID so every
# file it writes in the repository stays owned by you.
#
# Environment:
#   FLAB_TOOLCHAIN_IMAGE   image tag (default flab-toolchain:latest)
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
image="${FLAB_TOOLCHAIN_IMAGE:-flab-toolchain:latest}"

if ! command -v docker >/dev/null 2>&1; then
  echo "docker is required for the toolchain container" >&2
  exit 1
fi

if ! docker image inspect "$image" >/dev/null 2>&1; then
  echo "== building $image (first run only) ..." >&2
  docker build -t "$image" -f "$here/docker/fuzz-toolchain.dockerfile" "$here/docker" >&2
fi

if [[ $# -eq 0 ]]; then
  set -- bash
elif [[ $# -gt 1 ]]; then
  # Several arguments: quote them so the shell inside sees exactly what you typed.
  set -- "$(printf '%q ' "$@")"
fi

mkdir -p "$here/.cache/ccache"

tty=()
[[ -t 0 && -t 1 ]] && tty=(-t)

exec docker run --rm -i "${tty[@]+"${tty[@]}"}" \
  --user "$(id -u):$(id -g)" \
  -e HOME=/tmp \
  -e USER="$(id -un)" \
  -e CCACHE_DIR=/work/.cache/ccache \
  -e AFL_SKIP_CPUFREQ=1 \
  -e AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
  -e AFL_AUTORESUME=1 \
  -e AFL_NO_AFFINITY=1 \
  -e ASAN_OPTIONS="abort_on_error=1:symbolize=0:detect_leaks=0" \
  -e UBSAN_OPTIONS="print_stacktrace=0:halt_on_error=0" \
  -v "$here:/work" \
  -w /work \
  "$image" bash -lc "$1"
