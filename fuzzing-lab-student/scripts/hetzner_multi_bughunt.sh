#!/usr/bin/env bash
# hetzner_multi_bughunt.sh — Build OSS-Fuzz ASan+UBSan (+unsigned-integer-overflow)
# binaries for libjpeg-turbo, mpg123, and libvpx, replay existing corpora, and run
# ASan+UBSan bug-hunting campaigns safely on Hetzner (2 cores / 3.7 GiB RAM).
#
#   ./scripts/hetzner_multi_bughunt.sh
#   ./scripts/hetzner_multi_bughunt.sh --triage-only
#   ./scripts/hetzner_multi_bughunt.sh --targets "libjpeg-turbo mpg123 libvpx" --fuzz-secs 3600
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
export FLAB_BUILD_JOBS="${FLAB_BUILD_JOBS:-2}"
export FLAB_RSS_MB="${FLAB_RSS_MB:-768}"
export FLAB_MALLOC_MB="${FLAB_MALLOC_MB:-512}"

targets_str="libjpeg-turbo mpg123 libvpx"
triage_only=0
fuzz_secs=3600

while [[ $# -gt 0 ]]; do
  case "$1" in
    --targets)     targets_str="$2"; shift 2 ;;
    --triage-only) triage_only=1; shift ;;
    --fuzz-secs)   fuzz_secs="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
      exit 0
      ;;
    *) echo "Unknown option: $1" >&2; exit 2 ;;
  esac
done

read -r -a targets <<< "$targets_str"

log() { echo "[$(date -u +"%H:%M:%S UTC")] $*"; }

entry_for() {
  python3 -c "import json; print((json.load(open('targets/$1/manifest.json')).get('entry') or '').split('@')[0])"
}

max_len_for() {
  case "$1" in
    libvpx) echo 131072 ;;
    *)      echo 65536 ;;
  esac
}

ensure_source() {
  local slug="$1"
  local src="$LAB_ROOT/source-repos/$slug"
  if [[ -d "$src" ]]; then
    return 0
  fi
  if [[ "$slug" == "mpg123" ]]; then
    log "Fetching mpg123-1.32.9 snapshot tarball..."
    local tmp_tar
    tmp_tar="$(mktemp /tmp/mpg123-XXXXXX.tar.bz2)"
    curl -fsSL "https://www.mpg123.de/download/mpg123-1.32.9.tar.bz2" -o "$tmp_tar"
    mkdir -p "$LAB_ROOT/source-repos"
    local ext_dir="$LAB_ROOT/source-repos/.mpg123-extract.$$"
    rm -rf "$ext_dir" && mkdir -p "$ext_dir"
    tar -xjf "$tmp_tar" -C "$ext_dir"
    rm -f "$tmp_tar"
    mv "$ext_dir"/mpg123-* "$src"
    rmdir "$ext_dir" 2>/dev/null || true
  else
    log "Fetching $slug source via fetch-sources.sh..."
    ./scripts/fetch-sources.sh "$slug"
  fi
}

cleanup_intermediate_if_low_disk() {
  local avail_kb
  avail_kb="$(df -Pk "$LAB_ROOT" | awk 'NR==2 {print $4}')"
  # 2.5 GiB = 2621440 KiB
  if [[ "$avail_kb" =~ ^[0-9]+$ ]] && (( avail_kb < 2621440 )); then
    log "Free disk $((avail_kb / 1024)) MiB < 2560 MiB; removing intermediate ubsan build dirs..."
    rm -rf \
      "$LAB_ROOT/build/libjpeg-turbo/cmake-ubsan" \
      "$LAB_ROOT/build/mpg123/obj-ubsan" \
      "$LAB_ROOT/build/libvpx/vpx-ubsan"
    log "Free disk after cleanup: $(df -Ph "$LAB_ROOT" | awk 'NR==2 {print $4}')"
  fi
}

build_ossfuzz_ubsan() {
  local slug="$1"
  local entry
  entry="$(entry_for "$slug")"
  local out_dir="$LAB_ROOT/build/$slug/ubsan-ossfuzz"
  local bin="$out_dir/$entry"
  local stamp="$out_dir/.ubsan-ossfuzz-v1"

  if [[ -f "$stamp" && -x "$bin" ]] && "$bin" -help=1 >/dev/null 2>&1; then
    log "Reusing existing $bin"
    return 0
  fi

  ensure_source "$slug"
  local src="$LAB_ROOT/source-repos/$slug"
  mkdir -p "$out_dir"
  rm -f "$stamp"

  local cflags='-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined,unsigned-integer-overflow'
  local lflags='-fsanitize=address,undefined,unsigned-integer-overflow'
  local fflags='-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined,unsigned-integer-overflow'

  log "=== Building $slug OSS-Fuzz ASan+UBSan binary ($entry) ==="
  case "$slug" in
    libjpeg-turbo)
      local bdir="$LAB_ROOT/build/libjpeg-turbo/cmake-ubsan"
      rm -rf "$bdir"
      cmake -S "$src" -B "$bdir" -G Ninja \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_C_COMPILER="$CC" -DCMAKE_CXX_COMPILER="$CXX" \
        -DCMAKE_C_FLAGS="$cflags" -DCMAKE_CXX_FLAGS="$cflags" \
        -DCMAKE_C_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
        -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
        -DENABLE_STATIC=1 -DENABLE_SHARED=0 -DWITH_TURBOJPEG=1 \
        -DWITH_SIMD=0 -DWITH_FUZZ=1 -DFUZZ_BINDIR="$out_dir" \
        -DFUZZ_LIBRARY="$fflags" >/dev/null
      cmake --build "$bdir" --target "$entry" -j"$FLAB_BUILD_JOBS"
      cp "$bdir/fuzz/$entry" "$bin"
      ;;
    mpg123)
      local bdir="$LAB_ROOT/build/mpg123/obj-ubsan"
      local prefix="$LAB_ROOT/build/mpg123/prefix-ubsan"
      rm -rf "$bdir" "$prefix"
      mkdir -p "$bdir" "$prefix"
      (
        cd "$bdir"
        CC="$CC" CFLAGS="$cflags" LDFLAGS="$lflags" \
          "$src/configure" --prefix="$prefix" --enable-static --disable-shared --with-cpu=generic >/dev/null
        make -j"$FLAB_BUILD_JOBS" >/dev/null
        make install >/dev/null
      )
      local obj="$out_dir/$entry-harness.o"
      "$CXX" -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined,unsigned-integer-overflow \
        -I "$prefix/include" -x c++ "$LAB_ROOT/targets/mpg123/oss-fuzz/$entry.c" -x none -c -o "$obj"
      local mangled
      mangled="$(nm -g --defined-only "$obj" | awk '/LLVMFuzzerTestOneInput/ {print $3; exit}')"
      if [[ -n "$mangled" && "$mangled" != "LLVMFuzzerTestOneInput" ]]; then
        objcopy --redefine-sym "${mangled}=LLVMFuzzerTestOneInput" "$obj"
      fi
      "$CXX" $fflags "$obj" "$prefix/lib/libmpg123.a" -lm -o "$bin"
      ;;
    libvpx)
      local bdir="$LAB_ROOT/build/libvpx/vpx-ubsan"
      rm -rf "$bdir"
      mkdir -p "$bdir"
      (
        cd "$bdir"
        CC="$CC" CXX="$CXX" CFLAGS="$cflags" CXXFLAGS="$cflags" \
          LD="$CXX" LDFLAGS="$lflags" \
          "$src/configure" \
            --target=generic-gnu \
            --enable-vp9-highbitdepth --disable-unit-tests --disable-examples \
            --size-limit=12288x12288 --disable-webm-io --enable-debug \
            --enable-vp8-encoder --enable-vp9-encoder \
            --extra-cflags="-DVPX_MAX_ALLOCABLE_MEMORY=1073741824" >/dev/null
        make -j"$FLAB_BUILD_JOBS" all >/dev/null
      )
      local codec="${entry##*_}"
      "$CXX" -std=c++11 $fflags \
        -DENCODER="$codec" -I "$src" -I "$bdir" -Wl,--start-group \
        "$src/examples/vpx_enc_fuzzer.cc" -o "$bin" \
        "$bdir/libvpx.a" -Wl,--end-group
      ;;
    *)
      echo "Unsupported target: $slug" >&2
      exit 2
      ;;
  esac

  chmod +x "$bin"
  "$bin" -help=1 >/dev/null 2>&1
  date -u +%Y-%m-%dT%H:%M:%SZ > "$stamp"
  log "Verified $bin"
  cleanup_intermediate_if_low_disk
}

triage_existing() {
  local slug="$1"
  local entry
  entry="$(entry_for "$slug")"
  local bin="build/$slug/ubsan-ossfuzz/$entry"
  local dirs=()
  for d in \
    "work/$slug/submission" \
    "work/$slug/gen" \
    "work/$slug/cloud/libfuzzer" \
    "targets/$slug/seeds"; do
    [[ -d "$d" ]] && dirs+=("$d")
  done
  if (( ${#dirs[@]} == 0 )); then
    log "WARN: no existing seed dirs for $slug"
    return 0
  fi
  log "=== Replaying existing corpora for $slug through $bin ==="
  python3 tools/triage_bugs.py "$slug" "${dirs[@]}" \
    --binary "$bin" --jobs "$FLAB_WORKERS" \
    --out "work/$slug/triage-ossfuzz" || true
}

hunt_target() {
  local slug="$1"
  local entry max_len half_secs rem_secs
  entry="$(entry_for "$slug")"
  max_len="$(max_len_for "$slug")"
  half_secs=$(( fuzz_secs / 2 ))
  rem_secs=$(( fuzz_secs - half_secs ))

  local bin="build/$slug/ubsan-ossfuzz/$entry"
  local corpus="work/$slug/cloud/bugs-corpus"
  local asan_arts="work/$slug/cloud/bugs-asan"
  local ubsan_arts="work/$slug/cloud/bugs-ubsan"
  mkdir -p "$corpus" "$asan_arts" "$ubsan_arts"

  log "=== [$slug] Assembling bug-hunt corpus (max_len=$max_len) ==="
  for d in \
    "work/$slug/submission" \
    "work/$slug/cloud/min" \
    "work/$slug/cloud/libfuzzer" \
    "work/$slug/gen" \
    "targets/$slug/seeds"; do
    [[ -d "$d" ]] || continue
    find "$d" -maxdepth 1 -type f -exec cp -n {} "$corpus/" \; 2>/dev/null || true
  done
  log "[$slug] Corpus files: $(find "$corpus" -maxdepth 1 -type f | wc -l)"

  if (( half_secs > 0 )); then
    rm -f /tmp/libFuzzerTemp.* 2>/dev/null || true
    log "=== [$slug] Pass 1: ASan hunt (${half_secs}s, halt_ubsan=0) ==="
    UBSAN_OPTIONS="print_stacktrace=0:halt_on_error=0" \
    ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:allocator_may_return_null=1:symbolize=1" \
      ./"$bin" "$corpus" -fork="$FLAB_WORKERS" -max_total_time="$half_secs" \
        -use_value_profile=1 -max_len="$max_len" \
        -rss_limit_mb="$FLAB_RSS_MB" -malloc_limit_mb="$FLAB_MALLOC_MB" \
        -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
        -artifact_prefix="$asan_arts/" -print_final_stats=1 || true
  fi

  if (( rem_secs > 0 )); then
    rm -f /tmp/libFuzzerTemp.* 2>/dev/null || true
    log "=== [$slug] Pass 2: UBSan hunt (${rem_secs}s, halt_ubsan=1) ==="
    UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=1" \
    ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:allocator_may_return_null=1:symbolize=1" \
      ./"$bin" "$corpus" -fork="$FLAB_WORKERS" -max_total_time="$rem_secs" \
        -use_value_profile=1 -max_len="$max_len" \
        -rss_limit_mb="$FLAB_RSS_MB" -malloc_limit_mb="$FLAB_MALLOC_MB" \
        -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
        -artifact_prefix="$ubsan_arts/" -print_final_stats=1 || true
  fi

  rm -f /tmp/libFuzzerTemp.* 2>/dev/null || true
  log "=== [$slug] Triaging hunt artifacts + corpus ==="
  python3 tools/triage_bugs.py "$slug" \
    "$asan_arts" "$ubsan_arts" "$corpus" \
    --binary "$bin" --jobs "$FLAB_WORKERS" \
    --out "work/$slug/triage-hunt" || true
}

for slug in "${targets[@]}"; do
  build_ossfuzz_ubsan "$slug"
done

for slug in "${targets[@]}"; do
  triage_existing "$slug"
done

if [[ "$triage_only" == "1" ]]; then
  log "=== Triage-only run complete ==="
  exit 0
fi

for slug in "${targets[@]}"; do
  hunt_target "$slug"
done

log "=== ALL MULTI-TARGET BUG HUNTS COMPLETE ==="
