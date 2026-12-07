#!/usr/bin/env bash
# Run a long, multi-core fuzzing campaign on a rented/cloud box, then turn the
# result into one submission.
#
#   tools/cloud_fuzz.sh run         <slug> <libfuzzer|afl|bugs> <duration> [seed-dir ...]
#   tools/cloud_fuzz.sh build-ubsan <slug>
#   tools/cloud_fuzz.sh merge       <slug> [dir ...]
#   tools/cloud_fuzz.sh pack        <slug>
#
#   tools/cloud_fuzz.sh run   libsndfile libfuzzer 8h work/libsndfile/fmt5
#   tools/cloud_fuzz.sh run   libsndfile afl       8h work/libsndfile/fmt5
#   tools/cloud_fuzz.sh merge libsndfile
#   tools/cloud_fuzz.sh pack  libsndfile
#
# Why this exists: the evaluator gives each seed one execution, so the score is
# set by *how many distinct branches the submitted bytes reach*, and the queue
# only lets one batch run at a time. Extra cores are therefore best spent
# (a) exploring for hours instead of minutes, and (b) collapsing the result to
# the smallest corpus that keeps every branch — a campaign that produces 40 000
# files is worth no more than the 3 000 that carry the same coverage, and the
# 20 MiB submission budget is the real constraint.
#
# Everything runs inside docker/fuzz-toolchain.dockerfile (clang 18 + libFuzzer
# + AFL++ 4.09c + /usr/lib/afl/libAFLDriver.a), so a fresh cloud VM needs only
# docker and this checkout. Set FLAB_DOCKER=0 to run the binaries directly when
# the host already has the toolchain and libsndfile's codec libraries.
#
# Notable knobs, all optional:
#   FLAB_WORKERS=8        parallel fuzzers (default: nproc)
#   FLAB_IMAGE=...        container image (default: flab-toolchain:latest)
#   FLAB_MAX_LEN=4096     libFuzzer -max_len (audio containers are small)
#   FLAB_RSS_MB=4096      libFuzzer -rss_limit_mb per worker
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
cd "$here"

command="${1:-}"
shift || true

die() { echo "$*" >&2; exit 2; }

usage() {
  sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
}

# "90s" / "30m" / "8h" / "3600" -> seconds.
parse_duration() {
  local spec="$1"
  case "$spec" in
    *s) echo $(( ${spec%s} )) ;;
    *m) echo $(( ${spec%m} * 60 )) ;;
    *h) echo $(( ${spec%h} * 3600 )) ;;
    *[!0-9]*) die "unrecognised duration: $spec (use 90s, 30m, 8h)" ;;
    *) echo "$spec" ;;
  esac
}

manifest_field() {
  python3 -c "import json,sys;print(json.load(open('targets/$1/manifest.json')).get('$2') or '')"
}

# Run a shell snippet with the repo mounted at /work. Inside the image the
# codec libraries are the ones libsndfile was linked against, so no
# LD_LIBRARY_PATH juggling is needed (the host's libFLAC is a different soname).
in_env() {
  if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
    bash -c "$1"
    return
  fi
  docker run --rm \
    -v "$here:/work" -w /work \
    -e AFL_SKIP_CPUFREQ=1 -e AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
    -e AFL_AUTORESUME=1 -e AFL_NO_AFFINITY=1 -e AFL_IGNORE_PROBLEMS=1 \
    -e ASAN_OPTIONS="abort_on_error=1:detect_leaks=0:symbolize=0" \
    "${FLAB_IMAGE:-flab-toolchain:latest}" /bin/bash -c "$1"
}


# --------------------------------------------------------------------------
# libFuzzer: -fork=N gives every core its own child, all sharing one corpus
# directory, and the corpus is the checkpoint — killing the box loses nothing
# that was already queued in it.
# --------------------------------------------------------------------------
run_libfuzzer() {
  local slug="$1" secs="$2"; shift 2
  local raw_entry entry test_name workers corpus bin
  raw_entry="$(manifest_field "$slug" entry)"
  entry="${raw_entry%%@*}"
  test_name=""
  [[ "$raw_entry" == *"@"* ]] && test_name="${raw_entry#*@}"
  bin="build/$slug/libfuzzer/$entry"
  corpus="work/$slug/cloud/libfuzzer"
  workers="${FLAB_WORKERS:-$(nproc)}"

  # FuzzTest targets (manifest entry contains @TestSuite.TestName) cannot be
  # driven with libFuzzer flags like -fork=...; run FuzzTest mode instead.
  if [[ -n "$test_name" ]]; then
    local ft_bin=""
    for cand in "$bin" "${bin}2" "${bin}_exec" "${bin}_copy"; do
      if [[ -x "$cand" ]]; then ft_bin="$cand"; break; fi
    done
    [[ -n "$ft_bin" ]] || die "no executable FuzzTest binary found for $slug at $bin"
    mkdir -p "$corpus" "work/$slug/cloud/fuzztest-db"
    local d
    for d in "targets/$slug/seeds" "$@"; do
      [[ -d "$d" ]] || continue
      find "$d" -maxdepth 1 -type f -exec cp -n {} "$corpus/" \; 2>/dev/null || true
    done
    echo "== $slug/fuzztest ($test_name): ${secs}s, db work/$slug/cloud/fuzztest-db"
    local ft_cmd="cd '$here' && ASAN_OPTIONS='detect_leaks=0:allocator_may_return_null=1' ./'$ft_bin' --fuzz='$test_name' --fuzz_for='${secs}s' --corpus_database='work/$slug/cloud/fuzztest-db'"
    if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
      bash -c "$ft_cmd" || true
    else
      in_env "cd /work && ASAN_OPTIONS='detect_leaks=0:allocator_may_return_null=1' ./'$ft_bin' --fuzz='$test_name' --fuzz_for='${secs}s' --corpus_database='work/$slug/cloud/fuzztest-db'" || true
    fi
    find "work/$slug/cloud/fuzztest-db" -path '*/coverage/*' -type f -exec cp -n {} "$corpus/" \; 2>/dev/null || true
    echo "== corpus now: $(find "$corpus" -maxdepth 1 -type f | wc -l) file(s), $(du -sh "$corpus" | cut -f1)"
    return 0
  fi

  [[ -x "$bin" ]] || die "$bin missing — run ./scripts/build-target.sh $slug libfuzzer"

  mkdir -p "$corpus" "work/$slug/cloud/crashes"
  local d
  for d in "targets/$slug/seeds" "$@"; do
    [[ -d "$d" ]] || continue
    # -n: never overwrite, so a resumed campaign keeps the fuzzer's own units.
    find "$d" -maxdepth 1 -type f -exec cp -n {} "$corpus/" \; 2>/dev/null || true
  done
  local seeded; seeded=$(find "$corpus" -maxdepth 1 -type f | wc -l)

  local args=(
    "$corpus"
    "-fork=$workers"
    "-max_total_time=$secs"
    # Value profile turns every magic-string/constant comparison into
    # feedback: without it a fuzzer cannot invent "Creative Voice File",
    # "MATLAB 5.0 MAT-file" or "NIST_1A" from a WAV seed, which is exactly the
    # blocker our format corpus hit.
    -use_value_profile=1
    -entropic=1
    -reduce_inputs=1
    "-max_len=${FLAB_MAX_LEN:-4096}"
    "-rss_limit_mb=${FLAB_RSS_MB:-2048}"
    "-malloc_limit_mb=${FLAB_MALLOC_MB:-1024}"
    "-artifact_prefix=work/$slug/cloud/crashes/"
    -print_final_stats=1
  )

  echo "== $slug/libfuzzer: ${workers} worker(s), ${secs}s, corpus $corpus ($seeded file(s))"
  # shellcheck disable=SC2086
  if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
    # Native mode: run from repo root ($here), not /work
    cd "$here" && ./"$bin" "${args[@]}" || true
  else
    in_env "cd /work && ./$bin $(printf '%q ' "${args[@]}")" || true
  fi

  echo
  echo "== corpus now: $(find "$corpus" -maxdepth 1 -type f | wc -l) file(s), \
$(du -sh "$corpus" | cut -f1)"
  echo "== artifacts (crashes/timeouts): $(find "work/$slug/cloud/crashes" -type f 2>/dev/null | wc -l)"
}


# --------------------------------------------------------------------------
# AFL++: a different mutation engine with a different strength — LAF
# (AFL_LLVM_LAF_ALL) rewrites string/integer comparisons into coverage
# branches, so the fuzzer is *told* which byte of "Creative Voice File" is
# wrong. Our libFuzzer runs plateaued partly because that feedback was absent.
#
# The upstream harnesses have no main(), so link AFL++'s own driver
# (/usr/lib/afl/libAFLDriver.a) instead of libFuzzer's.
# --------------------------------------------------------------------------
build_afl() {
  local slug="$1" entry src jobs
  entry="$(manifest_field "$slug" entry)"; entry="${entry%%@*}"
  src="source-repos/$slug"
  jobs="${FLAB_BUILD_JOBS:-$(nproc)}"
  [[ -d "$src" ]] || die "run ./scripts/fetch-sources.sh $slug first"

  echo "== building $slug with afl-clang-fast (PCGUARD instrumentation, jobs=$jobs)"
  if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
    # Native mode
    cd "$here/$src" && set -e
    export CC=afl-clang-fast CXX=afl-clang-fast++
    export AFL_LLVM_INSTRUMENT=PCGUARD
    if [ -n "${FLAB_AFL_LAF:-}" ]; then export AFL_LLVM_LAF_ALL=1; fi
    export AFL_QUIET=1
    export CFLAGS='-O1 -g -fno-omit-frame-pointer' CXXFLAGS='-O1 -g -fno-omit-frame-pointer'
    [[ -x ./configure ]] || autoreconf -vif >/dev/null 2>&1
    [[ -f Makefile ]] && make clean >/dev/null 2>&1 || true
    ./configure --disable-shared --enable-static --enable-ossfuzzers >/dev/null
    make -j$jobs src/libsndfile.la >/dev/null
    mkdir -p "$here/build/$slug/afl"
    # NOTE: Do NOT link external codec libs (-lFLAC -lmp3lame -lmpg123 -lvorbisenc
    # -lvorbis -logg -lopus). The static libsndfile.a already contains the codec
    # support that was auto-detected by configure; hard-coding them breaks ASan/UBSan
    # because system libraries aren't built with sanitizers.
    afl-clang-fast++ -O1 -g -std=c++11 -I include -I src -I ossfuzz \
      ossfuzz/$entry.cc src/.libs/libsndfile.a \
      /usr/lib/afl/libAFLDriver.a -lm -o "$here/build/$slug/afl/$entry"
  else
    in_env "set -e
cd /work/$src
export CC=afl-clang-fast CXX=afl-clang-fast++
export AFL_LLVM_INSTRUMENT=PCGUARD
if [ -n "\${FLAB_AFL_LAF:-}" ]; then export AFL_LLVM_LAF_ALL=1; fi
export AFL_QUIET=1
export CFLAGS='-O1 -g -fno-omit-frame-pointer' CXXFLAGS='-O1 -g -fno-omit-frame-pointer'
[[ -x ./configure ]] || autoreconf -vif >/dev/null 2>&1
[[ -f Makefile ]] && make clean >/dev/null 2>&1 || true
./configure --disable-shared --enable-static --enable-ossfuzzers >/dev/null
make -j$jobs src/libsndfile.la >/dev/null
mkdir -p /work/build/$slug/afl
    # NOTE: Do NOT link external codec libs (-lFLAC -lmp3lame -lmpg123 -lvorbisenc
    # -lvorbis -logg -lopus). The static libsndfile.a already contains the codec
    # support that was auto-detected by configure; hard-coding them breaks ASan/UBSan
    # because system libraries aren't built with sanitizers.
afl-clang-fast++ -O1 -g -std=c++11 -I include -I src -I ossfuzz \\
  ossfuzz/$entry.cc src/.libs/libsndfile.a \\
  /usr/lib/afl/libAFLDriver.a -lm -o /work/build/$slug/afl/$entry
" || {
    # The image's AFL++ 4.09c drives clang 17, whose verifier rejects the
    # instrumentation pass on src/GSM610/long_term.c ("Instruction does not
    # dominate all uses"), and its GCC plugin is built for gcc 13.2 while the
    # image ships 13.3. Fall back to the lab's supported route: the OSS-Fuzz
    # builder image ships a matching clang/AFL++ pair (one-time 2 GB pull).
    echo "== light AFL build failed; using the OSS-Fuzz builder image instead"
    ./scripts/build-target.sh "$slug" afl --oss-fuzz >/dev/null 2>&1 || true
  }
  fi
  [[ -x "build/$slug/afl/$entry" ]] || die "no AFL binary at build/$slug/afl/$entry"
  echo "== ready: build/$slug/afl/$entry"
}

run_afl() {
  local slug="$1" secs="$2"; shift 2
  local entry workers bin indir outdir
  entry="$(manifest_field "$slug" entry)"; entry="${entry%%@*}"
  bin="build/$slug/afl/$entry"
  indir="work/$slug/cloud/afl/in"
  outdir="work/$slug/cloud/afl/out"
  workers="${FLAB_WORKERS:-$(nproc)}"

  [[ -x "$bin" ]] || build_afl "$slug"

  mkdir -p "$indir" "$outdir"
  local d
  for d in "targets/$slug/seeds" "$@"; do
    [[ -d "$d" ]] || continue
    find "$d" -maxdepth 1 -type f -exec cp -n {} "$indir/" \; 2>/dev/null || true
  done
  # afl-fuzz refuses more than ~1k seeds for calibration; cmin first.
  local n; n=$(find "$indir" -maxdepth 1 -type f | wc -l)
  echo "== $slug/afl: ${workers} instance(s), ${secs}s, $n seed(s) in $indir"

  local pids=() i
  for (( i = 1; i <= workers; i++ )); do
    local role="-S s$i"
    (( i == 1 )) && role="-M main"
    if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
      # Native mode: run from repo root
      (cd "$here" && afl-fuzz $role -i "$indir" -o "$outdir" -m none -t 5000+ \
-V $secs -- "./$bin" @@ >/dev/null 2>&1) &
    else
      in_env "cd /work && afl-fuzz $role -i '$indir' -o '$outdir' -m none -t 5000+ \
-V $secs -- './$bin' @@ >/dev/null 2>&1" &
    fi
    pids+=("$!")
  done
  for i in "${pids[@]}"; do wait "$i" || true; done

  local queue; queue=$(find "$outdir" -path '*/queue/*' -type f 2>/dev/null | wc -l)
  local crashes; crashes=$(find "$outdir" -path '*/crashes/*' -type f 2>/dev/null | wc -l)
  echo "== afl queue: $queue file(s), crashes: $crashes"
}





# --------------------------------------------------------------------------
# bugs: coverage and bug bonus are separate score components. The evaluator
# runs every seed twice — once for coverage, once against an ASan+UBSan build —
# and pays per *distinct* finding. Our libFuzzer binaries are ASan-only, so
# undefined-behaviour defects (signed overflow, misaligned load, shift out of
# range) can never surface. This builds a second binary with both sanitisers
# and hunts artifacts instead of edges.
# --------------------------------------------------------------------------
build_ubsan() {
  local slug="$1" entry src jobs out
  entry="$(manifest_field "$slug" entry)"; entry="${entry%%@*}"
  src="source-repos/$slug"
  jobs="${FLAB_BUILD_JOBS:-$(nproc)}"
  out="$here/build/$slug/ubsan"
  [[ -d "$src" ]] || die "run ./scripts/fetch-sources.sh $slug first"

  echo "== building $slug with address+undefined sanitisers (jobs=$jobs)"
  local cflags='-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address,undefined,float-divide-by-zero'
  local fflags='-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined,float-divide-by-zero'
  mkdir -p "$out"
  rm -f "$out/.ubsan-v2"

  case "$slug" in
    libsndfile)
      if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
        # Native mode: match scripts/build-target.sh and upstream ossfuzz/ossfuzz.sh
        # so configure auto-detects whatever codec libraries are actually installed.
        # NOTE: Do NOT link external codec libs (-lFLAC -lmp3lame -lmpg123 -lvorbisenc
        # -lvorbis -logg -lopus) here. The configure script auto-detects what's
        # available; hard-coding them breaks ASan+UBSan because the system libraries
        # aren't built with sanitizers and will mask/crash on sanitizer init.
        (
          cd "$here/$src"
          export CC="${CC:-clang}" CXX="${CXX:-clang++}"
          export CFLAGS="$cflags" CXXFLAGS="$cflags"
          export LDFLAGS="-fsanitize=address,undefined"
          export LIB_FUZZING_ENGINE="-fsanitize=fuzzer"
          [[ -x ./configure ]] || autoreconf -vif >/dev/null 2>&1
          [[ -f Makefile ]] && make clean >/dev/null 2>&1 || true
          ./configure --disable-shared --enable-static --enable-ossfuzzers >/dev/null
          make -j"$jobs" src/libsndfile.la >/dev/null
          make -j"$jobs" "ossfuzz/$entry" >/dev/null
        )
        cp "$here/$src/ossfuzz/$entry" "$out/$entry"
      else
        in_env "set -e
cd /work/$src
export CC=clang CXX=clang++
export CFLAGS='$cflags'
export CXXFLAGS=\"\$CFLAGS\"
export LDFLAGS='-fsanitize=address,undefined'
export LIB_FUZZING_ENGINE='-fsanitize=fuzzer'
[[ -x ./configure ]] || autoreconf -vif >/dev/null 2>&1
[[ -f Makefile ]] && make clean >/dev/null 2>&1 || true
./configure --disable-shared --enable-static --enable-ossfuzzers >/dev/null
make -j$jobs src/libsndfile.la >/dev/null
make -j$jobs ossfuzz/$entry >/dev/null
mkdir -p /work/build/$slug/ubsan
cp ossfuzz/$entry /work/build/$slug/ubsan/$entry
" || die "sanitizer build failed"
      fi
      ;;
    muparser)
      local bdir="build/$slug/cmake-ubsan"
      local harness="targets/$slug/oss-fuzz/$entry.cc"
      [[ -f "$harness" ]] || die "harness $harness not found"
      if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
        local gen="Unix Makefiles"
        command -v ninja >/dev/null 2>&1 && gen="Ninja"
        cmake -S "$here/$src" -B "$here/$bdir" -G "$gen" \
          -DCMAKE_BUILD_TYPE=Release \
          -DCMAKE_C_COMPILER="${CC:-clang}" -DCMAKE_CXX_COMPILER="${CXX:-clang++}" \
          -DCMAKE_C_FLAGS="$cflags" -DCMAKE_CXX_FLAGS="$cflags" \
          -DCMAKE_C_FLAGS_RELEASE="-O1 -g -DNDEBUG" \
          -DCMAKE_CXX_FLAGS_RELEASE="-O1 -g -DNDEBUG" \
          -DBUILD_SHARED_LIBS=OFF -DENABLE_OPENMP=OFF -DENABLE_SAMPLES=OFF \
          -DBUILD_TESTING=OFF >/dev/null
        cmake --build "$here/$bdir" --target muparser -j"$jobs" >/dev/null
        "${CXX:-clang++}" -std=c++11 $fflags \
          -I "$here/$src/include" "$here/$harness" "$here/$bdir/libmuparser.a" \
          -o "$out/$entry"
      else
        in_env "set -e
gen='Unix Makefiles'
command -v ninja >/dev/null 2>&1 && gen='Ninja'
cmake -S /work/$src -B /work/$bdir -G \"\$gen\" \
  -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER=clang -DCMAKE_CXX_COMPILER=clang++ \
  -DCMAKE_C_FLAGS='$cflags' -DCMAKE_CXX_FLAGS='$cflags' \
  -DCMAKE_C_FLAGS_RELEASE='-O1 -g -DNDEBUG' \
  -DCMAKE_CXX_FLAGS_RELEASE='-O1 -g -DNDEBUG' \
  -DBUILD_SHARED_LIBS=OFF -DENABLE_OPENMP=OFF -DENABLE_SAMPLES=OFF \
  -DBUILD_TESTING=OFF >/dev/null
cmake --build /work/$bdir --target muparser -j$jobs >/dev/null
mkdir -p /work/build/$slug/ubsan
clang++ -std=c++11 $fflags \
  -I /work/$src/include /work/$harness /work/$bdir/libmuparser.a \
  -o /work/build/$slug/ubsan/$entry
" || die "sanitizer build failed"
      fi
      ;;
    cjson)
      if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
        "${CC:-clang}" $fflags -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
          -I "$here/$src" "$here/$src/fuzzing/cjson_read_fuzzer.c" \
          "$here/$src/cJSON.c" -o "$out/$entry"
      else
        in_env "set -e
mkdir -p /work/build/$slug/ubsan
clang $fflags -DFUZZING_BUILD_MODE_UNSAFE_FOR_PRODUCTION \
  -I /work/$src /work/$src/fuzzing/cjson_read_fuzzer.c \
  /work/$src/cJSON.c -o /work/build/$slug/ubsan/$entry
" || die "sanitizer build failed"
      fi
      ;;
    pugixml)
      if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
        "${CXX:-clang++}" -std=c++11 $fflags \
          -I "$here/$src/src" "$here/$src/tests/fuzz_parse.cpp" \
          "$here/$src/src/pugixml.cpp" -o "$out/$entry"
      else
        in_env "set -e
mkdir -p /work/build/$slug/ubsan
clang++ -std=c++11 $fflags \
  -I /work/$src/src /work/$src/tests/fuzz_parse.cpp \
  /work/$src/src/pugixml.cpp -o /work/build/$slug/ubsan/$entry
" || die "sanitizer build failed"
      fi
      ;;
    tinyxml2)
      local shim="$here/build/$slug/include-shim"
      mkdir -p "$shim/tinyxml2"
      local header="" candidate
      for candidate in "$here/$src/include/tinyxml2.h" "$here/$src/tinyxml2.h"; do
        if [[ -f "$candidate" ]]; then header="$candidate"; break; fi
      done
      [[ -n "$header" ]] || die "tinyxml2.h not found in $src"
      ln -sfn "$header" "$shim/tinyxml2/tinyxml2.h"
      if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
        "${CXX:-clang++}" -std=c++11 $fflags \
          -I "$shim" -I "$here/$src/include" -I "$here/$src" \
          "$here/targets/$slug/oss-fuzz/xmltest2.cpp" "$here/$src/tinyxml2.cpp" \
          -o "$out/$entry"
      else
        in_env "set -e
mkdir -p /work/build/$slug/ubsan
clang++ -std=c++11 $fflags \
  -I /work/build/$slug/include-shim -I /work/$src/include -I /work/$src \
  /work/targets/$slug/oss-fuzz/xmltest2.cpp /work/$src/tinyxml2.cpp \
  -o /work/build/$slug/ubsan/$entry
" || die "sanitizer build failed"
      fi
      ;;
    *)
      die "sanitizer recipe does not cover $slug"
      ;;
  esac
  date -u +%Y-%m-%dT%H:%M:%SZ > "$out/.ubsan-v2"
}

run_bugs() {
  local slug="$1" secs="$2"; shift 2
  local entry workers bin corpus arts halt_ubsan
  entry="$(manifest_field "$slug" entry)"; entry="${entry%%@*}"
  bin="build/$slug/ubsan/$entry"
  corpus="work/$slug/cloud/bugs-corpus"
  arts="work/$slug/cloud/bugs"
  workers="${FLAB_WORKERS:-$(nproc)}"
  # Default halt_on_error=0 so harmless UBSan hits do not mask real ASan memory
  # safety crashes; set FLAB_UBSAN_HALT=1 to capture UBSan-only artifacts too.
  halt_ubsan="${FLAB_UBSAN_HALT:-0}"

  if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
    if [[ ! -f "build/$slug/ubsan/.ubsan-v2" ]] || [[ ! -x "$bin" ]] || ! "$bin" -help=1 >/dev/null 2>&1; then
      build_ubsan "$slug"
    fi
  else
    if [[ ! -f "build/$slug/ubsan/.ubsan-v2" ]] || [[ ! -x "$bin" ]] || ! in_env "/work/$bin -help=1 >/dev/null 2>&1"; then
      build_ubsan "$slug"
    fi
  fi

  mkdir -p "$corpus" "$arts"
  local d
  for d in "work/$slug/submission" "work/$slug/cloud/min" "work/$slug/cloud/libfuzzer" \
           "work/$slug/corpus-hunt" "work/$slug/corpus-alt" "targets/$slug/seeds" "$@"; do
    [[ -d "$d" ]] || continue
    find "$d" -maxdepth 1 -type f -exec cp -n {} "$corpus/" \; 2>/dev/null || true
  done

  echo "== $slug/ubsan: ${workers} worker(s), ${secs}s, halt_ubsan=$halt_ubsan, corpus $corpus"
  if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
    # Native mode
    cd "$here" && UBSAN_OPTIONS="print_stacktrace=1:halt_on_error=$halt_ubsan" \
    ASAN_OPTIONS='abort_on_error=1:detect_leaks=0:allocator_may_return_null=1' \
    ./"$bin" "$corpus" -fork=$workers -max_total_time=$secs -use_value_profile=1 \
      -rss_limit_mb=${FLAB_RSS_MB:-2048} -malloc_limit_mb=${FLAB_MALLOC_MB:-1024} \
      -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
      -artifact_prefix="$arts/" -print_final_stats=1 2>&1 | tail -4 || true
  else
    in_env "cd /work && UBSAN_OPTIONS='print_stacktrace=1:halt_on_error=$halt_ubsan' \
ASAN_OPTIONS='abort_on_error=1:detect_leaks=0:allocator_may_return_null=1' \
./$bin '$corpus' -fork=$workers -max_total_time=$secs -use_value_profile=1 \
  -rss_limit_mb=4096 -malloc_limit_mb=2048 \
  -ignore_crashes=1 -ignore_timeouts=1 -ignore_ooms=1 \
  -artifact_prefix='$arts/' -print_final_stats=1" 2>&1 | tail -4 || true
  fi

  local n; n=$(find "$arts" -type f 2>/dev/null | wc -l)
  echo "== artifacts: $n"
  find "$arts" -type f 2>/dev/null | while read -r f; do
    printf '%s\t%s\n' "$(basename "$f")" \
      "$(grep -aoh -m1 'ERROR: [A-Za-z]*Sanitizer: [a-z-]*' "$f" 2>/dev/null | head -1)"
  done | head -20
}

# --------------------------------------------------------------------------
# merge: collapse every corpus we own into the smallest set that keeps the
# same coverage. libFuzzer's -merge=1 does this by running all inputs once and
# keeping only those that add a feature; the output is what belongs in a
# submission.
# --------------------------------------------------------------------------
do_merge() {
  local slug="$1"; shift
  local raw_entry entry bin out tmp_out
  raw_entry="$(manifest_field "$slug" entry)"
  entry="${raw_entry%%@*}"
  bin="build/$slug/libfuzzer/$entry"
  out="work/$slug/cloud/min"

  local dirs=("$@")
  if (( ${#dirs[@]} == 0 )); then
    dirs=(
      "targets/$slug/seeds"
      "work/$slug/cloud/libfuzzer"
      "work/$slug/cloud/min"
      "work/$slug/gen"
      "work/$slug/gen_seeds"
      "work/$slug/gen_deep"
      "work/$slug/deep"
      "work/$slug/gen-edges"
      "work/$slug/gen_legacy"
      "work/$slug/gen_meta"
      "work/$slug/gen_meta2"
      "work/$slug/corpus-alt"
      "work/$slug/corpus-hunt"
      "work/$slug/local_runs/new_submission"
      "work/$slug/local_runs/merged"
      "work/$slug/fmt5"
      "work/$slug/fmt4"
      "work/$slug/fmt3"
      "work/$slug/fmt"
      "work/$slug/meta4"
    )
    # every AFL queue, whatever its instance name
    while IFS= read -r q; do dirs+=("$(dirname "$q")"); done \
      < <(find "work/$slug/cloud/afl/out" -maxdepth 3 -name queue -type d 2>/dev/null)
  fi
  local existing=()
  local d
  for d in "${dirs[@]}"; do
    if [[ -d "$d" ]] && [[ -n "$(find "$d" -maxdepth 1 -type f -print -quit 2>/dev/null)" ]]; then
      existing+=("$d")
    fi
  done
  (( ${#existing[@]} )) || die "no corpus directories to merge"

  # Stage into a temp directory so existing cloud/min is preserved while read.
  tmp_out="${out}.tmp.$$"
  rm -rf "$tmp_out"; mkdir -p "$tmp_out"
  echo "== merging ${#existing[@]} corpus dir(s) into $out"

  if [[ "$raw_entry" == *"@"* ]]; then
    # FuzzTest targets do not support libFuzzer -merge=1; deduplicate by hash.
    python3 - "$tmp_out" "${existing[@]}" <<'PY'
import hashlib, shutil, sys
from pathlib import Path

out = Path(sys.argv[1])
seen = set()
count = 0
for d in sys.argv[2:]:
    p = Path(d)
    for f in sorted(p.iterdir()):
        if not f.is_file():
            continue
        data = f.read_bytes()
        h = hashlib.sha256(data).digest()
        if h in seen:
            continue
        seen.add(h)
        shutil.copy2(f, out / f"seed-{count:05d}.bin")
        count += 1
print(f"deduplicated {count} unique FuzzTest seed(s)")
PY
  else
    [[ -x "$bin" ]] || die "$bin missing"
    # The evaluator scores gcov *branch* coverage, so minimise by that metric
    # first. libFuzzer's -merge=1 minimises by edge coverage, which can keep two
    # seeds that reach the same branch and waste the 20 MiB budget. gcov_min.py
    # builds the one-shot gcov binary where a recipe exists and falls back to
    # -merge=1 for container-only targets (libvpx, libwebp, mpg123, ...).
    if python3 tools/gcov_min.py "$slug" "$tmp_out" "${existing[@]}" 2>&1 | tail -4; then
      echo "== gcov branch-minimised into $out"
    else
      echo "== gcov_min unavailable; falling back to libFuzzer -merge=1 (edges)" >&2
      rm -rf "$tmp_out"; mkdir -p "$tmp_out"
      if [[ "${FLAB_DOCKER:-1}" == "0" ]]; then
        cd "$here" && ./"$bin" -merge=1 "$tmp_out" "${existing[@]}" 2>&1 | tail -3
      else
        in_env "cd /work && ./$bin -merge=1 '$tmp_out' $(printf '%q ' "${existing[@]}")" 2>&1 | tail -3
      fi
    fi
  fi

  rm -rf "$out"
  mv "$tmp_out" "$out"
  echo "== merged corpus: $(find "$out" -maxdepth 1 -type f | wc -l) file(s), \
$(du -sb "$out" | cut -f1) bytes"
}

# --------------------------------------------------------------------------
# pack: deterministic seed-XXXX.bin names, no duplicate bytes, smallest files
# first (so a 20 MiB budget buys as many distinct branches as possible).
# --------------------------------------------------------------------------
do_pack() {
  local slug="$1"
  local src="work/$slug/cloud/min"
  local out="work/$slug/submission"
  [[ -d "$src" ]] || die "$src missing — run the merge step first"

  local tmp_out="${out}.tmp.$$"
  rm -rf "$tmp_out"; mkdir -p "$tmp_out"

  python3 - "$slug" "$src" "$tmp_out" <<'PY'
import hashlib, shutil, sys
from pathlib import Path

slug, src_dir, out_dir = sys.argv[1], Path(sys.argv[2]), Path(sys.argv[3])
limit = 20 * 1024 * 1024
files = [f for f in src_dir.iterdir() if f.is_file() and f.stat().st_size > 0]
files.sort(key=lambda f: (f.stat().st_size, f.name))

seen = set()
total = 0
count = 0
for f in files:
    data = f.read_bytes()
    h = hashlib.sha256(data).digest()
    if h in seen:
        continue
    size = len(data)
    if total + size > limit:
        break
    seen.add(h)
    total += size
    count += 1
    shutil.copy2(f, out_dir / f"seed-{count:04d}.bin")

print(f"packed {count} unique seed(s), {total} bytes ({total / 1048576:.2f} MiB of 20 MiB) into work/{slug}/submission")
PY

  rm -rf "$out"
  mv "$tmp_out" "$out"
  echo "submit with:"
  echo "  FLAB_USER=... FLAB_PASSWORD=... ./scripts/submit-seeds.sh $slug $out/*"
}

case "$command" in
  run)
    slug="${1:-}"; engine="${2:-}"; duration="${3:-}"; shift 3 2>/dev/null || usage
    [[ -f "targets/$slug/manifest.json" ]] || die "unknown target: ${slug:-<none>}"
    secs="$(parse_duration "$duration")"
    case "$engine" in
      libfuzzer) run_libfuzzer "$slug" "$secs" "$@" ;;
      afl)       run_afl "$slug" "$secs" "$@" ;;
      bugs)      run_bugs "$slug" "$secs" "$@" ;;
      *)         die "unknown engine: $engine (libfuzzer|afl|bugs)" ;;
    esac
    ;;
  build-ubsan)
    slug="${1:-}"
    [[ -f "targets/$slug/manifest.json" ]] || die "unknown target: ${slug:-<none>}"
    build_ubsan "$slug"
    ;;
  merge)
    slug="${1:-}"; shift || true
    [[ -f "targets/$slug/manifest.json" ]] || die "unknown target: ${slug:-<none>}"
    do_merge "$slug" "$@"
    ;;
  pack)
    slug="${1:-}"
    [[ -f "targets/$slug/manifest.json" ]] || die "unknown target: ${slug:-<none>}"
    do_pack "$slug"
    ;;
  *) usage ;;
esac
