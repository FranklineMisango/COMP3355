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
      # The harness includes "tinyxml2/tinyxml2.h" (the installed layout), but
      # the pinned revision keeps tinyxml2.h at the repository root, so point a
      # shim directory at whichever layout the checkout actually has.
      local shim="build/$slug/include-shim"
      mkdir -p "$shim/tinyxml2"
      local header=""
      for candidate in "$src/include/tinyxml2.h" "$src/tinyxml2.h"; do
        if [[ -f "$candidate" ]]; then header="$candidate"; break; fi
      done
      if [[ -z "$header" ]]; then
        echo "tinyxml2.h not found in $src — wrong commit?" >&2
        exit 1
      fi
      ln -sfn "$(cd "$(dirname "$header")" && pwd)/$(basename "$header")" "$shim/tinyxml2/tinyxml2.h"
      "$cxx" -O1 -g -std=c++11 ${cflags[@]+"${cflags[@]}"} \
        -I "$shim" -I "$src/include" -I "$src" \
        "targets/$slug/oss-fuzz/xmltest2.cpp" "$src/tinyxml2.cpp" \
        -o "$out/$entry"
      ;;
    libjpeg-turbo)
      if [[ "$engine" != "libfuzzer" ]]; then
        echo "libjpeg-turbo's fuzz targets have no main(); they need a libFuzzer" >&2
        echo "driver, so build them with the libfuzzer engine." >&2
        exit 2
      fi
      # Upstream ships its own fuzz harnesses behind -DWITH_FUZZ=1; reuse them
      # instead of re-implementing cjpeg_fuzzer. Everything is instrumented,
      # not just the harness: jpeg-static holds nearly all of the branches.
      local jflags="-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address"
      local bdir="$here/build/$slug/cmake"
      cmake -S "$src" -B "$bdir" -G Ninja \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_C_COMPILER="${CC:-clang}" -DCMAKE_CXX_COMPILER="clang++" \
        -DCMAKE_C_FLAGS="$jflags" -DCMAKE_CXX_FLAGS="$jflags" \
        -DCMAKE_C_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
        -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
        -DENABLE_STATIC=1 -DENABLE_SHARED=0 -DWITH_TURBOJPEG=1 \
        -DWITH_FUZZ=1 -DFUZZ_BINDIR="$here/$out" \
        -DFUZZ_LIBRARY="-fsanitize=fuzzer,address"
      cmake --build "$bdir" --target "$entry" -j"$jobs"
      # FUZZ_BINDIR only takes effect on `cmake --install`, and installing would
      # also try to place the sibling fuzzers that were never built.
      cp "$bdir/fuzz/$entry" "$out/$entry"
      ;;
    muparser)
      if [[ "$engine" != "libfuzzer" ]]; then
        echo "muparser's harnesses have no main(); they need a libFuzzer driver," >&2
        echo "so build them with the libfuzzer engine." >&2
        exit 2
      fi
      # Mirrors the OSS-Fuzz recipe: static library, no OpenMP, and the harness
      # linked straight against libmuparser.a.
      local muflags="-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address"
      local bdir="$here/build/$slug/cmake"
      cmake -S "$src" -B "$bdir" -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_COMPILER="${CC:-clang}" -DCMAKE_CXX_COMPILER="clang++" \
        -DCMAKE_C_FLAGS="$muflags" -DCMAKE_CXX_FLAGS="$muflags" \
        -DCMAKE_C_FLAGS_RELEASE="-O1 -g -DNDEBUG" \
        -DCMAKE_CXX_FLAGS_RELEASE="-O1 -g -DNDEBUG" \
        -DBUILD_SHARED_LIBS=OFF -DENABLE_OPENMP=OFF -DENABLE_SAMPLES=OFF \
        -DBUILD_TESTING=OFF
      cmake --build "$bdir" --target muparser -j"$jobs"
      local harness="targets/$slug/oss-fuzz/$entry.cc"
      if [[ ! -f "$harness" ]]; then
        echo "harness $harness not found for entry $entry" >&2
        exit 1
      fi
      clang++ -O1 -g -std=c++11 -fsanitize=fuzzer,address \
        -I "$src/include" \
        "$harness" "$bdir/libmuparser.a" -o "$out/$entry"
      ;;
    libsndfile)
      if [[ "$engine" != "libfuzzer" ]]; then
        echo "libsndfile's fuzzers have no main(); they need a libFuzzer driver," >&2
        echo "so build them with the libfuzzer engine." >&2
        exit 2
      fi
      # Autotools project. configure.ac only enables the fuzzer rules when
      # LIB_FUZZING_ENGINE is exactly "-fsanitize=fuzzer" (it compares strings),
      # so ASan has to travel through CFLAGS/LDFLAGS instead.
      local sflags="-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address"
      (
        cd "$src"
        [[ -x ./configure ]] || autoreconf -vif
        CC="${CC:-clang}" CXX="clang++" \
        CFLAGS="$sflags" CXXFLAGS="$sflags" LDFLAGS="-fsanitize=address" \
        LIB_FUZZING_ENGINE="-fsanitize=fuzzer" \
        ./configure --disable-shared --enable-static --enable-ossfuzzers
        # Not plain `make`: the pinned revision is missing src/test_endswap.c
        # (an automake BUILT_SOURCE with no generator in-tree), and only the
        # `all` target wants it. Building the library plus the fuzzer skips it.
        make -j"$jobs" src/libsndfile.la
        make -j"$jobs" "ossfuzz/$entry"
      )
      cp "$src/ossfuzz/$entry" "$out/$entry"
      ;;
    mpg123)
      if [[ "$engine" != "libfuzzer" ]]; then
        echo "mpg123's harnesses have no main(); they need a libFuzzer driver," >&2
        echo "so build them with the libfuzzer engine." >&2
        exit 2
      fi
      # Autotools, but the release tarball already ships ./configure. Install to
      # a private prefix so the harness can link the instrumented libmpg123.a.
      local mflags="-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address"
      local prefix="$here/build/$slug/prefix"
      (
        cd "$src"
        CC="${CC:-clang}" CFLAGS="$mflags" \
        ./configure --prefix="$prefix" --enable-static --disable-shared \
          --with-cpu=generic
        make -j"$jobs"
        make install
      )
      # read_fuzzer.c is really C++ (it uses FuzzedDataProvider), so compile it
      # as C++ explicitly instead of relying on the file extension.
      # read_fuzzer.c is really C++ (it uses FuzzedDataProvider) but defines
      # LLVMFuzzerTestOneInput without extern "C". Compile it as C++, then
      # demangle that single entry symbol so libFuzzer's driver can find it.
      local obj="$out/$entry-harness.o"
      clang++ -O1 -g -fsanitize=address -I "$prefix/include" \
        -x c++ "targets/$slug/oss-fuzz/$entry.c" -x none -c -o "$obj"
      objcopy --redefine-sym \
        _Z22LLVMFuzzerTestOneInputPKhm=LLVMFuzzerTestOneInput "$obj"
      clang++ -O1 -g -fsanitize=fuzzer,address "$obj" \
        "$prefix/lib/libmpg123.a" -lm -o "$out/$entry"
      ;;
    libvpx)
      if [[ "$engine" != "libfuzzer" ]]; then
        echo "libvpx's fuzzers have no main(); they need a libFuzzer driver," >&2
        echo "so build them with the libfuzzer engine." >&2
        exit 2
      fi
      # libvpx is built out-of-tree by its own configure (not autoconf), exactly
      # like the OSS-Fuzz recipe: encoders enabled, unit tests and examples off.
      local vflags="-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address"
      local bdir="$here/build/$slug/vpx"
      local vsrc="$here/$src"
      rm -rf "$bdir"
      mkdir -p "$bdir"
      (
        cd "$bdir"
        CC="${CC:-clang}" CXX="clang++" CFLAGS="$vflags" CXXFLAGS="$vflags" \
        LD="clang++" LDFLAGS="-fsanitize=address" \
        "$vsrc/configure" \
          --enable-vp9-highbitdepth --disable-unit-tests --disable-examples \
          --size-limit=12288x12288 --disable-webm-io --enable-debug \
          --enable-vp8-encoder --enable-vp9-encoder \
          --extra-cflags="-DVPX_MAX_ALLOCABLE_MEMORY=1073741824"
        make -j"$jobs" all
      )
      # The encoder fuzzer is selected by -DENCODER; the manifest entry tells
      # which codec, e.g. vpx_enc_fuzzer_vp9 -> ENCODER=vp9.
      local codec="${entry##*_}"
      clang++ -O1 -g -std=c++11 -fsanitize=fuzzer,address \
        -DENCODER="$codec" -I "$vsrc" -I "$bdir" -Wl,--start-group \
        "$vsrc/examples/vpx_enc_fuzzer.cc" -o "$out/$entry" \
        "$bdir/libvpx.a" -Wl,--end-group
      ;;
    libwebp)
      if [[ "$engine" != "libfuzzer" ]]; then
        echo "libwebp's fuzz targets are FuzzTest binaries; build them with the" >&2
        echo "libfuzzer engine." >&2
        exit 2
      fi
      # Upstream moved its fuzzers to FuzzTest. FUZZTEST_COMPATIBILITY_MODE
      # makes FuzzTest expose an LLVMFuzzerTestOneInput entry point, which is the
      # only mode the OSS-Fuzz recipe supports too. The first build fetches
      # FuzzTest itself into the build tree, so it takes a while.
      local wflags="-O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer-no-link,address"
      wflags="$wflags -DFUZZTEST_COMPATIBILITY_MODE -DWEBP_FUZZER_ENABLE_NALLOC"
      wflags="$wflags -DWEBP_MAX_IMAGE_SIZE=838860800"
      local bdir="$here/build/$slug/cmake"
      # NOTE: FuzzTest also supports FUZZTEST_COMPATIBILITY_MODE=libfuzzer, but
      # this checkout does not emit an LLVMFuzzerTestOneInput symbol for it, so
      # linking libFuzzer's main fails. The binary below therefore runs the
      # FUZZ_TESTs once per invocation, which is still enough to exercise the
      # encoder/decoder pair for coverage work.
      cmake -S "$src" -B "$bdir" -G Ninja \
        -DCMAKE_BUILD_TYPE=RelWithDebInfo \
        -DCMAKE_C_COMPILER="${CC:-clang}" -DCMAKE_CXX_COMPILER="clang++" \
        -DCMAKE_C_FLAGS="$wflags" -DCMAKE_CXX_FLAGS="$wflags" \
        -DCMAKE_C_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
        -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-g -DNDEBUG" \
        -DWEBP_BUILD_FUZZTEST=ON -DFUZZTEST_COMPATIBILITY_MODE=libfuzzer
      cmake --build "$bdir" --target "$entry" -j"$jobs"
      cp "$bdir/tests/fuzzer/$entry" "$out/$entry"
      ;;
    giflib)
      local cc="${CC:-clang}"
      local cxx="clang++"
      if [[ "$engine" == "afl" ]]; then
        cc="${AFL_CC:-afl-clang-fast}"
        cxx="${AFL_CXX:-afl-clang-fast++}"
      fi
      # giflib ships a hand-written Makefile, no configure step. The library
      # objects have to carry the sanitiser and coverage flags themselves:
      # instrumenting only the harness would leave the fuzzer blind to every
      # edge inside giflib and the campaign would plateau after a few minutes.
      local libflags="-O1 -g -fPIC -std=gnu99 -fno-omit-frame-pointer"
      if [[ "$engine" == "libfuzzer" ]]; then
        libflags="$libflags -fsanitize=fuzzer-no-link,address"
      fi
      make -C "$src" -j"$jobs" CC="$cc" CFLAGS="$libflags" libgif.a
      # `PrintGifError` lives in the qprintf utility, not in libgif, and the
      # shared harness references it. Build it with the C compiler: handing the
      # .c file to clang++ would mangle the symbol and the link would still fail.
      "$cc" $libflags -c "$src/qprintf.c" -o "$out/qprintf.o"
      "$cxx" -O1 -g ${cflags[@]+"${cflags[@]}"} -I "$src" \
        "targets/$slug/oss-fuzz/dgif_target.cc" \
        "targets/$slug/oss-fuzz/dgif_fuzz_common.cc" \
        "$out/qprintf.o" \
        "$src/libgif.a" -o "$out/$entry"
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
    # --no-pull avoids the interactive "Pull latest base images?" prompt when
    # running non-interactively (e.g. on AWS Spot with no TTY).
    python3 oss-fuzz/infra/helper.py build_image --no-pull "$project"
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
