# Student fuzzing toolchain for COMP3355 fuzzing lab.
#
# The host has no clang/cmake/AFL++ and no passwordless sudo, so every build and
# every campaign runs inside this image with the handout mounted at /work.
#
#   docker build -t flab-toolchain:latest -f docker/fuzz-toolchain.dockerfile docker
#
# Contents:
#   clang/clang++ 18 + libFuzzer runtime + compiler-rt sanitisers  (libFuzzer route)
#   afl++ (apt) -> afl-fuzz, afl-clang-fast                        (AFL++ route)
#   cmake, ninja, make, autotools, pkg-config                      (target builds)
#   gcc + gcov/lcov, llvm-cov/llvm-profdata                        (coverage checks)
#   gdb, valgrind, ltrace/strace?, file, binutils                  (triage)
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
ENV LANG=C.UTF-8
ENV LLVM_VERSION=18

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        clang-${LLVM_VERSION} clang lld-${LLVM_VERSION} llvm-${LLVM_VERSION} \
        libfuzzer-${LLVM_VERSION}-dev \
        libclang-rt-${LLVM_VERSION}-dev \
        cmake ninja-build make pkg-config \
        autoconf automake libtool m4 \
        git curl wget ca-certificates xz-utils zip unzip \
        python3 python3-pip python3-venv \
        zlib1g-dev libssl-dev libbz2-dev liblzma-dev \
        flac libflac-dev libogg-dev libvorbis-dev \
        libopus-dev libmpg123-dev libmp3lame-dev \
        vorbis-tools opus-tools sox libsox-fmt-all \
        nasm yasm binutils file \
        gdb valgrind \
        lcov \
        afl++ \
        vim less tree jq bc \
    && rm -rf /var/lib/apt/lists/*

# Make the versioned LLVM tools the default names.
RUN for t in clang clang++ llvm-cov llvm-profdata llvm-symbolizer llvm-ar \
             llvm-nm llvm-objdump llvm-strip llvm-config; do \
        if [ -x "/usr/bin/$t-${LLVM_VERSION}" ]; then \
            ln -sf "/usr/bin/$t-${LLVM_VERSION}" "/usr/local/bin/$t"; \
        fi; \
    done \
    && (command -v clang && clang --version | head -1) \
    && (command -v afl-fuzz && afl-fuzz --help 2>&1 | head -1 || true)

# AFL++ runtime knobs that avoid needing privileges inside the container.
ENV AFL_SKIP_CPUFREQ=1 \
    AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
    AFL_AUTORESUME=1 \
    AFL_NO_AFFINITY=1 \
    AFL_IGNORE_PROBLEMS=1 \
    ASAN_OPTIONS=abort_on_error=1:symbolize=0:detect_leaks=0

WORKDIR /work

# Sanity check at build time: libFuzzer + ASan must actually link and start.
RUN printf 'extern "C" int LLVMFuzzerTestOneInput(const unsigned char *d, unsigned long s){return s&&d[0]==65;}\n' > /tmp/t.cc \
    && clang++ -O1 -g -fsanitize=fuzzer,address /tmp/t.cc -o /tmp/t \
    && mkdir -p /tmp/corpus \
    && /tmp/t /tmp/corpus -runs=0 2>&1 | tail -2 \
    && echo "libFuzzer+ASan toolchain OK" \
    && rm -rf /tmp/t /tmp/t.cc /tmp/corpus

CMD ["/bin/bash"]
