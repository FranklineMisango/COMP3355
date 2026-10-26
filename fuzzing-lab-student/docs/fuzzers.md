# Document 2 — using fuzzers with this lab

You can use **any** fuzzing engine. This document shows how to build a target
for the two engines the lab is set up for (libFuzzer and AFL++) and how to run
them. Read `workflow.md` first: it explains what you submit and how you are
scored.

The rule that never changes: **the seed file is what counts**. A seed found by
AFL++, libFuzzer, honggfuzz, a script, or by hand is evaluated in exactly the
same way.

## 0. Build the target first

The lab ships no binaries, so every fuzzer needs a target you built yourself:

```bash
./scripts/fetch-sources.sh cjson                 # pinned source
./scripts/build-target.sh cjson libfuzzer        # binary for libFuzzer
./scripts/build-target.sh cjson afl              # binary for AFL++
```

The build script writes `build/cjson/libfuzzer/cjson_read_fuzzer` (or
`build/cjson/afl/cjson_read_fuzzer`). See `build-locally.md` for the manual
compile commands and for the targets that need extra care.

Note the difference between the two builds:

| Engine | What the binary is | Why |
|---|---|---|
| libFuzzer | the harness linked with libFuzzer | libFuzzer *is* the driver: it feeds and mutates the input |
| AFL++ | the harness compiled with `afl-clang-fast`, reading a file from `argv` | AFL++ runs the program and watches shared-memory coverage |

The central evaluator uses neither: it uses a plain binary that executes one
input once and exits.

## 1. libFuzzer

libFuzzer links an `LLVMFuzzerTestOneInput(const uint8_t *, size_t)` function
into an executable. It starts from a corpus directory, mutates inputs, and
keeps the ones that reach new coverage.

### Fuzz

```bash
mkdir -p corpus
cp targets/cjson/seeds/* corpus/          # start from the preliminary corpus
./build/cjson/libfuzzer/cjson_read_fuzzer corpus -max_total_time=300
```

or, with the helper script that does both steps:

```bash
./scripts/fuzz-target.sh cjson libfuzzer 300
```

Interesting inputs are written into the corpus directory; the helper script
uses `build/cjson/libfuzzer/corpus/`.

### Useful flags

| Flag | Meaning |
|---|---|
| `-max_total_time=300` | stop after 300 seconds |
| `-max_len=4096` | do not grow inputs beyond 4096 bytes |
| `-timeout=2` | give up on an input that takes longer than 2 seconds |
| `-print_final_stats=1` | print a summary at exit |
| `-dict=file.dict` | use a dictionary (OSS-Fuzz ships one per target, e.g. `build/cjson/libfuzzer/cjson_read_fuzzer.dict`) |
| `-artifact_prefix=artifacts/` | where to write crashing inputs |
| `-jobs=4 -workers=4` | parallel fuzzing |
| `-runs=1 my-seed` | execute one input once, no mutation (a good sanity check) |

### Shrink what you found

Smaller seeds are easier to understand, faster to evaluate, and easier to
explain — submit those:

```bash
mkdir -p minimize-out
./build/cjson/libfuzzer/cjson_read_fuzzer -merge=1 minimize-out corpus
```

## 2. AFL++

AFL++ instruments the target at compile time and drives it with a shared-memory
coverage map. It writes each mutated input to a file whose name replaces `@@` on
the command line, which is why the harness must accept a path.

### Install AFL++

On Linux:

```bash
git clone https://github.com/AFLplusplus/AFLplusplus.git
cd AFLplusplus
make distrib          # builds afl-fuzz, afl-clang-fast, afl-tmin, ...
sudo make install
```

`make distrib` needs a full LLVM toolchain; if it fails, use the official image:

```bash
docker run --rm -it -v "$PWD":/work -w /work aflplusplus/aflplusplus
```

Many distributions also package AFL++ (`sudo apt install afl++`); version 3.x or
4.x is fine.

### Build and run

```bash
./scripts/build-target.sh cjson afl           # afl-clang-fast build
./scripts/fuzz-target.sh cjson afl 300        # runs afl-fuzz for 300 s
```

Manually, the equivalent is:

```bash
mkdir -p in out
cp targets/cjson/seeds/* in/
afl-fuzz -i in -o out -m none -V 300 -- ./build/cjson/afl/cjson_read_fuzzer @@
```

### Useful flags

| Flag | Meaning |
|---|---|
| `-i in` / `-o out` | input corpus / output directory |
| `-m none` | no memory limit (several targets need this) |
| `-t 2000` | per-run timeout in milliseconds |
| `-V 300` | stop after 300 seconds |
| `-x dict` | use a dictionary |
| `-C` | crash exploration mode |
| `-M` / `-S` | parallel master / secondary instances |

If AFL++ complains about the CPU governor or about core dumps:

```bash
export AFL_SKIP_CPUFREQ=1
export AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1
```

### Shrink what you found

```bash
afl-tmin -i out/default/crashes/id:000000 -o minimized -- \
  ./build/cjson/afl/cjson_read_fuzzer @@
```

Interesting inputs live under `out/default/queue/` (new coverage) and
`out/default/crashes/` (crashes).

## 3. Other engines

honggfuzz, FuzzTest, libAFL, Radamsa-style mutators and hand-written generators
all work, because the evaluator only sees your files:

* **honggfuzz** — same shape as AFL++: compile with `hfuzz-clang`, then run
  `honggfuzz -i in -W work -- ./target ___FILE___`.
* **FuzzTest** — required for `libwebp`, whose OSS-Fuzz entry point is the named
  test `EncArbitraryDec.EncDecTest`; build it with the `--oss-fuzz` route.
* **hand-made seeds** — for structured formats, writing a small generator that
  emits valid files is often the highest-scoring strategy.

## 4. Fuzzing when your machine is not Linux

The target binaries are Linux ELF executables, so on macOS/Windows run the
fuzzer inside a container:

```bash
docker run --rm -it -v "$PWD":/work -w /work ubuntu:24.04 bash
apt-get update && apt-get install -y afl++ clang
./scripts/build-target.sh cjson afl
./scripts/fuzz-target.sh cjson afl 300
```

`build-target.sh --oss-fuzz` already compiles inside a container; only the
fuzzing step needs one if you use AFL++ on a non-Linux host.

## 5. A workflow that scores well

1. **Reproduce the corpus.** Run the target on the preliminary seeds first and
   make sure your build accepts them.
2. **Fuzz to explore.** Let the engine run for a few minutes on the preliminary
   corpus, using the shipped dictionary if there is one.
3. **Look at the coverage map** on the lab website to see which files and
   branches are still untouched.
4. **Aim at the gaps.** Use the dictionary, a custom mutator, or hand-crafted
   inputs for the parts of the format nobody reached yet.
5. **Minimise.** Submit the smallest input that keeps the interesting behaviour.
6. **Submit and read your report.** Unique branches are worth more than
   branches everyone already has; your report tells you which is which.
7. **Iterate.** Coverage accumulates over your whole history, so a later
   submission never loses the score of an earlier one.

## 6. Checking a build quickly

Before a long campaign, check that the binary really runs your seed:

```bash
# libFuzzer build: execute one file, no mutation
./build/cjson/libfuzzer/cjson_read_fuzzer -runs=1 targets/cjson/seeds/seed-001.json

# AFL++ build: the harness takes a file path
./build/cjson/afl/cjson_read_fuzzer targets/cjson/seeds/seed-001.json
```

A silent exit with status 0 means the input was accepted. A message like
`Unexpected file format` means the seed does not match what the harness expects.
For `cjson` the input is four configuration bytes, then the JSON document, then
a NUL byte — read `targets/cjson/oss-fuzz/` and the shipped seeds.
