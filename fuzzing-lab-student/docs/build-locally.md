# Building the targets from source

Every target in this lab is pinned to an exact upstream revision. You compile it
yourself; the handout contains no binaries.

The one-command version of everything below is:

```bash
./scripts/setup-lab.sh                 # all targets, libFuzzer builds
./scripts/setup-lab.sh cjson --engine both
```

## 1. Pick a route

| Route | Command | Needs | Works for |
|---|---|---|---|
| OSS-Fuzz container (exact tutor toolchain) | `./scripts/build-target.sh <slug> <engine>` | Docker | all ten targets |
| Native | `./scripts/build-target.sh <slug> <engine> --native` | clang/cmake on your machine | `cjson`, `pugixml`, `tinyxml2` |

Both routes compile the **same** harness (the OSS-Fuzz harness is shipped under
`targets/<slug>/oss-fuzz/`), so a seed you found against one build behaves the
same on the other.

## 2. Get the pinned source

```bash
./scripts/fetch-sources.sh cjson
git -C source-repos/cjson log -1        # must match the commit in the manifest
cat targets/cjson/manifest.json
```

The manifest is the source of truth for the build:

```json
{
  "slug": "cjson",
  "repository": "https://github.com/DaveGamble/cJSON",
  "source_commit": "fb16e5cf358798aabb049655975cde8427101056",
  "oss_fuzz_project": "cjson",
  "entry": "cjson_read_fuzzer",
  "input_type": "json"
}
```

Two targets need a note:

* `mpg123` upstream publishes **snapshot tarballs** rather than a git history.
  The manifest records the tarball URL and its SHA-256, and the OSS-Fuzz
  container route downloads exactly that file.
* `libwebp`'s current OSS-Fuzz entry point is the **FuzzTest** target
  `EncArbitraryDec.EncDecTest`. Build it with the container route; the entry
  point is the named test, not a plain binary.

## 3. Worked example: cjson, natively

```bash
./scripts/fetch-sources.sh cjson
cd source-repos/cjson

mkdir -p build && cd build
cmake -DBUILD_SHARED_LIBS=OFF -DENABLE_CJSON_TEST=OFF ..
make -j"$(nproc)"
cd ..

# libFuzzer build
clang -O1 -g -fsanitize=fuzzer,address \
  -I. -Ibuild \
  fuzzing/cjson_read_fuzzer.c build/libcjson.a \
  -o ../../build/cjson/libfuzzer/cjson_read_fuzzer
```

Read `fuzzing/cjson_read_fuzzer.c`: the harness takes its first four bytes as
configuration flags, parses the rest as JSON, and expects a NUL byte at the end.
That is why the preliminary seeds look the way they do.

Run it:

```bash
cd ../..
mkdir -p corpus && cp targets/cjson/seeds/* corpus/
./build/cjson/libfuzzer/cjson_read_fuzzer corpus -max_total_time=120
```

## 4. Other native recipes

### pugixml

```bash
./scripts/fetch-sources.sh pugixml
clang++ -O1 -g -std=c++11 -fsanitize=fuzzer,address \
  -I source-repos/pugixml/src \
  source-repos/pugixml/tests/fuzz_parse.cpp \
  source-repos/pugixml/src/pugixml.cpp \
  -o build/pugixml/libfuzzer/fuzz_parse
```

### tinyxml2

```bash
./scripts/fetch-sources.sh tinyxml2
clang++ -O1 -g -std=c++11 -fsanitize=fuzzer,address \
  -I source-repos/tinyxml2/include \
  targets/tinyxml2/oss-fuzz/xmltest2.cpp \
  source-repos/tinyxml2/tinyxml2.cpp \
  -o build/tinyxml2/libfuzzer/xmltest2
```

### muparser

`muparser` needs its library built first; the harness is
`targets/muparser/oss-fuzz/c_api_fuzzer.cc` and the build script
`targets/muparser/oss-fuzz/build.sh` shows the exact flags used upstream.

### Everything else

`giflib`, `libjpeg-turbo`, `libsndfile`, `libvpx`, `libwebp` and `mpg123` pull in
dependencies (protobuf, nasm, libflac, …). Use the container route:

```bash
./scripts/build-target.sh libvpx libfuzzer
```

## 5. The container route in detail

```bash
./scripts/setup-oss-fuzz.sh                      # shallow clone of google/oss-fuzz
./scripts/build-target.sh libvpx libfuzzer       # or: afl
```

What the script does:

1. builds (or reuses) the OSS-Fuzz project image `gcr.io/oss-fuzz/libvpx`, which
   contains the project's dependencies and source;
2. starts that image and checks out the **pinned commit** from the manifest
   inside it;
3. runs OSS-Fuzz's `compile` entry point with `FUZZING_ENGINE=libfuzzer` (or
   `afl`) and `SANITIZER=address`;
4. copies the resulting fuzz target to
   `build/<slug>/<engine>/<entry>`.

The upstream build recipe is available to read at
`targets/<slug>/oss-fuzz/build.sh`, and it is what the tutor's canonical build
uses as well.

## 6. Building the evaluator-style binary yourself

The central evaluator does not use a fuzzer at all. It runs a **one-shot
binary**: the same harness, linked with a tiny `main()` that reads each file
given on the command line, calls `LLVMFuzzerTestOneInput` once, and exits.

`examples/standalone_main.c` is that driver. You can build the same kind of
binary locally and check how much coverage a seed gives:

```bash
clang -O1 -g -fprofile-instr-generate -fcoverage-mapping \
  -I source-repos/cjson -I source-repos/cjson/build \
  examples/standalone_main.c source-repos/cjson/fuzzing/cjson_read_fuzzer.c \
  source-repos/cjson/build/libcjson.a -o build/cjson/oneshot

LLVM_PROFILE_FILE=seed.profraw ./build/cjson/oneshot targets/cjson/seeds/seed-001.json
llvm-profdata merge -sparse seed.profraw -o seed.profdata
llvm-cov report ./build/cjson/oneshot -instr-profile=seed.profdata
```

That is exactly the measurement the central evaluator performs, so it is a good
way to see whether a seed is worth submitting.

## 7. Common problems

| Symptom | Cause |
|---|---|
| `git checkout` fails in the container | the image's source directory is a tarball (`mpg123`); the script skips the checkout there |
| `clang: error: unsupported option '-fsanitize=fuzzer'` | use a real LLVM clang, not a GCC wrapper; `gcc` cannot build libFuzzer targets |
| `ld: library '.../libclang_rt.fuzzer_osx.a' not found` | the Apple Command Line Tools clang has no libFuzzer runtime; install LLVM (`brew install llvm`) and use its `clang`, or build with `--oss-fuzz` |
| AFL++ build produces no coverage | you compiled with `CC=clang` instead of `afl-clang-fast`; rebuild with `./scripts/build-target.sh <slug> afl` |
| the binary crashes immediately on every input | the harness expects a file path, not stdin |
| `Unexpected file format` from libFuzzer | the seed does not match the harness's input handling (see section 3 for `cjson`) |
