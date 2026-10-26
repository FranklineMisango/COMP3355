# Building `giflib` from source

- Upstream project: <https://gitlab.com/esr/giflib>
- Pinned commit: `a8e3114a81f0987a61d06a41c99fd7cc2d58232c`
- Source directory inside OSS-Fuzz: `/src/giflib-code`
- OSS-Fuzz project: `giflib`
- Fuzz target (entry point): `dgif_target`
- Input type: `gif`

## One command

```bash
../../scripts/fetch-sources.sh giflib        # clone the pinned source
../../scripts/build-target.sh giflib libfuzzer
```

The binary is written to `../../build/giflib/libfuzzer/dgif_target`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.

## Harness files shipped with this target

```text
oss-fuzz/ProtoToGif.cpp
oss-fuzz/ProtoToGif.h
oss-fuzz/dgif_fuzz_common.cc
oss-fuzz/dgif_fuzz_common.h
oss-fuzz/dgif_protobuf_target.cc
oss-fuzz/dgif_target.cc
oss-fuzz/dgif_target.options
oss-fuzz/egif_fuzz_common.cc
oss-fuzz/egif_fuzz_common.h
oss-fuzz/egif_target.cc
```

These are the OSS-Fuzz sources for the target, kept here so you can
read the harness that your seeds are fed into.
