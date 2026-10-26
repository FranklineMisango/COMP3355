# Building `mpg123` from source

- Upstream project: <https://sourceforge.net/projects/mpg123/>
- Pinned commit: `(snapshot)`
- Source directory inside OSS-Fuzz: `/src/mpg123`
- OSS-Fuzz project: `mpg123`
- Fuzz target (entry point): `read_fuzzer`
- Input type: `mp3`

## One command

```bash
../../scripts/fetch-sources.sh mpg123        # clone the pinned source
../../scripts/build-target.sh mpg123 libfuzzer
```

The binary is written to `../../build/mpg123/libfuzzer/read_fuzzer`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.

## Harness files shipped with this target

```text
oss-fuzz/decode_fuzzer.cc
oss-fuzz/read_fuzzer.c
```

These are the OSS-Fuzz sources for the target, kept here so you can
read the harness that your seeds are fed into.
