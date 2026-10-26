# Building `libsndfile` from source

- Upstream project: <https://github.com/libsndfile/libsndfile>
- Pinned commit: `b9103bd48b6c8fb517ae737fe3baee0c718b804c`
- Source directory inside OSS-Fuzz: `/src/libsndfile`
- OSS-Fuzz project: `libsndfile`
- Fuzz target (entry point): `sndfile_fuzzer`
- Input type: `audio`

## One command

```bash
../../scripts/fetch-sources.sh libsndfile        # clone the pinned source
../../scripts/build-target.sh libsndfile libfuzzer
```

The binary is written to `../../build/libsndfile/libfuzzer/sndfile_fuzzer`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.
