# Building `cjson` from source

- Upstream project: <https://github.com/DaveGamble/cJSON>
- Pinned commit: `fb16e5cf358798aabb049655975cde8427101056`
- Source directory inside OSS-Fuzz: `/src/cjson`
- OSS-Fuzz project: `cjson`
- Fuzz target (entry point): `cjson_read_fuzzer`
- Input type: `json`

## One command

```bash
../../scripts/fetch-sources.sh cjson        # clone the pinned source
../../scripts/build-target.sh cjson libfuzzer
```

The binary is written to `../../build/cjson/libfuzzer/cjson_read_fuzzer`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.
