# Building `libjpeg-turbo` from source

- Upstream project: <https://github.com/libjpeg-turbo/libjpeg-turbo>
- Pinned commit: `1157d37cfab977f8f7f8344aededdfd951222c89`
- Source directory inside OSS-Fuzz: `/src/libjpeg-turbo.main`
- OSS-Fuzz project: `libjpeg-turbo`
- Fuzz target (entry point): `cjpeg_fuzzer`
- Input type: `image (tga/bmp/gif)`

## One command

```bash
../../scripts/fetch-sources.sh libjpeg-turbo        # clone the pinned source
../../scripts/build-target.sh libjpeg-turbo libfuzzer
```

The binary is written to `../../build/libjpeg-turbo/libfuzzer/cjpeg_fuzzer`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.
