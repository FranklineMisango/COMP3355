# Building `libwebp` from source

- Upstream project: <https://chromium.googlesource.com/webm/libwebp>
- Pinned commit: `9c4a699e5aacc1995a27ca3bf1643c8b2378616c`
- Source directory inside OSS-Fuzz: `/src/libwebp`
- OSS-Fuzz project: `libwebp`
- Fuzz target (entry point): `enc_dec_fuzzer`
- Input type: `webp`

## One command

```bash
../../scripts/fetch-sources.sh libwebp        # clone the pinned source
../../scripts/build-target.sh libwebp libfuzzer
```

The binary is written to `../../build/libwebp/libfuzzer/enc_dec_fuzzer`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.
