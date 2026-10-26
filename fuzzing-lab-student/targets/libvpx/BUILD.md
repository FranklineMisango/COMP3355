# Building `libvpx` from source

- Upstream project: <https://chromium.googlesource.com/webm/libvpx>
- Pinned commit: `d2413e2ca11039724ca33bb4d661ca2c94cb501e`
- Source directory inside OSS-Fuzz: `/src/libvpx`
- OSS-Fuzz project: `libvpx`
- Fuzz target (entry point): `vpx_enc_fuzzer_vp9`
- Input type: `vpx-raw-yuv`

## One command

```bash
../../scripts/fetch-sources.sh libvpx        # clone the pinned source
../../scripts/build-target.sh libvpx libfuzzer
```

The binary is written to `../../build/libvpx/libfuzzer/vpx_enc_fuzzer_vp9`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.

## Harness files shipped with this target

```text
oss-fuzz/vpx_dec_fuzzer.dict
```

These are the OSS-Fuzz sources for the target, kept here so you can
read the harness that your seeds are fed into.
