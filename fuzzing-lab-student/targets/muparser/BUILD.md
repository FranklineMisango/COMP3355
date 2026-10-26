# Building `muparser` from source

- Upstream project: <https://github.com/beltoforion/muparser>
- Pinned commit: `508cce97d983c4c61099ceacc11c984a60053967`
- Source directory inside OSS-Fuzz: `/src/muparser`
- OSS-Fuzz project: `muparser`
- Fuzz target (entry point): `c_api_fuzzer`
- Input type: `muparser-config+expression`

## One command

```bash
../../scripts/fetch-sources.sh muparser        # clone the pinned source
../../scripts/build-target.sh muparser libfuzzer
```

The binary is written to `../../build/muparser/libfuzzer/c_api_fuzzer`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.

## Harness files shipped with this target

```text
oss-fuzz/c_api_fuzzer.cc
oss-fuzz/set_eval_fuzzer.cc
```

These are the OSS-Fuzz sources for the target, kept here so you can
read the harness that your seeds are fed into.
