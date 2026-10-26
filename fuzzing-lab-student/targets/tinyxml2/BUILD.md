# Building `tinyxml2` from source

- Upstream project: <https://github.com/leethomason/tinyxml2>
- Pinned commit: `8224e427b655b83dae5e2298f1e6919523a78737`
- Source directory inside OSS-Fuzz: `/src/tinyxml2`
- OSS-Fuzz project: `tinyxml2`
- Fuzz target (entry point): `xmltest2`
- Input type: `xml`

## One command

```bash
../../scripts/fetch-sources.sh tinyxml2        # clone the pinned source
../../scripts/build-target.sh tinyxml2 libfuzzer
```

The binary is written to `../../build/tinyxml2/libfuzzer/xmltest2`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.

## Harness files shipped with this target

```text
oss-fuzz/xml.dict
oss-fuzz/xmltest.cpp
oss-fuzz/xmltest.options
oss-fuzz/xmltest2.cpp
oss-fuzz/xmltest2.options
```

These are the OSS-Fuzz sources for the target, kept here so you can
read the harness that your seeds are fed into.
