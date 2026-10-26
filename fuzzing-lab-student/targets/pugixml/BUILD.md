# Building `pugixml` from source

- Upstream project: <https://github.com/zeux/pugixml>
- Pinned commit: `27b68329de32cf9c601ca8eb6c588fd639960c40`
- Source directory inside OSS-Fuzz: `/src/pugixml`
- OSS-Fuzz project: `pugixml`
- Fuzz target (entry point): `fuzz_parse`
- Input type: `xml`

## One command

```bash
../../scripts/fetch-sources.sh pugixml        # clone the pinned source
../../scripts/build-target.sh pugixml libfuzzer
```

The binary is written to `../../build/pugixml/libfuzzer/fuzz_parse`. Use `afl` instead of `libfuzzer` for an
AFL++ build. See `../../docs/build-locally.md` for the manual steps and
`../../docs/fuzzers.md` for the fuzzing commands.
