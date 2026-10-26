# Targets in this handout

Each directory holds one target: its manifest (repository, pinned
commit, entry point), the preliminary seed corpus, the OSS-Fuzz harness
sources and a `BUILD.md` with the exact build commands.

No binaries are shipped. Build the target yourself:

```bash
cd ..                              # the handout root
./scripts/fetch-sources.sh cjson
./scripts/build-target.sh cjson libfuzzer
./scripts/fuzz-target.sh cjson libfuzzer 300
```

| Directory | Entry point | Input | Preliminary seeds |
|---|---|---|---|
| `cjson/` | `cjson_read_fuzzer` | json | 10 |
| `giflib/` | `dgif_target` | gif | 6 |
| `libjpeg-turbo/` | `cjpeg_fuzzer` | image (tga/bmp/gif) | 6 |
| `libsndfile/` | `sndfile_fuzzer` | audio | 5 |
| `libvpx/` | `vpx_enc_fuzzer_vp9` | vpx-raw-yuv | 5 |
| `libwebp/` | `enc_dec_fuzzer@EncArbitraryDec.EncDecTest` | webp | 5 |
| `mpg123/` | `read_fuzzer` | mp3 | 1 |
| `muparser/` | `c_api_fuzzer` | muparser-config+expression | 8 |
| `pugixml/` | `fuzz_parse` | xml | 6 |
| `tinyxml2/` | `xmltest2` | xml | 6 |

See `../docs/build-locally.md` for the manual compile commands and
`../docs/fuzzers.md` for the fuzzing commands.
