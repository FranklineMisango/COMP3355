# Local workflow (this machine)

Everything here works **without root**: the toolchain lives in a Docker image and
the repo is mounted into it, so the host only needs `docker`, `git`, `python3`
and `gcc` (for the evaluator-style coverage build).

## 1. The toolchain image

```bash
docker build -t flab-toolchain:latest -f docker/fuzz-toolchain.dockerfile docker
./scripts/in-container.sh 'clang --version && cmake --version && afl-fuzz --help | head -1'
./scripts/in-container.sh bash          # interactive shell inside /work
```

`scripts/in-container.sh` runs any command as **your** UID/GID, so files written
into the repository stay yours. The image ships clang 18 + libFuzzer + compiler-rt
sanitizers, AFL++ (`afl-fuzz`, `afl-clang-fast`), cmake/ninja/make, gcc/gcov,
lcov, gdb, valgrind.

Builds are therefore always:

```bash
./scripts/in-container.sh './scripts/build-target.sh cjson libfuzzer --native'
```

## 2. Repairs this machine needed

| Problem | Fix |
|---|---|
| `targets/*/manifest.json` missing from the handout, so `fetch-sources.sh` said *unknown target* | regenerated from `BUILD.md` + `oss-fuzz/project.yaml` with `tools/reconstruct_manifests.py` |
| `tinyxml2` native build failed (`tinyxml2/tinyxml2.h: file not found`) because the pinned revision keeps the header at the repo root while the harness expects the installed layout | `scripts/build-target.sh` now creates a shim include directory |
| `corpora/cjson.zip` was the only place the cjson seeds lived | extracted to `targets/cjson/seeds/` like every other target |

## 3. Measuring a corpus like the evaluator does

The central evaluator runs a one-shot binary built with **GCC `--coverage`** and
reports the union over your seeds. `tools/seed_coverage.sh` reproduces that
locally:

```bash
./tools/seed_coverage.sh cjson targets/cjson/seeds          # baseline
./tools/seed_coverage.sh cjson work/cjson/min               # your corpus
./tools/seed_coverage.sh cjson work/cjson/gen --per-seed    # per-file report
```

`tools/uncovered.py` reads the resulting `.gcov` and ranks the gaps **by
function**, separating two very different things:

* **never-called functions** — `gcov` prints `called 0`; no seed can ever reach
  them, so they cap the maximum score;
* **reachable but uncovered lines** — the only place further work pays off.

```bash
gcov -b -c -o build/cjson/bin-gcov build/cjson/bin-gcov/target-cJSON.gcno
python3 tools/uncovered.py cJSON.c.gcov --top 12
python3 tools/uncovered.py cJSON.c.gcov --function print_string_ptr --lines
```

## 4. What that told us about `cjson`

`cjson_read_fuzzer` only proceeds when the input is

```text
<4 flag bytes: '0'/'1'> <JSON text> '\0'
```

and the four flags select **16 independent configurations**
(`minify`, `require_termination`, `formatted`, `buffered`). Every shipped seed
uses `0000`, so a plain fuzzer has to discover the other 15 quadrants by
mutation. `tools/seedgen_cjson.py` writes them deliberately, crossed with a
matrix of JSON features:

```bash
python3 tools/seedgen_cjson.py --out work/cjson/gen                 # 16 flag sets
python3 tools/seedgen_cjson.py --out work/cjson/gen-zero --zero-flags-only
```

Measured on the same 79 payloads: `0000` only → **36.0 %** branch coverage;
all 16 flag sets → **40.4 %**.

`cJSON.c` has 944 gcov branch arms, but **402 of them live in 83 functions the
harness never calls** (`cJSON_Compare`, `cJSON_Duplicate`, `cJSON_Create*Array`,
`cJSON_SetValuestring`, …). The reachable ceiling is therefore ~57 %, and a
50-second libFuzzer campaign already takes 526 of the 542 reachable arms. The
remaining slice is mostly `malloc`-failure paths, which no input can trigger —
which is why the lab README calls these targets hard.

## 5. Submitting

```bash
./tools/pack_submission.sh cjson work/cjson/min --dry-run    # check the 20 MiB rule
FLAB_USER=<student id> FLAB_PASSWORD='<password>' \
  ./tools/pack_submission.sh cjson work/cjson/min            # pack + submit
```

The packer enforces the rules from `docs/workflow.md` locally (one target, ≤ 20
MiB) and renames the seeds deterministically so the feedback report is readable.
Submissions are serialised per student: a `409` means the previous batch is still
being evaluated.

### Don't minimise with `libFuzzer -merge=1` when mixing engine and hand-made seeds

libFuzzer minimises against **its own** edge counters, which are not the same
partition as the gcov branch arms the evaluator scores. It dropped a set of
UTF-16/UTF-32 documents that libFuzzer considered "already covered" but that
together held 3 (tinyxml2) and 24 (pugixml) branches. `tools/merge_corpus.sh`
unions directories and deduplicates on the SHA-256 of the bytes instead — sizes
do not matter (20 MiB per submission), coverage does.

## 6. Measured results on this machine

| Target | Shipped seeds | After campaign | Reachable ceiling |
|---|---|---|---|
| `cjson` | 35.11 % | **44.06 %** | ~57 % of `cJSON.c` arms |
| `tinyxml2` | 25.56 % | **38.34 %** | ~46 % |
| `pugixml` | 6.74 % | **14.06 %** | ~18 % |

Percentages are gcov branch arms over the whole instrumented binary — the same
measurement the evaluator makes. The ceilings come from `tools/uncovered.py`:
the rest of each parser lives in functions the harness never calls
(`cJSON_Compare`, pugixml's XPath/`save` API, tinyxml2's printer), so no seed can
ever reach it.

## 7. Where the remaining points are

* **The last reachable arms.** `cjson` has 16 left, `tinyxml2` 10, `pugixml` 98.
  Almost all are encoding sniffing (`Identify`, `ConvertUTF32ToUTF8`,
  `GetCharacterRef`, `guess_buffer_encoding`, `strconv_*`) — that is what
  `tools/seedgen_xml.py` targets (+3 and +24 branches respectively, on branches
  a plain ASCII corpus never reaches).
* **Bugs.** A confirmed bug is worth `FLAB_BUG_AWARD` (10) on top of everything,
  far more than the last few branches. The corpora here are ASan-clean so far
  (`work/*/artifacts` is empty), so this needs longer, differently-shaped
  campaigns rather than more of the same.
* **The seven container-only targets** (`giflib`, `libjpeg-turbo`, `libsndfile`,
  `libvpx`, `libwebp`, `mpg123`, `muparser`) are untouched and probably less
  saturated — the largest absolute gains left are there.

> The lab password is not stored in this repository. `pem_folder/` holds the RSA
> key pair, but its fingerprint (`SHA256:kLbACgYKWYosMeD1Bj0TGWOMLQa5qNBky9R8q2FF9u4`)
> does **not** appear in `passwords.csv`, so that sheet was encrypted for a
> different key and cannot be decrypted here.
