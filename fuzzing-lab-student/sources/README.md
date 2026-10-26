# Target sources

The handout does not contain target binaries or a copy of the upstream source.
It contains the **pin**: which repository and which revision the lab uses, plus
the harness that turns the project into a fuzz target.

## Fetch the pinned source

```bash
./scripts/fetch-sources.sh cjson          # one target
./scripts/fetch-sources.sh                # every target
```

The script clones each manifest's `repository` into `source-repos/<slug>/` and
checks out `source_commit`. Verify it:

```bash
git -C source-repos/cjson log -1 --format='%H %ad %s' --date=short
```

The commit must match `source_commit` in `targets/cjson/manifest.json`.

## Why the pin matters

Everyone — every student and the central evaluator — must fuzz and be scored
against the same revision. If you find a crash in a different revision it may
not exist in the lab's revision, and coverage numbers would not be comparable
between students.

| Field in `manifest.json` | Meaning |
|---|---|
| `repository` | upstream git URL |
| `source_commit` | the revision to check out |
| `source_path` | where the source lives inside the OSS-Fuzz build container |
| `oss_fuzz_project` | the project name in `google/oss-fuzz` |
| `entry` | the fuzz target (harness) name; `name@Test` means a FuzzTest entry point |
| `input_type` | the kind of file the harness expects |
| `preliminary_seeds` | the starting corpus shipped in `seeds/` |
| `snapshot`, `snapshot_sha256` | used instead of `source_commit` when upstream publishes tarballs (`mpg123`) |

## Where the harness comes from

The source repository rarely contains the fuzz harness. Each target directory
therefore ships the relevant OSS-Fuzz project files under `oss-fuzz/`:

```text
targets/cjson/oss-fuzz/build.sh       how the project is compiled
targets/cjson/oss-fuzz/Dockerfile     how the container image is built
targets/giflib/oss-fuzz/dgif_target.cc    the C++ harness
targets/muparser/oss-fuzz/c_api_fuzzer.cc the C++ harness
```

Read them: they tell you exactly which function sees your bytes, which is the
fastest way to write seeds that reach new code.
