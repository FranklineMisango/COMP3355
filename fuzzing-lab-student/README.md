# Fuzzing lab

## Overview

**What does this lab do?**

This lab asks you to get hands-on experience with the real-world fuzzing practice.
You will be given 10 real-world targets selected from the OSS-Fuzz project, each of which
has only gained less than 50\% coverage after years of being broadly and widely tested.
Your goal is to build and develop your own fuzzing workflow to comprehensively test
the given targets, potentially covering more branches (that no other hackers have triggered!) and even discovering some previously unknown bugs.

> NOTE: **You will have the whole semester to complete this lab!**

**How is your score calculated?**

This lab is organized as **a contest**. You will participate in it as competitors who devote their best to outperform others in terms of the fuzzing outcomes.
You will see a ranking on the lab website, which is calculated according to the quality of your submissions.
**Your final grades depend on your rankings in this class, with the top students receiving higher remarks.**
So, you'd better start working once the lab opens. Well, good luck, hackers!

**What this package contains?**

This package contains everything you need to take part in the seed-generation
contest:

* the *targets* you are allowed to fuzz, with their pinned source versions;
* the *preliminary seed corpora* that come with each target;
* the *scripts* that build a target from source on your machine and run your
  fuzzer of choice;
* the *documents* that explain the contest rules, the fuzzers, and the builds.

There are no prebuilt target binaries in this package. You build the target
yourself from the pinned source. That is part of the exercise, and it means the
lab works the same on Linux, macOS and Windows-with-Docker.

## 1. What you have to produce

For every target you attack, you submit **seed files**: inputs that make the
target execute as much of its code as possible. A seed can be produced by any
fuzzer, by a minimisation tool, or by hand — the contest only looks at the bytes
you submit.

Your score for a target comes from the **union of the branches covered by every
seed you have ever submitted** for that target. Submitting a new seed never
invalidates your old results, so you can keep improving one target all term.

> **The central lab website is at: https://comp3355-fuzzing.lantern.cool**

> Your student ID is the alias of your email (e.g., u1234@connect.hku.hk and helloworld@connect.hku.hk correspond to IDs of u1234 and helloworld).

> **The password for your ID can only be uncovered by the private key generated in Assignment 1.** You will see the string of your generated password in [passwords.csv](./passwords.csv), which is encrypted with your public key passed to us in Assignment 1.

## 2. The one command

```bash
chmod +x scripts/*.sh
./scripts/setup-lab.sh                 # every target, libFuzzer builds
./scripts/setup-lab.sh cjson pugixml   # only these targets
./scripts/setup-lab.sh --engine both   # also build the AFL++ binaries
```

The script downloads the pinned source of each target and compiles it for the
engines you asked for, using your own compiler where the target has no extra
dependencies and the OSS-Fuzz container otherwise. It finishes with a table of
the binaries that are ready. Then jump to step 4 below.

## 3. The five-minute version (by hand)

```bash
# 0. One-time: make the scripts executable.
chmod +x scripts/*.sh

# 1. Look at the targets you can attack.
ls targets/
cat targets/cjson/BUILD.md

# 2. Fetch the pinned source of one target.
./scripts/fetch-sources.sh cjson

# 3. Build the fuzz target. Two routes:
#    a) natively with your own clang (cjson, pugixml, tinyxml2),
./scripts/build-target.sh cjson libfuzzer --native
#    b) through the exact OSS-Fuzz toolchain in Docker (all targets),
./scripts/build-target.sh cjson libfuzzer --oss-fuzz

# 4. Fuzz for two minutes, starting from the preliminary corpus.
./scripts/fuzz-target.sh cjson libfuzzer 120

# 5. Submit the most interesting files the fuzzer produced.
FLAB_USER=u1234 FLAB_PASSWORD='<your password, decrypted from passwords.csv>' \
  ./scripts/submit-seeds.sh cjson build/cjson/libfuzzer/corpus/*
```

`submit-seeds.sh` already points at the course website; set `FLAB_URL=…` only
if a tutor tells you to use a different address.

Then log in to the lab website to watch the evaluation, read your feedback
report, and check the ranking.

Your username is the part of your HKU address before the `@`
(`u1234@connect.hku.hk` → `u1234`) and your password is **randomly
generated**. It is sent to you encrypted with the RSA public key you gave the
tutor, so decrypt your own row of the course credential sheet:

```bash
ssh-keygen -t rsa -b 3072 -f ~/.ssh/id_rsa_lab   # once; send the .pub file
python3 tools/decrypt_password.py \
    --key ~/.ssh/id_rsa_lab --sheet passwords.csv --user u1234
```

**The website asks you to choose a personal password the first time you sign
in**, and the evaluator refuses submissions until you have done so - so sign in
once at <https://comp3355-fuzzing.lantern.cool> and set your own password before using the
submit script above.

## 4. Where everything lives

```text
README.md                 this document
docs/workflow.md          the contest rules and the central evaluation platform
docs/fuzzers.md           document 2: installing and using fuzzers
docs/build-locally.md     document: fetching and building each target from source
sources/README.md         what "pinned source" means here
targets/<slug>/manifest.json   repository, commit, entry point, seeds
targets/<slug>/BUILD.md        per-target build sheet
targets/<slug>/seeds/          preliminary corpus
targets/<slug>/oss-fuzz/       the OSS-Fuzz harness and build recipe for the target
corpora/<slug>.zip        the same preliminary corpus, zipped
scripts/fetch-sources.sh  clone the pinned upstream repository
scripts/build-target.sh   build a target with libFuzzer or AFL++
scripts/fuzz-target.sh    run a fuzzing campaign
scripts/submit-seeds.sh   submit seed files to the central evaluator
scripts/setup-oss-fuzz.sh clone the OSS-Fuzz repository (container build route)
examples/                 tiny worked examples (fuzzme.c, fuzz_main.c,
                          standalone_main.c)
tools/generate_seed_corpus.py  regenerate the preliminary corpus from scratch
tools/decrypt_password.py      recover your lab password from the course sheet
tools/student_crypto.py        the RSA-OAEP helper that tool needs
passwords.csv                  the encrypted password of every student (your row)
docs/lab/metrics.md            what every number on the website means
docs/lab/leaderboard.md        the 6-hour leaderboard, the baseline and kept seeds
docs/lab/credentials.md        the public-key password hand-out, step by step
```

## 5. The targets

| Slug | Project | Entry point | Input |
|---|---|---|---|
| `cjson` | cJSON | `cjson_read_fuzzer` | JSON text (4 config bytes + JSON + NUL) |
| `giflib` | giflib | `dgif_target` | GIF images |
| `libjpeg-turbo` | libjpeg-turbo | `cjpeg_fuzzer` | images fed to `cjpeg` (Targa/BMP) |
| `libsndfile` | libsndfile | `sndfile_fuzzer` | WAV audio |
| `libvpx` | libvpx | `vpx_enc_fuzzer_vp9` | raw I420 frames with a fuzzer header |
| `libwebp` | libwebp | `enc_dec_fuzzer` | WebP images |
| `mpg123` | mpg123 | `read_fuzzer` | MP3 audio |
| `muparser` | muparser | `c_api_fuzzer` | config byte + expression |
| `pugixml` | pugixml | `fuzz_parse` | XML documents |
| `tinyxml2` | tinyxml2 | `xmltest2` | XML documents |

Each target pins the upstream commit it was built from. Two targets need care:

* `libwebp` builds a FuzzTest target: the binary is `enc_dec_fuzzer` and the
  test inside it is named `EncArbitraryDec.EncDecTest`. The manifest records
  both, as `enc_dec_fuzzer@EncArbitraryDec.EncDecTest`.
* `mpg123` upstream publishes rolling snapshot tarballs instead of a git
  history. The manifest records the tarball's SHA-256 so the exact source is
  still reproducible.

## 6. What the central evaluator does with your seeds

The evaluator runs **the same fixed target** against every seed file you submit
and measures branch coverage. It never fuzzes: your seed is executed exactly
once. Coverage from all your submissions for a target is merged into one score,
and the same data produces:

* your personal **feedback report** per target — which branches each seed
  covered, which of them are unique to you, and which ones other students
  already covered, with a per-seed source map of exactly what that seed reached;
* the **central coverage map** — the real source code of each target, with the
  lines the class has executed in green and the executable lines nobody has
  reached yet in red, plus three comparison rows (your own numbers, the class
  average and the anonymous best in class);
* the **hall of fame** — the **top 10 students** of each target and their
  scores (no seed files are published, and there is no download link);
* your **My score** card, which reconciles your final score with what each
  individual submission covered and shows the cumulative progression;
* the **ranking**, refreshed every 6 hours from the union of every student's
  submissions.

See `docs/workflow.md` for the submission rules (20 MiB per submission, one
submission at a time, and how the queue works) and `docs/lab/` for the metric
definitions, the leaderboard/baseline rules and the credential workflow that
the lab ships with the handout.

## 7. How your scores are calculated

The exact scoring equation and details are given in the **[docs/lab/metrics.md](docs/lab/metrics.md)**.
However, there is one thing to notice:
**If you have ever discovered a true bug during the fuzzing process (which you should confirm by yourself before handing it out to the tutors), you will receive extra scores for that target.**
For instance, if a bug is found and confirmed by the tutors for the cJSON target, you will directly receive 10 more scores for that target.
This extra bonus score is pretty alluring because most targets are hard to fuzz (e.g., the coverage is usually relatively low and most of you might find similar coverage).
Thus, finding a new bug will definitely help you stand out in this competition!

**What should you do if you thought you have found a new bug?**

During your journey of fuzzing, you may encounter some cases where your sanitizers raise some warnings or reports.
Do not get too excited yet because these sanitizer warnings are only the first steps towards the discovery of real bugs.
Therefore, here is what you should do to get your bonus bug score:

- Carefully examine the sources that lead to your sanitizer warnings using your expertise learned from this course.
- If you are convinced of your judgement, then please send an email to us, describing the manifestation and the root cause of the potential bug, along with your seed that triggers this bug.
- We will collaborate with you to report the bug to the maintainers/developers of the buggy target, and once they confirm the practicality of your bug report, you will receive the bonus grades.

> **NOTE**: Please do not directly contacting the developers/maintainers without asking for our assistance first. You will face penalty on your scores if such behaviors are detected.


## 8. Requirements

| Tool | Needed for |
|---|---|
| `git`, `python3` | fetching sources, running the helper scripts |
| `clang`/`clang++` (LLVM 14+) | the native build route, libFuzzer |
| `cmake`, `make` | most native builds |
| Docker | the `--oss-fuzz` build route (any target, exact tutor toolchain) |
| AFL++ | fuzzing with AFL++ |

If you are on macOS or Windows, the `--oss-fuzz` route (Docker) is the
recommended way to build targets, because the target binaries must run on Linux.
`docs/fuzzers.md` explains how to install AFL++ and how to fuzz inside a
container if your host is not Linux.

## 9. Where to start

1. Read `docs/workflow.md` — it explains exactly how you are scored.
2. Read `docs/build-locally.md` — build your first target (`cjson` is easiest).
3. Read `docs/fuzzers.md` — pick a fuzzer and run it.
4. Start with a small target, then move to the bigger ones.
