# Cloud Fuzzing Runbook — COMP3355 Fuzzing Lab

##  Quick Start (Copy-Paste Ready)

```bash
# 1. SSH to cloud
ssh -i ~/.ssh/id_ed25519_fuzzing <your-student-id>@gpu2gate1.cs.hku.hk

# 2. One-time setup
cd ~/codechest/fuzzing-lab-student
chmod +x scripts/*.sh tools/*.py tools/*.sh work/*.sh

# 3. Set credentials (add to ~/.bashrc for persistence)
export FLAB_USER=<your-student-id>
export FLAB_PASSWORD='<your-password>'
export FLAB_URL=https://comp3355-fuzzing.lantern.cool

# 4. Native mode (no Docker) - CRITICAL for your cloud
export FLAB_DOCKER=0
export FLAB_WORKERS=8          # Adjust based on CPU cores
export FLAB_MAX_LEN=4096
export FLAB_RSS_MB=4096        # Reduce if OOM killed
export FLAB_MALLOC_MB=2048

# 5. Build targets
./scripts/build-target.sh libsndfile libfuzzer --native
./scripts/build-target.sh libjpeg-turbo libfuzzer --native
./scripts/build-target.sh libvpx libfuzzer --native
./scripts/build-target.sh mpg123 libfuzzer --native

# 6. Run campaigns (one at a time - queue is single-slot)
tools/cloud_fuzz.sh run libsndfile libfuzzer 8h work/libsndfile/cloud/min
tools/cloud_fuzz.sh merge libsndfile
tools/cloud_fuzz.sh pack libsndfile
FLAB_USER=<your-student-id> FLAB_PASSWORD='<your-password>' \
  ./scripts/submit-seeds.sh libsndfile work/libsndfile/submission/*

# 7. Monitor
python3 work/flab_status.py queue
python3 work/flab_status.py target libsndfile
```

---

## Complete Target Reference

| Target | Entry Point | Input Format | Build Command | Fuzz Command |
|--------|-------------|--------------|---------------|--------------|
| **cjson** | `cjson_read_fuzzer` | JSON text | `./scripts/build-target.sh cjson libfuzzer --native` | `tools/cloud_fuzz.sh run cjson libfuzzer 2h` |
| **giflib** | `dgif_target` | GIF images | `./scripts/build-target.sh giflib libfuzzer --native` | `tools/cloud_fuzz.sh run giflib libfuzzer 2h` |
| **libjpeg-turbo** | `cjpeg_fuzzer` | Targa/BMP images | `./scripts/build-target.sh libjpeg-turbo libfuzzer --native` | `tools/cloud_fuzz.sh run libjpeg-turbo libfuzzer 8h` |
| **libsndfile** | `sndfile_fuzzer` | WAV/FLAC/Ogg/Opus | `./scripts/build-target.sh libsndfile libfuzzer --native` | `tools/cloud_fuzz.sh run libsndfile libfuzzer 8h` |
| **libvpx** | `vpx_enc_fuzzer_vp9` | Raw I420 frames | `./scripts/build-target.sh libvpx libfuzzer --native` | `tools/cloud_fuzz.sh run libvpx libfuzzer 8h` |
| **libwebp** | `enc_dec_fuzzer@EncArbitraryDec.EncDecTest` | WebP images | `./scripts/build-target.sh libwebp libfuzzer --native` | **FuzzTest - different workflow** |
| **mpg123** | `read_fuzzer` | MP3 audio | `./scripts/build-target.sh mpg123 libfuzzer --native` | `tools/cloud_fuzz.sh run mpg123 libfuzzer 4h` |
| **muparser** | `c_api_fuzzer` | Math expressions | `./scripts/build-target.sh muparser libfuzzer --native` | `tools/cloud_fuzz.sh run muparser libfuzzer 4h` |
| **pugixml** | `fuzz_parse` | XML documents | `./scripts/build-target.sh pugixml libfuzzer --native` | `tools/cloud_fuzz.sh run pugixml libfuzzer 2h` |
| **tinyxml2** | `xmltest2` | XML documents | `./scripts/build-target.sh tinyxml2 libfuzzer --native` | `tools/cloud_fuzz.sh run tinyxml2 libfuzzer 2h` |

---

## ⚙️ Environment Variables Cheat Sheet

```bash
# === REQUIRED ===
export FLAB_USER=<your-student-id>
export FLAB_PASSWORD='<your-password>'  # Single quotes prevent shell expansion of '$'
export FLAB_URL=https://comp3355-fuzzing.lantern.cool

# === MODE ===
export FLAB_DOCKER=0          # 0 = native (your cloud), 1 = Docker (default)

# === RESOURCES (tune these!) ===
export FLAB_WORKERS=8         # Number of parallel fuzzer processes (fork workers)
export FLAB_MAX_LEN=512      # Max input size (bytes)
export FLAB_RSS_MB=512       # RSS limit per worker (MB) - REDUCE if OOM killed
export FLAB_MALLOC_MB=512    # Malloc limit per worker (MB)

# === AFL++ SPECIFIC ===
export FLAB_AFL_LAF=1         # Enable LAF (string comparison rewriting)
export FLAB_BUILD_JOBS=8      # Parallel build jobs

# === ADVANCED ===
export FLAB_IMAGE=flab-toolchain:latest  # Docker image (if using Docker)
```

### Resource Tuning Guide

| Symptom | Fix |
|---------|-----|
| `Killed` (OOM) | Reduce `FLAB_RSS_MB` to 2048 or 1024; reduce `FLAB_WORKERS` |
| Slow execution | Increase `FLAB_WORKERS` (up to CPU cores); ensure `FLAB_RSS_MB` adequate |
| Corpus too large | Reduce `FLAB_MAX_LEN`; run `merge` more frequently |
| Queue timeout | Submit smaller batches; use `submit_parts.sh` |

---

## 🔄 Campaign Workflow (Per Target)

### Standard libFuzzer Campaign

```bash
# 1. Build (one-time per target)
./scripts/build-target.sh <slug> libfuzzer --native

# 2. Run fuzzing campaign
tools/cloud_fuzz.sh run <slug> libfuzzer <duration> [seed-dirs...]
# Examples:
tools/cloud_fuzz.sh run libsndfile libfuzzer 8h work/libsndfile/cloud/min
tools/cloud_fuzz.sh run libjpeg-turbo libfuzzer 8h
tools/cloud_fuzz.sh run libvpx libfuzzer 8h work/libvpx/cloud/min

# 3. Merge corpus (removes redundant seeds, keeps all coverage)
tools/cloud_fuzz.sh merge <slug>

# 4. Pack for submission (20 MB limit, smallest files first)
tools/cloud_fuzz.sh pack <slug>

# 5. Submit to evaluator
FLAB_USER=<your-student-id> FLAB_PASSWORD='<your-password>' \
  ./scripts/submit-seeds.sh <slug> work/<slug>/submission/*

# 6. Monitor progress
python3 work/flab_status.py queue
python3 work/flab_status.py target <slug>
```

### AFL++ Campaign (Different Mutation Engine)

```bash
# Enable LAF for string comparison rewriting
export FLAB_AFL_LAF=1

# Run AFL++ campaign
tools/cloud_fuzz.sh run <slug> afl <duration> [seed-dirs...]
# Example:
tools/cloud_fuzz.sh run libjpeg-turbo afl 8h

# Merge AFL queues
tools/cloud_fuzz.sh merge <slug>

# Pack and submit
tools/cloud_fuzz.sh pack <slug>
FLAB_USER=<your-student-id> FLAB_PASSWORD='<your-password>' \
  ./scripts/submit-seeds.sh <slug> work/<slug>/submission/*
```

### Bug Hunting Campaign (ASan + UBSan)

```bash
# Builds with BOTH sanitizers (evaluator runs ASan+UBSan)
tools/cloud_fuzz.sh run libsndfile bugs 2h

# Check for findings
ls -la work/libsndfile/cloud/bugs/
```

---

## 📊 Current Status & Priority Targets

### Score Gaps (from `/api/my-score`)

| Target | Coverage | Baseline | Gap | Priority |
|--------|----------|----------|-----|----------|
| **libsndfile** | 26.55% | 30.2% | **-459** | 🔴 **HIGHEST** |
| libjpeg-turbo | 3.97% | 4.77% | -454 | 🟡 Medium |
| libvpx | 18.64% | 19.5% | -378 | 🟡 Medium |
| mpg123 | 13.75% | 14.5% | -87 | 🟢 Low |
| muparser | 17.51% | 18.2% | -87 | 🟢 Low |
| libwebp | 35.38% | 35.5% | -20 | 🟢 Low |
| Others | Near ceiling | - | < 20 | ✅ Done |

### Recommended Campaign Order

1. **libsndfile** — 8h libFuzzer → merge → pack → submit (biggest gap)
2. **libjpeg-turbo** — 8h AFL++ with LAF → merge → pack → submit
3. **libvpx** — 8h libFuzzer → merge → pack → submit
4. **mpg123** — Fix failed submission first, then 4h campaign
5. **Bug hunting** — 2h ASan+UBSan on libsndfile for bonus points

---

## 🛠️ Seed Generation Scripts (No Docker Required)

```bash
# Pure Python generators (run natively)
python3 tools/seedgen_jpeg.py       # libjpeg-turbo: BMP/GIF/Targa/PNM variants
python3 tools/seedgen_vpx.py        # libvpx: VP9 frame variants
python3 tools/seedgen_muparser.py   # muparser: math expressions
python3 tools/seedgen_xml.py        # pugixml/tinyxml2: XML edge cases
python3 tools/seedgen_cjson.py      # cjson: JSON edge cases

# Docker-required generators (skip if no Docker)
# python3 tools/seedgen_sndfile.py   # libsndfile: FLAC/Ogg/Opus/GSM (needs encoders)
# python3 tools/seedgen_webp.py      # libwebp: WebP variants (needs cwebp)
# python3 tools/seedgen_mpg123.py    # mpg123: MP3 variants (needs mpg123 encoder)
```

---

## 🔧 Troubleshooting

### "Killed" / OOM Killer

```bash
# Reduce memory per worker
export FLAB_RSS_MB=2048
export FLAB_MALLOC_MB=1024
export FLAB_WORKERS=4

# Or run shorter campaigns more frequently
tools/cloud_fuzz.sh run libsndfile libfuzzer 2h
tools/cloud_fuzz.sh merge libsndfile
tools/cloud_fuzz.sh pack libsndfile
# ...submit, then repeat
```

### "bash: line 1: cd: /work: No such file or directory"

Fixed in `cloud_fuzz.sh` — ensure you have the latest version. The script now detects `FLAB_DOCKER=0` and runs from repo root.

### Submission Queue Issues

```bash
# Check queue status
python3 work/flab_status.py queue

# If stuck on 409 (busy), wait and retry
# If 401 (auth), check password quoting: single quotes only!
export FLAB_PASSWORD='<your-password>'  # CORRECT
# export FLAB_PASSWORD="<your-password>"  # WRONG - shell expands '$' variables

# Submit in smaller chunks if large corpus
work/submit_parts.sh <slug> work/<slug>/split p0
work/submit_parts.sh <slug> work/<slug>/split p1
```

### Build Failures

```bash
# Clean and rebuild
rm -rf build/<slug>
./scripts/build-target.sh <slug> libfuzzer --native

# For AFL++ if light build fails (falls back to OSS-Fuzz builder - 2GB download)
export FLAB_AFL_LAF=1
tools/cloud_fuzz.sh run <slug> afl 8h
```

### Missing Dependencies

```bash
# Install on Ubuntu/Debian cloud
sudo apt-get update && sudo apt-get install -y \
  clang llvm cmake make git python3 python3-pip \
  libflac-dev libogg-dev libvorbis-dev libopus-dev \
  libmp3lame-dev libmpg123-dev libsndfile1-dev \
  libjpeg-turbo-dev libvpx-dev libwebp-dev \
  libgif-dev zlib1g-dev afl++

# Verify clang version (need 14+)
clang --version
```

---

## 📁 Directory Structure

```
fuzzing-lab-student/
├── build/<slug>/libfuzzer/          # Compiled fuzzers (gitignored)
│   ├── <entry_fuzzer>               # Fuzzer binary
│   ├── corpus/                      # Preliminary seeds
│   └── seeds/                       # Original seeds
├── work/<slug>/cloud/               # Cloud campaign data (gitignored)
│   ├── libfuzzer/                   # libFuzzer corpus
│   ├── afl/                         # AFL++ queues
│   ├── min/                         # Merged minimal corpus
│   ├── submission/                  # Packed for submission (≤20 MB)
│   ├── bugs/                        # Bug hunting artifacts
│   └── crashes/                     # Crashes/timeouts
├── targets/<slug>/                  # Target definitions
│   ├── manifest.json                # Repo, commit, entry point
│   ├── BUILD.md                     # Build instructions
│   ├── seeds/                       # Preliminary corpus
│   └── oss-fuzz/                    # OSS-Fuzz harness
├── tools/
│   ├── cloud_fuzz.sh                # Main campaign runner
│   ├── seedgen_*.py                 # Seed generators
│   ├── flab_api.py                  # API client
│   └── submit_all.sh                # Batch submitter
├── work/
│   ├── flab_status.py               # Status checker
│   ├── submit_parts.sh              # Chunked submitter
│   └── HANDOFF.md                   # Previous session notes
└── scripts/
    ├── build-target.sh              # Build script
    ├── fetch-sources.sh             # Source fetcher
    ├── fuzz-target.sh               # Simple fuzz runner
    └── submit-seeds.sh              # Official submitter
```

---

## 🎯 Scoring Formula (Actual, from API)

```
target_score = 0.6 × coverage% + 1.0 × new_coverage% + 1.5 × uniqueness% + bug_bonuses
```

- **coverage%**: Your branches / total branches
- **new_coverage%**: Branches you cover that weren't in class baseline (resets every 6h)
- **uniqueness%**: Branches ONLY you cover (highest weight!)
- **bug_bonuses**: +10 per confirmed bug

### Key Insight
- **new_coverage** and **uniqueness** are worth 1.7× and 2.5× a plain branch
- Corpus saturation measured: shipping more seeds from same corpus = +0 branches
- Real gains come from: **new formats**, **different mutation engines**, **longer campaigns**

---

## 🚀 Pro Tips for Your Cloud Setup

### 1. Run Campaigns in Screen/Tmux (Survives Disconnect)

```bash
# Install tmux
sudo apt-get install -y tmux

# Start session
tmux new -s fuzzing

# Run campaign (detach with Ctrl+B, D)
tools/cloud_fuzz.sh run libsndfile libfuzzer 8h

# Reattach later
tmux attach -t fuzzing
```

### 2. Run Multiple Targets Sequentially (Single Queue Slot)

```bash
#!/bin/bash
# campaign_runner.sh - Run campaigns back-to-back

targets=(
  "libsndfile libfuzzer 8h"
  "libjpeg-turbo afl 8h"
  "libvpx libfuzzer 8h"
  "mpg123 libfuzzer 4h"
)

for t in "${targets[@]}"; do
  set -- $t
  slug=$1 engine=$2 dur=$3
  echo "=== Starting $slug ($engine, $dur) ==="
  tools/cloud_fuzz.sh run $slug $engine $dur
  tools/cloud_fuzz.sh merge $slug
  tools/cloud_fuzz.sh pack $slug
  FLAB_USER=<your-student-id> FLAB_PASSWORD='<your-password>' \
    ./scripts/submit-seeds.sh $slug work/$slug/submission/*
  echo "=== Completed $slug, waiting 60s ==="
  sleep 60
done
```

### 3. Monitor Resource Usage

```bash
# Watch memory/CPU during fuzzing
watch -n 5 'ps aux | grep -E "(sndfile_fuzzer|cjpeg_fuzzer|vpx_enc)" | head -20'

# Check disk space
df -h ~/codechest/fuzzing-lab-student
```

### 4. Resume Interrupted Campaigns

```bash
# Corpus persists in work/<slug>/cloud/libfuzzer/
# Just re-run with same seed dir - libFuzzer resumes automatically
tools/cloud_fuzz.sh run libsndfile libfuzzer 8h work/libsndfile/cloud/min
```

---

## 📝 Persistent Config (~/.bashrc on Cloud)

```bash
cat >> ~/.bashrc << 'EOF'
# Fuzzing Lab Config
export FLAB_USER=<your-student-id>
export FLAB_PASSWORD='<your-password>'
export FLAB_URL=https://comp3355-fuzzing.lantern.cool
export FLAB_DOCKER=0
export FLAB_WORKERS=8
export FLAB_MAX_LEN=4096
export FLAB_RSS_MB=4096
export FLAB_MALLOC_MB=2048
export FLAB_AFL_LAF=1
export FLAB_BUILD_JOBS=8

# Aliases
alias flab-queue='python3 ~/codechest/fuzzing-lab-student/work/flab_status.py queue'
alias flab-score='python3 ~/codechest/fuzzing-lab-student/tools/flab_api.py score'
alias flab-target='python3 ~/codechest/fuzzing-lab-student/work/flab_status.py target'
alias flab-build='cd ~/codechest/fuzzing-lab-student && ./scripts/build-target.sh'
alias flab-run='cd ~/codechest/fuzzing-lab-student && tools/cloud_fuzz.sh run'
alias flab-merge='cd ~/codechest/fuzzing-lab-student && tools/cloud_fuzz.sh merge'
alias flab-pack='cd ~/codechest/fuzzing-lab-student && tools/cloud_fuzz.sh pack'
EOF
source ~/.bashrc
```

---

## 🔑 Key Files to Sync Back to Local

```bash
# After campaigns, sync these back:
scp -i ~/.ssh/id_ed25519_fuzzing \
  <your-student-id>@gpu2gate1.cs.hku.hk:~/codechest/fuzzing-lab-student/work/*/cloud/min/ \
  ./fuzzing-lab-student/work/

scp -i ~/.ssh/id_ed25519_fuzzing \
  <your-student-id>@gpu2gate1.cs.hku.hk:~/codechest/fuzzing-lab-student/work/*/submission/ \
  ./fuzzing-lab-student/work/
```

---

## ⚠️ Common Pitfalls

| Pitfall | Solution |
|---------|----------|
| Double-quoted password | Use **single quotes**: `'<your-password>'` |
| Forgetting `FLAB_DOCKER=0` | Set it! Default is 1 (Docker) |
| Submitting unmerged corpus | Always `merge` → `pack` → submit |
| Running multiple campaigns simultaneously | Queue is single-slot per student |
| Not using `-use_value_profile=1` | It's in the script; essential for magic strings |
| Ignoring AFL++ LAF | Enable `FLAB_AFL_LAF=1` for string-heavy targets |
| Large corpus = long queue time | Merge reduces 6000→1200 files; pack fits 20 MB budget |

---

## 📞 Emergency Commands

```bash
# Kill all fuzzing processes
pkill -f "sndfile_fuzzer|cjpeg_fuzzer|vpx_enc_fuzzer|read_fuzzer"

# Check what's running
ps aux | grep -E "fuzzer|afl-fuzz"

# Free disk space
rm -rf work/*/cloud/crashes/*
rm -rf work/*/cloud/afl/out/*/queue/id:000000*  # Keep only recent

# Reset a target completely
rm -rf build/<slug> work/<slug>/cloud
./scripts/build-target.sh <slug> libfuzzer --native
```