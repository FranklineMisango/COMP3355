#!/usr/bin/env bash
# Fuzz the included simple example with AFL++.
# This script assumes afl-fuzz and afl-clang-fast are installed.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
mkdir -p "$here/work/seeds" "$here/work/afl-out"
echo "FUZZME_INPUT" > "$here/work/seeds/seed"

afl-clang-fast -O1 -g "$here/examples/fuzzme.c" -o "$here/work/fuzzme-afl"
afl-fuzz -i "$here/work/seeds" -o "$here/work/afl-out" \
  -m none -V 30 -- "$here/work/fuzzme-afl" @@
