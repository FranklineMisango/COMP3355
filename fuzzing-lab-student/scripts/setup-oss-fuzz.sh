#!/usr/bin/env bash
# Clone the OSS-Fuzz repository used by the --oss-fuzz build route.
#
#   ./scripts/setup-oss-fuzz.sh
#
# This is a shallow clone of https://github.com/google/oss-fuzz. You only need
# it when you build a target with the default container route; the native route
# builds straight from the pinned upstream repositories instead.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
if [[ ! -d "$here/oss-fuzz/.git" ]]; then
  git clone --depth 1 https://github.com/google/oss-fuzz.git "$here/oss-fuzz"
else
  echo "oss-fuzz checkout already present."
fi
